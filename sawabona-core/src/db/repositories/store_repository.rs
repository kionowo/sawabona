//! The store half of a usage right: what a store product buys, and which right
//! a store subscription is paying for.
//!
//! Two tables, two jobs, and both mirror something the payment path already
//! has. `store_product_mappings` is a price mapping by another name — only we
//! know that `com.acme.premium.monthly` at Apple buys the premium plan of this
//! product. `usage_right_store_purchases` is the subscription linkage: a
//! renewal or a cancellation from a store carries its own stable identity and
//! nothing else, so without the row there is no way back to the right.

use crate::error::Result;
use crate::models::license::LicenseStatus;
use crate::models::UsageRight;
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// What a store product buys.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StoreProductMapping {
    pub id: Uuid,
    pub store: String,
    pub store_product_id: String,
    pub product_id: Uuid,
    pub plan_id: Uuid,
    pub billing_interval: Option<String>,
    pub duration_days: Option<i32>,
}

pub struct StoreRepository;

impl StoreRepository {
    /// Map a store product to a plan, retiring whatever it mapped to before.
    ///
    /// Retiring rather than editing: a mapping that changed under a purchase
    /// already made would rewrite what somebody bought. The old row stays,
    /// marked superseded, so a question about an old purchase still has an
    /// answer.
    pub async fn map(
        pool: &PgPool,
        store: &str,
        store_product_id: &str,
        product_id: Uuid,
        plan_id: Uuid,
        billing_interval: Option<&str>,
        duration_days: Option<i32>,
    ) -> Result<StoreProductMapping> {
        let mut tx = pool.begin().await?;
        sqlx::query(
            "UPDATE store_product_mappings SET is_current = FALSE, superseded_at = NOW() \
             WHERE store = $1 AND store_product_id = $2 AND is_current",
        )
        .bind(store)
        .bind(store_product_id)
        .execute(&mut *tx)
        .await?;

        let row = sqlx::query_as::<_, StoreProductMapping>(
            "INSERT INTO store_product_mappings \
             (id, store, store_product_id, product_id, plan_id, billing_interval, duration_days, \
              is_current, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, TRUE, NOW()) \
             RETURNING id, store, store_product_id, product_id, plan_id, billing_interval, \
                       duration_days",
        )
        .bind(Uuid::new_v4())
        .bind(store)
        .bind(store_product_id)
        .bind(product_id)
        .bind(plan_id)
        .bind(billing_interval)
        .bind(duration_days)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// What this store product buys today, if anything.
    ///
    /// `None` is a refusal, not a default: a purchase of something the
    /// catalogue does not sell must not silently become a right on some other
    /// plan.
    pub async fn current_mapping(
        pool: &PgPool,
        store: &str,
        store_product_id: &str,
    ) -> Result<Option<StoreProductMapping>> {
        let row = sqlx::query_as::<_, StoreProductMapping>(
            "SELECT id, store, store_product_id, product_id, plan_id, billing_interval, \
                    duration_days \
             FROM store_product_mappings \
             WHERE store = $1 AND store_product_id = $2 AND is_current",
        )
        .bind(store)
        .bind(store_product_id)
        .fetch_optional(pool)
        .await?;
        Ok(row)
    }

    /// Remember which store subscription pays for this right.
    ///
    /// **One subscription pays for one right, for good.** The upsert used to
    /// `SET usage_right_id = EXCLUDED.usage_right_id`, so presenting the same
    /// purchase again simply MOVED the subscription onto whatever right the
    /// second call had just made. `apply_purchase` grants the right to the
    /// tenant in the request, so anybody who could replay a purchase claim
    /// under their own account took the subscription with them: the buyer's
    /// right was left paying for nothing, and the refund notification — which
    /// finds the right THROUGH this row — would then have revoked the thief's
    /// instead of theirs.
    ///
    /// **The database decides, not a read before the write.** The first repair
    /// read the existing link with `FOR UPDATE` and compared. Between two
    /// concurrent replays there is no row yet, so `FOR UPDATE` locks nothing,
    /// both transactions see `None`, and both go on to the insert. One wins;
    /// the other conflicts, the `WHERE` clause below is false for it, and
    /// `DO UPDATE` quietly touches ZERO rows — no error, so that transaction
    /// committed the right it had just granted, with no link. Two active rights
    /// for one subscription, and the refund could only ever end one of them.
    ///
    /// So the conditional upsert IS the check: the unique index serialises the
    /// two, and a row count of zero means the conflicting row names a different
    /// right. The winner is read only then, to say who holds it — a lookup
    /// before the write would be back to answering from a state that can still
    /// change.
    ///
    /// Re-linking the same right stays idempotent, because that is what every
    /// renewal does: it conflicts, the predicate holds, one row is updated.
    pub async fn link_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        usage_right_id: Uuid,
        store: &str,
        subscription_ref: &str,
        store_product_id: &str,
    ) -> Result<()> {
        let affected = sqlx::query(
            "INSERT INTO usage_right_store_purchases \
             (usage_right_id, store, subscription_ref, store_product_id, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, NOW(), NOW()) \
             ON CONFLICT (store, subscription_ref) DO UPDATE SET \
                store_product_id = EXCLUDED.store_product_id, \
                updated_at = NOW() \
             WHERE usage_right_store_purchases.usage_right_id = EXCLUDED.usage_right_id",
        )
        .bind(usage_right_id)
        .bind(store)
        .bind(subscription_ref)
        .bind(store_product_id)
        .execute(&mut **tx)
        .await?
        .rows_affected();

        if affected > 0 {
            return Ok(());
        }

        // Zero rows and no error means exactly one thing: the row exists and
        // names another right. Read it now, for the sentence.
        let winner: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT s.usage_right_id, r.tenant_id \
             FROM usage_right_store_purchases s \
             JOIN usage_rights r ON r.id = s.usage_right_id \
             WHERE s.store = $1 AND s.subscription_ref = $2",
        )
        .bind(store)
        .bind(subscription_ref)
        .fetch_optional(&mut **tx)
        .await?;
        let claimant: Option<String> =
            sqlx::query_scalar("SELECT tenant_id FROM usage_rights WHERE id = $1")
                .bind(usage_right_id)
                .fetch_optional(&mut **tx)
                .await?;

        let (linked_right, linked_tenant) = match winner {
            Some(pair) => pair,
            // The link exists but its right does not, so the join found
            // nothing. Still a refusal — this transaction may not take a
            // subscription it does not already hold.
            None => (Uuid::nil(), "unknown".to_string()),
        };

        Err(crate::error::Error::ValidationError(format!(
            "{store} subscription {subscription_ref} already pays for usage right \
             {linked_right} (account {linked_tenant}); it cannot be moved to \
             {usage_right_id} (account {}). A store subscription pays for one right — a \
             second account presenting the same purchase is a replay, not a renewal.",
            claimant.as_deref().unwrap_or("unknown")
        )))
    }

    /// The right a store subscription is paying for.
    pub async fn right_for_subscription<'e, E: sqlx::Executor<'e, Database = Postgres>>(
        executor: E,
        store: &str,
        subscription_ref: &str,
    ) -> Result<Option<UsageRight>> {
        let right = sqlx::query_as::<_, UsageRight>(
            "SELECT r.* FROM usage_rights r \
             JOIN usage_right_store_purchases s ON s.usage_right_id = r.id \
             WHERE s.store = $1 AND s.subscription_ref = $2",
        )
        .bind(store)
        .bind(subscription_ref)
        .fetch_optional(executor)
        .await?;
        Ok(right)
    }

    /// End the right a store subscription was paying for.
    ///
    /// The status is the caller's: a cancellation suspends, a refund revokes,
    /// and an expiry lets the period do the work. Returns the right's id when
    /// one was ended, `None` when this store subscription pays for nothing
    /// here — the ordinary answer on an engine that also sells licences.
    pub async fn end_by_subscription_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        store: &str,
        subscription_ref: &str,
        status: LicenseStatus,
    ) -> Result<Option<Uuid>> {
        let row: Option<(Uuid,)> = sqlx::query_as(
            "UPDATE usage_rights SET status = $3, updated_at = NOW() \
             WHERE id = (SELECT usage_right_id FROM usage_right_store_purchases \
                         WHERE store = $1 AND subscription_ref = $2) \
             RETURNING id",
        )
        .bind(store)
        .bind(subscription_ref)
        .bind(status.to_string())
        .fetch_optional(&mut **tx)
        .await?;
        Ok(row.map(|r| r.0))
    }
}
