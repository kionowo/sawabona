//! Repository for usage rights — the licence-less half of what a payment buys.
//!
//! Three questions, and nothing else: grant or extend a right when a payment
//! lands, end one when its subscription does, and answer "may this account use
//! this product?" for an app that has no key to show.

use crate::error::Result;
use crate::models::license::LicenseStatus;
use crate::models::UsageRight;
use chrono::{DateTime, Utc};
use sqlx::{Pool, Postgres, Transaction};
use uuid::Uuid;

pub struct UsageRightRepository;

/// A right a subscription pays for, as the renewal path reads it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SubscribedRight {
    pub right_id: Uuid,
    pub tenant_id: String,
    pub product_id: Uuid,
    pub plan_id: Uuid,
    pub status: String,
    /// Where the paid term stands now; a renewal records it before moving it.
    pub expires_at: DateTime<Utc>,
    /// `live` or `test` — with the account and the product, what the right is
    /// unique on, and so what its lock is keyed on.
    pub environment: String,
}

/// One eligible transaction supplies both the plan and its paid expiry.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct StorePaidPeriod {
    pub product_id: Uuid,
    pub plan_id: Uuid,
    pub expires_at: DateTime<Utc>,
    pub store_product_id: String,
}

impl UsageRightRepository {
    /// Store grants cannot reactivate a terminal right without ordered evidence.
    pub async fn grant_store_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        tenant: &str,
        period: &StorePaidPeriod,
        environment: &str,
        store: &str,
        restore_terminal: bool,
        reconciled_period: bool,
    ) -> Result<Uuid> {
        let row:Option<(Uuid,)>=sqlx::query_as(
            "INSERT INTO usage_rights(id,tenant_id,product_id,plan_id,status,granted_at,expires_at,environment,provider_account,created_at,updated_at)
             VALUES($1,$2,$3,$4,'active',NOW(),$5,$6,$7,NOW(),NOW())
             ON CONFLICT(tenant_id,product_id,environment) DO UPDATE SET plan_id=CASE WHEN $8 OR $9 OR EXCLUDED.expires_at>usage_rights.expires_at THEN EXCLUDED.plan_id ELSE usage_rights.plan_id END,status='active',
             expires_at=CASE WHEN $8 OR $9 THEN EXCLUDED.expires_at ELSE GREATEST(usage_rights.expires_at,EXCLUDED.expires_at) END,provider_account=EXCLUDED.provider_account,updated_at=NOW()
             WHERE usage_rights.status='active' OR $8 RETURNING id"
        ).bind(Uuid::new_v4()).bind(tenant).bind(period.product_id).bind(period.plan_id).bind(period.expires_at).bind(environment).bind(store).bind(restore_terminal).bind(reconciled_period)
            .fetch_optional(&mut **tx).await?;
        row.map(|r| r.0).ok_or_else(|| {
            crate::error::Error::ValidationError(
                "A terminal store right requires a newer authoritative purchase".into(),
            )
        })
    }
    /// Grant the right, or restate the period of the one already held.
    ///
    /// Runs inside the caller's transaction because it is one half of a
    /// payment: a commit that records the money and loses the right is the
    /// failure this exists to prevent.
    ///
    /// A renewal is not a second row. The holder key (account, product,
    /// environment) is unique, so the twelfth month of a subscription updates
    /// the row the first month created — which is what makes "may they use
    /// it?" a question with one answer.
    #[allow(clippy::too_many_arguments)]
    pub async fn grant_or_extend_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: &str,
        product_id: Uuid,
        plan_id: Uuid,
        expires_at: DateTime<Utc>,
        environment: &str,
        provider_account: &str,
    ) -> Result<Uuid> {
        let row: (Uuid,) = sqlx::query_as(
            r#"
            INSERT INTO usage_rights (
                id, tenant_id, product_id, plan_id, status,
                granted_at, expires_at, environment, provider_account,
                created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, 'active', NOW(), $5, $6, $7, NOW(), NOW())
            ON CONFLICT (tenant_id, product_id, environment) DO UPDATE SET
                plan_id = EXCLUDED.plan_id,
                status = 'active',
                expires_at = EXCLUDED.expires_at,
                provider_account = EXCLUDED.provider_account,
                updated_at = NOW()
            RETURNING id
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(tenant_id)
        .bind(product_id)
        .bind(plan_id)
        .bind(expires_at)
        .bind(environment)
        .bind(provider_account)
        .fetch_one(&mut **tx)
        .await?;
        Ok(row.0)
    }

    /// Record that a purchase bought this right: the row exists and is in
    /// force. Its TERMS are not decided here.
    ///
    /// [`grant_or_extend_in_tx`](Self::grant_or_extend_in_tx) writes the
    /// purchase's plan and date onto the row, which makes the right whatever
    /// arrived last: a shorter period on a smaller plan replaced the ninety
    /// days on the bigger plan bought the week before. A payment that keeps
    /// its terms on the ledger records them there and has the right put on
    /// what every payment together owes it — `apply_owed_right_terms_in_tx`
    /// — so the plan and date given here only seed a right that did not
    /// exist, and are left alone on one that did. A right that had ended is
    /// in force again: the account bought it back, and what it holds follows
    /// from the ledger like everything else.
    #[allow(clippy::too_many_arguments)]
    pub async fn ensure_active_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        tenant_id: &str,
        product_id: Uuid,
        plan_id: Uuid,
        expires_at: DateTime<Utc>,
        environment: &str,
        provider_account: &str,
    ) -> Result<Uuid> {
        let row: (Uuid,) = sqlx::query_as(
            r#"
            INSERT INTO usage_rights (
                id, tenant_id, product_id, plan_id, status,
                granted_at, expires_at, environment, provider_account,
                created_at, updated_at
            )
            VALUES ($1, $2, $3, $4, 'active', NOW(), $5, $6, $7, NOW(), NOW())
            ON CONFLICT (tenant_id, product_id, environment) DO UPDATE SET
                status = 'active',
                provider_account = EXCLUDED.provider_account,
                updated_at = NOW()
            RETURNING id
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(tenant_id)
        .bind(product_id)
        .bind(plan_id)
        .bind(expires_at)
        .bind(environment)
        .bind(provider_account)
        .fetch_one(&mut **tx)
        .await?;
        Ok(row.0)
    }

    /// Remember which provider subscription pays for this right.
    ///
    /// The subscription reference is the only thing a cancellation carries, so
    /// without this row a cancelled subscription has no way back to the right
    /// it ends.
    ///
    /// **One row per (account, subscription, right)** — never one per
    /// subscription. The table was keyed on `(provider, subscription_ref)` and
    /// the write replaced the right on conflict, so a bundle that granted two
    /// rights kept the link to the second only, and two accounts holding the
    /// same reference — a provider issues one per account — overwrote each
    /// other's. A cancellation then ended one right of two, or another ISV's
    /// customer's. The licence tables stated the rule this one broke: a
    /// payment can fund more than one grant, and a reversal has to reach all
    /// of them.
    pub async fn link_subscription_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        usage_right_id: Uuid,
        provider: &str,
        subscription_ref: &str,
        provider_account: &str,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO usage_right_subscriptions
                (usage_right_id, provider, subscription_ref, provider_account, created_at)
            VALUES ($1, $2, $3, $4, NOW())
            ON CONFLICT (provider, provider_account, subscription_ref, usage_right_id)
            DO NOTHING
            "#,
        )
        .bind(usage_right_id)
        .bind(provider)
        .bind(subscription_ref)
        .bind(provider_account)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Remember which PAYMENT bought this right.
    ///
    /// Same reason as the subscription linkage, for the other half of the
    /// lifecycle: a reversal names the original payment, so this is the only
    /// way back to the right that payment granted. Written for a prepaid
    /// period too — those have no subscription at all.
    pub async fn link_purchase_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        usage_right_id: Uuid,
        provider: &str,
        purchase_ref: &str,
        provider_account: &str,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO usage_right_purchases
                (usage_right_id, provider, purchase_ref, provider_account, created_at)
            VALUES ($1, $2, $3, $4, NOW())
            ON CONFLICT (provider, provider_account, purchase_ref, usage_right_id)
            DO NOTHING
            "#,
        )
        .bind(usage_right_id)
        .bind(provider)
        .bind(purchase_ref)
        .bind(provider_account)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// The rights a payment bought — every one of them, in a stable order.
    ///
    /// Scoped to the collecting account, like every other lookup here: a
    /// payment reference is the provider's and two accounts may hold the same
    /// string. Empty when the payment bought no right.
    pub async fn find_by_purchase<'e, E>(
        executor: E,
        provider: &str,
        purchase_ref: &str,
        provider_account: &str,
    ) -> Result<Vec<UsageRight>>
    where
        E: sqlx::Executor<'e, Database = Postgres>,
    {
        let rights = sqlx::query_as::<_, UsageRight>(
            "SELECT r.* FROM usage_rights r \
             JOIN usage_right_purchases p ON p.usage_right_id = r.id \
             WHERE p.provider = $1 AND p.purchase_ref = $2 AND p.provider_account = $3 \
             ORDER BY r.granted_at, r.id",
        )
        .bind(provider)
        .bind(purchase_ref)
        .bind(provider_account)
        .fetch_all(executor)
        .await?;
        Ok(rights)
    }

    /// The rights a subscription pays for, on its collecting account.
    ///
    /// The renewal path's question, asked beside the licence one: a
    /// subscription that bought a right and no key renews here too, and a
    /// bundle that bought one of each renews both. Empty on an engine that
    /// sells only keys.
    pub async fn rights_for_subscription<'e, E>(
        executor: E,
        provider: &str,
        subscription_ref: &str,
        provider_account: &str,
    ) -> Result<Vec<SubscribedRight>>
    where
        E: sqlx::Executor<'e, Database = Postgres>,
    {
        let rows = sqlx::query_as::<_, SubscribedRight>(
            "SELECT r.id AS right_id, r.tenant_id, r.product_id, r.plan_id, \
                    r.status, r.expires_at, r.environment \
               FROM usage_right_subscriptions s \
               JOIN usage_rights r ON r.id = s.usage_right_id \
              WHERE s.provider = $1 AND s.subscription_ref = $2 \
                AND s.provider_account = $3 \
              ORDER BY r.granted_at, r.id",
        )
        .bind(provider)
        .bind(subscription_ref)
        .bind(provider_account)
        .fetch_all(executor)
        .await?;
        Ok(rows)
    }

    /// Move a right's expiry forward to the paid-through date.
    ///
    /// `false` when the right is not active or already reaches further — an
    /// out-of-order redelivery. Never moves an expiry back: that is a
    /// reversal's job, and it has its own record to do it from.
    pub async fn extend_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        expires_at: DateTime<Utc>,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE usage_rights SET expires_at = $2, updated_at = NOW() \
              WHERE id = $1 AND status = 'active' AND expires_at < $2",
        )
        .bind(id)
        .bind(expires_at)
        .execute(&mut **tx)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// End every right a reversed payment bought.
    ///
    /// `Revoked`, not `Suspended`: a cancelled subscription is a customer who
    /// stops paying from now on and keeps what they paid for; a refunded one
    /// is a sale that did not happen. The two must not read the same in a
    /// report or to the person asking why they lost access.
    ///
    /// Returns the ids ended; empty when the payment bought no right here.
    pub async fn end_by_purchase_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        provider: &str,
        purchase_ref: &str,
        provider_account: &str,
        status: LicenseStatus,
    ) -> Result<Vec<Uuid>> {
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            r#"
            UPDATE usage_rights SET status = $4, updated_at = NOW()
            WHERE id IN (
                SELECT usage_right_id FROM usage_right_purchases
                WHERE provider = $1 AND purchase_ref = $2 AND provider_account = $3
            )
            RETURNING id
            "#,
        )
        .bind(provider)
        .bind(purchase_ref)
        .bind(provider_account)
        .bind(status.to_string())
        .fetch_all(&mut **tx)
        .await?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }

    /// The right this account holds on this product, if any.
    ///
    /// Returns the row whatever its state: the caller decides what to do with
    /// a suspended right, and telling it apart from "never bought" is the
    /// difference between "renew your subscription" and "choose a plan".
    pub async fn find(
        pool: &Pool<Postgres>,
        tenant_id: &str,
        product_id: Uuid,
        environment: &str,
    ) -> Result<Option<UsageRight>> {
        Self::find_on(pool, tenant_id, product_id, environment).await
    }

    /// [`find`](Self::find) on any executor — inside the transaction that is
    /// about to write the right, under its lock, so what it reads is what the
    /// write starts from.
    pub async fn find_on<'e, E>(
        executor: E,
        tenant_id: &str,
        product_id: Uuid,
        environment: &str,
    ) -> Result<Option<UsageRight>>
    where
        E: sqlx::Executor<'e, Database = Postgres>,
    {
        let right = sqlx::query_as::<_, UsageRight>(
            "SELECT * FROM usage_rights \
             WHERE tenant_id = $1 AND product_id = $2 AND environment = $3",
        )
        .bind(tenant_id)
        .bind(product_id)
        .bind(environment)
        .fetch_optional(executor)
        .await?;
        Ok(right)
    }

    /// [`find_by_id`](Self::find_by_id) on any executor.
    pub async fn find_by_id_on<'e, E>(executor: E, id: Uuid) -> Result<Option<UsageRight>>
    where
        E: sqlx::Executor<'e, Database = Postgres>,
    {
        let right = sqlx::query_as::<_, UsageRight>("SELECT * FROM usage_rights WHERE id = $1")
            .bind(id)
            .fetch_optional(executor)
            .await?;
        Ok(right)
    }

    /// End one right, by id. `true` when it was still active.
    ///
    /// The reversal path's answer for a right whose purchase was reversed and
    /// whose funding nobody wrote down — one granted before every payment
    /// kept its terms: with no ledger to recompute from, the money going
    /// back takes the right with it, as it always did.
    pub async fn end_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
        status: LicenseStatus,
    ) -> Result<bool> {
        let done = sqlx::query(
            "UPDATE usage_rights SET status = $2, updated_at = NOW() \
              WHERE id = $1 AND status = 'active'",
        )
        .bind(id)
        .bind(status.to_string())
        .execute(&mut **tx)
        .await?;
        Ok(done.rows_affected() > 0)
    }

    /// One right by its id.
    ///
    /// The lifecycle writes return an id and nothing else, which is all they
    /// need to say what happened. Announcing it needs more: an outgoing
    /// webhook is addressed to the subscribers of a PRODUCT and names the
    /// account, and neither is knowable from the id alone.
    pub async fn find_by_id(pool: &Pool<Postgres>, id: Uuid) -> Result<Option<UsageRight>> {
        let right = sqlx::query_as::<_, UsageRight>("SELECT * FROM usage_rights WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
        Ok(right)
    }

    /// End every right a subscription was paying for.
    ///
    /// Scoped to the collecting account: a cancellation arriving from another
    /// account must never reach it. Returns the ids ended — empty when the
    /// subscription pays for no right here, which is the normal answer on an
    /// engine that also sells licences.
    pub async fn end_by_subscription_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        provider: &str,
        subscription_ref: &str,
        provider_account: &str,
        status: LicenseStatus,
    ) -> Result<Vec<Uuid>> {
        let rows: Vec<(Uuid,)> = sqlx::query_as(
            r#"
            UPDATE usage_rights SET status = $4, updated_at = NOW()
            WHERE id IN (
                SELECT usage_right_id FROM usage_right_subscriptions
                WHERE provider = $1 AND subscription_ref = $2 AND provider_account = $3
            )
            RETURNING id
            "#,
        )
        .bind(provider)
        .bind(subscription_ref)
        .bind(provider_account)
        .bind(status.to_string())
        .fetch_all(&mut **tx)
        .await?;
        Ok(rows.into_iter().map(|r| r.0).collect())
    }
}
