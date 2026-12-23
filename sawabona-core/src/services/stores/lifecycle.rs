use super::StoreEvidence;
use crate::db::repositories::usage_right_repository::StorePaidPeriod;
use crate::error::{Error, Result};
use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
pub(super) struct State {
    pub last_effective_at: Option<DateTime<Utc>>,
    pub last_transaction_id: Option<String>,
    pub last_purchase_at: Option<DateTime<Utc>>,
    pub terminal_at: Option<DateTime<Utc>>,
    pub renewal_disabled: bool,
    pub renewal_preference_at: Option<DateTime<Utc>>,
    pub history_reconciled: bool,
}
pub(super) async fn lock(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
) -> Result<State> {
    sqlx::query("INSERT INTO store_subscription_state(store,environment,subscription_ref,history_reconciled) SELECT $1,$2,$3,NOT EXISTS(SELECT 1 FROM usage_right_store_purchases s JOIN usage_rights r ON r.id=s.usage_right_id WHERE s.store=$1 AND s.subscription_ref=$3 AND r.environment=$2) AND NOT EXISTS(SELECT 1 FROM store_event_history WHERE store=$1 AND environment=$2 AND subscription_ref=$3) ON CONFLICT DO NOTHING")
        .bind(store).bind(env).bind(sub).execute(&mut **tx).await?;
    sqlx::query("UPDATE store_subscription_state SET history_cutoff_at=NOW() WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND NOT history_reconciled AND history_cutoff_at IS NULL")
        .bind(store).bind(env).bind(sub).execute(&mut **tx).await?;
    // Preference ordering is independent of paid-transaction ordering. Existing
    // durable history supplies its clock without changing the schema contract.
    Ok(sqlx::query_as("SELECT last_effective_at,last_transaction_id,last_purchase_at,terminal_at,renewal_disabled,history_reconciled,(SELECT MAX(effective_at) FROM store_event_history WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND kind='Cancelled') AS renewal_preference_at FROM store_subscription_state WHERE store=$1 AND environment=$2 AND subscription_ref=$3 FOR UPDATE")
        .bind(store).bind(env).bind(sub).fetch_one(&mut **tx).await?)
}
pub(super) async fn record(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
    id: &str,
    kind: &str,
    evidence: &StoreEvidence,
) -> Result<bool> {
    let inserted=sqlx::query("INSERT INTO store_event_history(store,environment,subscription_ref,event_id,kind,effective_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING")
        .bind(store).bind(env).bind(sub).bind(id).bind(kind).bind(evidence.effective_at).execute(&mut **tx).await?.rows_affected();
    if inserted == 0 {
        let previous:String=sqlx::query_scalar("SELECT kind FROM store_event_history WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND event_id=$4")
            .bind(store).bind(env).bind(sub).bind(id).fetch_one(&mut **tx).await?;
        if previous != kind {
            return Err(Error::ValidationError(
                "Store event identity conflicts with previously accepted content".into(),
            ));
        }
    }
    Ok(inserted > 0)
}
impl State {
    pub fn stale(&self, evidence: &StoreEvidence) -> bool {
        if let (Some(current), Some(last)) = (evidence.purchased_at, self.last_purchase_at) {
            return current < last;
        }
        matches!((evidence.effective_at,self.last_effective_at),(Some(current),Some(last)) if current<last)
    }
    pub fn preference_stale(&self, evidence: &StoreEvidence) -> bool {
        matches!((evidence.effective_at, self.renewal_preference_at), (Some(current), Some(last)) if current < last)
    }
    pub fn superseded(&self, evidence: &StoreEvidence) -> bool {
        // A preference timestamp or an unknown transaction is not proof that
        // the refunded payment has been replaced by another paid purchase.
        evidence
            .purchased_at
            .zip(self.last_purchase_at)
            .is_some_and(|(event, last)| event < last)
            && !matches!((&evidence.transaction_id, &self.last_transaction_id), (Some(event), Some(last)) if event == last)
    }
    pub fn may_restore(&self, evidence: &StoreEvidence, terminal: DateTime<Utc>) -> bool {
        evidence.current_state_verified
            || (evidence.purchased_at.is_some_and(|time| time > terminal)
                && evidence
                    .transaction_id
                    .as_ref()
                    .is_some_and(|id| Some(id) != self.last_transaction_id.as_ref()))
    }
}
pub(super) async fn advance_preference(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
) -> Result<()> {
    sqlx::query("UPDATE store_subscription_state SET renewal_disabled=TRUE WHERE store=$1 AND environment=$2 AND subscription_ref=$3")
        .bind(store).bind(env).bind(sub).execute(&mut **tx).await?;
    Ok(())
}

/// Store-authenticated transaction periods, not the aggregate right, are the
/// source of expiry. The subscription lock serializes every caller of these
/// helpers. A reversal tombstone survives receipt-before/after-refund ordering.
#[allow(clippy::too_many_arguments)]
pub(super) async fn paid_period(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
    evidence: &StoreEvidence,
    expires: DateTime<Utc>,
    product: Uuid,
    plan: Uuid,
    store_product: &str,
    reconciled: bool,
) -> Result<Option<StorePaidPeriod>> {
    let Some(id) = &evidence.transaction_id else {
        return Ok(None); // Legacy adapters without authenticated transaction identity.
    };
    #[allow(clippy::type_complexity)]
    let existing: Option<(Option<DateTime<Utc>>, Option<DateTime<Utc>>, Option<DateTime<Utc>>,Option<Uuid>,Option<Uuid>,Option<String>,bool)> =
        sqlx::query_as("SELECT purchased_at,expires_at,reversed_at,product_id,plan_id,store_product_id,paid_verified FROM store_paid_transactions WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND transaction_id=$4")
            .bind(store).bind(env).bind(sub).bind(id).fetch_optional(&mut **tx).await?;
    let cutoff: Option<DateTime<Utc>> = sqlx::query_scalar("SELECT history_cutoff_at FROM store_subscription_state WHERE store=$1 AND environment=$2 AND subscription_ref=$3")
        .bind(store).bind(env).bind(sub).fetch_one(&mut **tx).await?;
    if !evidence.current_state_verified
        && !existing.as_ref().is_some_and(|row| row.6)
        && cutoff.is_some_and(|floor| !evidence.purchased_at.is_some_and(|time| time > floor))
    {
        return Err(Error::ValidationError(
            "Historical transaction requires authoritative current paid-state reconciliation"
                .into(),
        ));
    }
    if let Some((old_purchase, old_expiry, reversed, old_product, old_plan, old_sku, verified)) =
        existing
    {
        if reversed.is_some() {
            return Err(Error::ValidationError(
                "This authenticated store transaction was refunded".into(),
            ));
        }
        // In a complete history, an unverified known row is one a store expiry
        // ended: only a newer paid transaction or a current lookup restores.
        if reconciled && !verified && !evidence.current_state_verified {
            return Err(Error::ValidationError(
                "This authenticated store transaction has expired".into(),
            ));
        }
        if old_purchase
            .zip(evidence.purchased_at)
            .is_some_and(|(old, new)| old.timestamp_micros() != new.timestamp_micros())
            || old_expiry.is_some_and(|time| time.timestamp_micros() != expires.timestamp_micros())
            || old_product.is_some_and(|id| id != product)
            || old_plan.is_some_and(|id| id != plan)
            || old_sku.as_deref().is_some_and(|sku| sku != store_product)
        {
            return Err(Error::ValidationError(
                "Store transaction identity conflicts with its paid period".into(),
            ));
        }
        // An expiry marker (recorded before its receipt) states no period yet;
        // only authoritative current-state evidence reaches here for it.
        sqlx::query("UPDATE store_paid_transactions SET product_id=$5,plan_id=$6,store_product_id=$7,paid_verified=$8,expires_at=COALESCE(expires_at,$9),purchased_at=COALESCE(purchased_at,$10) WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND transaction_id=$4")
            .bind(store).bind(env).bind(sub).bind(id).bind(product).bind(plan).bind(store_product).bind(reconciled).bind(expires).bind(evidence.purchased_at).execute(&mut **tx).await?;
    } else {
        sqlx::query("INSERT INTO store_paid_transactions(store,environment,subscription_ref,transaction_id,purchased_at,expires_at,product_id,plan_id,store_product_id,paid_verified) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)")
            .bind(store).bind(env).bind(sub).bind(id).bind(evidence.purchased_at).bind(expires).bind(product).bind(plan).bind(store_product).bind(reconciled).execute(&mut **tx).await?;
    }
    if !reconciled {
        return Ok(None);
    }
    remaining_period(tx, store, env, sub).await
}

pub(super) async fn invalidate_history(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
    evidence: &StoreEvidence,
) -> Result<()> {
    sqlx::query("UPDATE store_subscription_state SET history_reconciled=FALSE,history_cutoff_at=GREATEST(history_cutoff_at,$4) WHERE store=$1 AND environment=$2 AND subscription_ref=$3")
        .bind(store).bind(env).bind(sub).bind(evidence.effective_at.unwrap_or_else(Utc::now)).execute(&mut **tx).await?;
    sqlx::query("UPDATE store_paid_transactions SET paid_verified=FALSE WHERE store=$1 AND environment=$2 AND subscription_ref=$3")
        .bind(store).bind(env).bind(sub).execute(&mut **tx).await?;
    Ok(())
}

pub(super) async fn transaction_reversed(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
    evidence: &StoreEvidence,
) -> Result<bool> {
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM store_paid_transactions WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND transaction_id=$4 AND reversed_at IS NOT NULL)")
        .bind(store).bind(env).bind(sub).bind(&evidence.transaction_id).fetch_one(&mut **tx).await?)
}

pub(super) async fn remaining_period(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
) -> Result<Option<StorePaidPeriod>> {
    Ok(sqlx::query_as("SELECT product_id,plan_id,expires_at,store_product_id FROM store_paid_transactions WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND reversed_at IS NULL AND paid_verified AND product_id IS NOT NULL AND plan_id IS NOT NULL AND store_product_id IS NOT NULL AND expires_at>NOW() AND EXISTS(SELECT 1 FROM store_subscription_state WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND history_reconciled) ORDER BY expires_at DESC,purchased_at DESC NULLS LAST,transaction_id LIMIT 1")
        .bind(store).bind(env).bind(sub).fetch_optional(&mut **tx).await?)
}

/// Outer None means missing authenticated identity; inner None means no paid
/// transaction remains. Unknown refunds are persisted before any later receipt.
pub(super) async fn reverse_period(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
    evidence: &StoreEvidence,
) -> Result<Option<Option<StorePaidPeriod>>> {
    let Some(id) = &evidence.transaction_id else {
        return Ok(None);
    };
    let reversed = evidence.effective_at.unwrap_or_else(Utc::now);
    sqlx::query("INSERT INTO store_paid_transactions(store,environment,subscription_ref,transaction_id,purchased_at,reversed_at) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(store,environment,subscription_ref,transaction_id) DO UPDATE SET reversed_at=COALESCE(store_paid_transactions.reversed_at,EXCLUDED.reversed_at)")
        .bind(store).bind(env).bind(sub).bind(id).bind(evidence.purchased_at).bind(reversed).execute(&mut **tx).await?;
    Ok(Some(remaining_period(tx, store, env, sub).await?))
}

/// Expiry of an identified transaction. It ends that transaction and every
/// older one, and keeps the history reconciled so a newer signed purchase can
/// restore access. A transaction the history does not hold yet — the expiry
/// arrived before its first receipt — is first persisted as an unverified
/// marker, so its authentic receipt cannot later grant the period the store
/// already ended. Outer None means the scope cannot be established (no
/// identity, refunded transaction, migrated or ambiguous history, or an
/// unknown transaction with no purchase time): the caller must then quarantine
/// the history.
pub(super) async fn expire_period(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
    state: &State,
    evidence: &StoreEvidence,
) -> Result<Option<Option<StorePaidPeriod>>> {
    let Some(id) = &evidence.transaction_id else {
        return Ok(None);
    };
    let row: Option<(Option<DateTime<Utc>>, bool, bool)> = sqlx::query_as("SELECT purchased_at,reversed_at IS NOT NULL,product_id IS NOT NULL AND plan_id IS NOT NULL AND store_product_id IS NOT NULL FROM store_paid_transactions WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND transaction_id=$4")
        .bind(store).bind(env).bind(sub).bind(id).fetch_optional(&mut **tx).await?;
    if row.as_ref().is_some_and(|row| row.1) {
        return Ok(None);
    }
    let purchased = match row {
        Some((purchased, _, true)) => purchased,
        _ => {
            // Store-authenticated expiry of a transaction not yet recorded.
            sqlx::query("INSERT INTO store_paid_transactions(store,environment,subscription_ref,transaction_id,purchased_at,paid_verified) VALUES($1,$2,$3,$4,$5,FALSE) ON CONFLICT(store,environment,subscription_ref,transaction_id) DO UPDATE SET paid_verified=FALSE,purchased_at=COALESCE(store_paid_transactions.purchased_at,EXCLUDED.purchased_at)")
                .bind(store).bind(env).bind(sub).bind(id).bind(evidence.purchased_at).execute(&mut **tx).await?;
            let Some(time) = row.and_then(|row| row.0).or(evidence.purchased_at) else {
                return Ok(None);
            };
            Some(time)
        }
    };
    if !state.history_reconciled {
        return Ok(None);
    }
    sqlx::query("UPDATE store_paid_transactions SET paid_verified=FALSE WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND (transaction_id=$4 OR purchased_at IS NULL OR $5::timestamptz IS NULL OR purchased_at<=$5)")
        .bind(store).bind(env).bind(sub).bind(id).bind(purchased).execute(&mut **tx).await?;
    Ok(Some(remaining_period(tx, store, env, sub).await?))
}

/// A known transaction a store expiry ended in a complete history. Replaying
/// its receipt is not a new payment.
pub(super) async fn transaction_expired(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
    state: &State,
    evidence: &StoreEvidence,
) -> Result<bool> {
    if !state.history_reconciled || evidence.current_state_verified {
        return Ok(false);
    }
    Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM store_paid_transactions WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND transaction_id=$4 AND NOT paid_verified)")
        .bind(store).bind(env).bind(sub).bind(&evidence.transaction_id).fetch_one(&mut **tx).await?)
}

/// A fresh provider lookup of the current paid entitlement, not another signed
/// historical receipt, explicitly reconciles a legacy history. Unknown old
/// periods remain ineligible; a known reversal is never erased.
pub(super) async fn reconcile_history(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
    state: &State,
    evidence: &StoreEvidence,
) -> Result<bool> {
    if state.history_reconciled {
        return Ok(true);
    }
    if !evidence.current_state_verified || evidence.transaction_id.is_none() {
        return Ok(false);
    }
    sqlx::query("UPDATE store_paid_transactions SET paid_verified=FALSE WHERE store=$1 AND environment=$2 AND subscription_ref=$3")
        .bind(store).bind(env).bind(sub).execute(&mut **tx).await?;
    sqlx::query("UPDATE store_subscription_state SET history_reconciled=TRUE,history_cutoff_at=GREATEST(history_cutoff_at,NOW()) WHERE store=$1 AND environment=$2 AND subscription_ref=$3")
        .bind(store).bind(env).bind(sub).execute(&mut **tx).await?;
    Ok(true)
}

pub(super) async fn reconcile_paid_state(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
) -> Result<()> {
    sqlx::query("UPDATE store_subscription_state SET terminal_at=NULL,last_transaction_id=(SELECT transaction_id FROM store_paid_transactions WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND reversed_at IS NULL AND paid_verified AND expires_at>NOW() ORDER BY purchased_at DESC NULLS LAST,transaction_id LIMIT 1),last_purchase_at=(SELECT MAX(purchased_at) FROM store_paid_transactions WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND reversed_at IS NULL AND paid_verified AND expires_at>NOW()) WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND history_reconciled")
        .bind(store).bind(env).bind(sub).execute(&mut **tx).await?;
    Ok(())
}
#[allow(clippy::too_many_arguments)]
pub(super) async fn advance(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
    evidence: &StoreEvidence,
    terminal: bool,
    renewal_disabled: bool,
    restoring: bool,
) -> Result<()> {
    sqlx::query("UPDATE store_subscription_state SET last_effective_at=GREATEST(last_effective_at,$4),last_transaction_id=COALESCE($5,last_transaction_id),last_purchase_at=GREATEST(last_purchase_at,$6),terminal_at=CASE WHEN $7 THEN GREATEST(terminal_at,COALESCE($4,NOW())) WHEN $9 THEN NULL ELSE terminal_at END,renewal_disabled=$8 WHERE store=$1 AND environment=$2 AND subscription_ref=$3")
        .bind(store).bind(env).bind(sub).bind(evidence.effective_at).bind(&evidence.transaction_id)
        .bind(evidence.purchased_at).bind(terminal).bind(renewal_disabled).bind(restoring)
        .execute(&mut **tx).await?;
    Ok(())
}
