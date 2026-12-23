//! Apply authenticated store events in one serialized, durable transaction.
use super::{lifecycle, NotificationKind, StoreNotification, VerifiedPurchase};
use crate::db::repositories::usage_right_repository::StorePaidPeriod;
use crate::db::repositories::{StoreRepository, UsageRightRepository};
use crate::error::{Error, Result};
use crate::models::license::LicenseStatus;
use crate::models::{UsageRight, WebhookEventType};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    Changed(Uuid, NotificationKind),
    NoRight,
    Nothing,
    RenewalWithoutPeriod(Uuid),
}

/// Resolve a new authenticated SKU or retain the immutable association already
/// stored for this transaction. Never substitute the aggregate right's plan.
async fn association(
    tx: &mut Transaction<'_, Postgres>,
    store: &str,
    env: &str,
    sub: &str,
    transaction: Option<&str>,
    sku: Option<&str>,
    expires: chrono::DateTime<chrono::Utc>,
) -> Result<StorePaidPeriod> {
    let known: Option<(Uuid,Uuid,String)> = sqlx::query_as("SELECT product_id,plan_id,store_product_id FROM store_paid_transactions WHERE store=$1 AND environment=$2 AND subscription_ref=$3 AND transaction_id=$4 AND product_id IS NOT NULL AND plan_id IS NOT NULL AND store_product_id IS NOT NULL")
        .bind(store).bind(env).bind(sub).bind(transaction).fetch_optional(&mut **tx).await?;
    if let Some((product_id, plan_id, store_product_id)) = known {
        if sku.is_some_and(|value| value != store_product_id) {
            return Err(Error::ValidationError(
                "Store transaction conflicts with its authenticated product".into(),
            ));
        }
        return Ok(StorePaidPeriod {
            product_id,
            plan_id,
            store_product_id,
            expires_at: expires,
        });
    }
    let sku = sku.ok_or_else(|| {
        Error::ValidationError(
            "New renewal transaction requires an authenticated store product identity".into(),
        )
    })?;
    let (product_id,plan_id):(Uuid,Uuid) = sqlx::query_as("SELECT m.product_id,m.plan_id FROM store_product_mappings m JOIN plans p ON p.id=m.plan_id AND p.product_id=m.product_id WHERE m.store=$1 AND m.store_product_id=$2 AND m.is_current")
        .bind(store).bind(sku).fetch_optional(&mut **tx).await?
        .ok_or_else(|| Error::NotFound(format!("Store product '{sku}' has no coherent current mapping; map it through /api/v1/admin/stores/{store}/products")))?;
    Ok(StorePaidPeriod {
        product_id,
        plan_id,
        store_product_id: sku.into(),
        expires_at: expires,
    })
}

/// Internal reconciliation entry point: callers must obtain fresh authoritative
/// current-paid-state evidence from the provider, not merely verify an old JWS.
/// StoreEvidence is not deserialized from client requests.
pub async fn reconcile_verified_purchase(
    pool: &PgPool,
    tenant: &str,
    verified: &VerifiedPurchase,
) -> Result<Uuid> {
    if !verified.evidence.current_state_verified || verified.evidence.transaction_id.is_none() {
        return Err(Error::ValidationError(
            "Historical reconciliation requires a provider-verified current paid transaction"
                .into(),
        ));
    }
    apply_purchase(pool, tenant, verified).await
}

/// Snapshot the right and its announcement before the business transaction commits.
pub async fn announce_right_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    event: WebhookEventType,
    renewal_disabled: bool,
) -> Result<()> {
    let right: UsageRight = sqlx::query_as("SELECT * FROM usage_rights WHERE id=$1")
        .bind(id)
        .fetch_one(&mut **tx)
        .await?;
    let (product_slug,plan_slug,plan_tier,plan_name):(String,String,String,String)=
        sqlx::query_as("SELECT p.slug,pl.slug,pl.tier,pl.name FROM products p JOIN plans pl ON pl.id=$2 WHERE p.id=$1")
        .bind(right.product_id).bind(right.plan_id).fetch_one(&mut **tx).await?;
    crate::webhooks::enqueue_event_in_tx(tx,event,right.product_id,&right.tenant_id,serde_json::json!({
        "right_id":right.id,"tenant_id":right.tenant_id,"product_slug":product_slug,
        "plan_id":right.plan_id,"plan_slug":plan_slug,"plan_tier":plan_tier,"plan_name":plan_name,
        "status":right.status.to_string(),"reason":right.refusal_reason(),"expires_at":right.expires_at,
        "environment":right.environment,"renewal_disabled":renewal_disabled,
    })).await?;
    Ok(())
}

pub async fn apply_purchase(
    pool: &PgPool,
    tenant: &str,
    verified: &VerifiedPurchase,
) -> Result<Uuid> {
    apply_purchase_for(pool, tenant, verified, None).await
}

/// [`apply_purchase`], for a caller confined to some products.
///
/// `allowed` is the caller's product scope: the purchase is applied only when
/// the product it resolves to — through the mapping, or through the
/// association already pinned for this transaction — is one of them. The
/// check is made on the SAME resolution the transaction then uses, inside it,
/// so what was authorised is what is written. `None` is an unconfined caller.
pub async fn apply_purchase_for(
    pool: &PgPool,
    tenant: &str,
    verified: &VerifiedPurchase,
    allowed: Option<&[Uuid]>,
) -> Result<Uuid> {
    let store = verified.store.as_str();
    let env = if verified.live { "live" } else { "test" };
    if verified.evidence.current_state_verified && verified.expires_at <= chrono::Utc::now() {
        return Err(Error::ValidationError(
            "Current paid-state reconciliation requires an unexpired entitlement".into(),
        ));
    }
    let mut tx = pool.begin().await?;
    let state = lifecycle::lock(&mut tx, store, env, &verified.subscription_ref).await?;
    let existing =
        StoreRepository::right_for_subscription(&mut *tx, store, &verified.subscription_ref)
            .await?;
    if existing
        .as_ref()
        .is_some_and(|right| right.tenant_id != tenant || right.environment != env)
    {
        return Err(Error::ValidationError(format!("{} subscription {} already pays for account {}; it cannot be claimed by another account or environment",
            store,verified.subscription_ref,existing.as_ref().unwrap().tenant_id)));
    }
    let terminal = state.terminal_at.or_else(|| {
        existing
            .as_ref()
            .filter(|r| r.status != LicenseStatus::Active)
            .map(|r| r.updated_at)
    });
    let restoring = terminal.is_some();
    let reconciled = lifecycle::reconcile_history(
        &mut tx,
        store,
        env,
        &verified.subscription_ref,
        &state,
        &verified.evidence,
    )
    .await?;
    if !reconciled && terminal.is_some() {
        return Err(Error::ValidationError(
            "A refunded or ended store right requires a newer authoritative purchase".into(),
        ));
    }
    let incoming = association(
        &mut tx,
        store,
        env,
        &verified.subscription_ref,
        verified.evidence.transaction_id.as_deref(),
        Some(&verified.store_product_id),
        verified.expires_at,
    )
    .await?;
    if existing
        .as_ref()
        .is_some_and(|right| right.product_id != incoming.product_id)
    {
        return Err(Error::ValidationError(
            "A store subscription cannot move between products".into(),
        ));
    }
    // A key confined to product A records purchases of A and nothing else —
    // whatever the receipt, however genuine. Refused before anything is
    // written, with the transaction rolled back by the return.
    if allowed.is_some_and(|scope| !scope.contains(&incoming.product_id)) {
        return Err(Error::AuthorizationError(format!(
            "This API key may not record purchases of store product '{}': it maps to a \
             product outside the key's scope",
            incoming.store_product_id
        )));
    }
    let paid_period = lifecycle::paid_period(
        &mut tx,
        store,
        env,
        &verified.subscription_ref,
        &verified.evidence,
        verified.expires_at,
        incoming.product_id,
        incoming.plan_id,
        &incoming.store_product_id,
        reconciled,
    )
    .await?;
    if paid_period.is_none()
        && terminal.is_some_and(|time| !state.may_restore(&verified.evidence, time))
    {
        return Err(Error::ValidationError("A terminal right requires a reconciled paid transaction or authoritative restoration evidence".into()));
    }
    let id = verified.evidence.event_id.clone().unwrap_or_else(|| {
        format!(
            "purchase:{}:{}",
            verified.subscription_ref, verified.expires_at
        )
    });
    let fresh = lifecycle::record(
        &mut tx,
        store,
        env,
        &verified.subscription_ref,
        &format!("purchase:{id}"),
        "purchase",
        &verified.evidence,
    )
    .await?;
    if let Some(right) = &existing {
        if !fresh
            || (paid_period.is_none() && !restoring && state.stale(&verified.evidence))
            || (paid_period.is_none() && !restoring && verified.expires_at <= right.expires_at)
        {
            let id = right.id;
            tx.commit().await?;
            return Ok(id);
        }
    }
    let period = paid_period.clone().unwrap_or(incoming);
    let right_id = UsageRightRepository::grant_store_in_tx(
        &mut tx,
        tenant,
        &period,
        env,
        store,
        restoring,
        paid_period.is_some(),
    )
    .await?;
    StoreRepository::link_in_tx(
        &mut tx,
        right_id,
        store,
        &verified.subscription_ref,
        &period.store_product_id,
    )
    .await?;
    lifecycle::advance(
        &mut tx,
        store,
        env,
        &verified.subscription_ref,
        &verified.evidence,
        false,
        false,
        restoring,
    )
    .await?;
    if paid_period.is_some() {
        lifecycle::reconcile_paid_state(&mut tx, store, env, &verified.subscription_ref).await?;
    }
    announce_right_in_tx(&mut tx, right_id, WebhookEventType::RightCreated, false).await?;
    tx.commit().await?;
    Ok(right_id)
}

pub async fn apply_notification(pool: &PgPool, note: &StoreNotification) -> Result<Applied> {
    let store = note.store.as_str();
    let env = if note.live { "live" } else { "test" };
    if note.kind == NotificationKind::Renewed
        && note.evidence.current_state_verified
        && note
            .expires_at
            .is_some_and(|expires| expires <= chrono::Utc::now())
    {
        return Err(Error::ValidationError(
            "Current paid-state reconciliation requires an unexpired entitlement".into(),
        ));
    }
    let mut tx = pool.begin().await?;
    let state = lifecycle::lock(&mut tx, store, env, &note.subscription_ref).await?;
    let right = StoreRepository::right_for_subscription(&mut *tx, store, &note.subscription_ref)
        .await?
        .filter(|r| r.environment == env);
    let event_id = note.evidence.event_id.clone().unwrap_or_else(|| {
        format!(
            "note:{:?}:{}:{:?}",
            note.kind, note.subscription_ref, note.expires_at
        )
    });
    // Refunds reverse a paid transaction, not a renewal preference. Never
    // discard one merely because a later preference or signature was observed.
    let stale = match note.kind {
        NotificationKind::Cancelled => state.preference_stale(&note.evidence),
        NotificationKind::Refunded => false,
        NotificationKind::Expired => state.superseded(&note.evidence),
        NotificationKind::Renewed => {
            note.evidence.transaction_id.is_none() && state.stale(&note.evidence)
        }
        NotificationKind::Noop => false,
    };
    if stale {
        // Do not permanently consume an event that was not applied.
        tx.commit().await?;
        return Ok(Applied::Nothing);
    }
    if !lifecycle::record(
        &mut tx,
        store,
        env,
        &note.subscription_ref,
        &event_id,
        &format!("{:?}", note.kind),
        &note.evidence,
    )
    .await?
    {
        tx.commit().await?;
        return Ok(Applied::Nothing);
    }
    let terminal = matches!(
        note.kind,
        NotificationKind::Refunded | NotificationKind::Expired
    );
    // Some(_) means the event's scope is a known transaction: a refund of it,
    // or the expiry of a transaction this complete history already holds.
    let reversed_period = match note.kind {
        NotificationKind::Refunded => {
            lifecycle::reverse_period(&mut tx, store, env, &note.subscription_ref, &note.evidence)
                .await?
        }
        NotificationKind::Expired => {
            lifecycle::expire_period(
                &mut tx,
                store,
                env,
                &note.subscription_ref,
                &state,
                &note.evidence,
            )
            .await?
        }
        _ => None,
    };
    let Some(right) = right else {
        // Same policy as the branch below: a terminal event whose scope cannot
        // be established quarantines the history, unless it is superseded.
        if terminal && reversed_period.is_none() {
            if state.superseded(&note.evidence) {
                tx.rollback().await?;
                return Ok(Applied::Nothing);
            }
            lifecycle::invalidate_history(
                &mut tx,
                store,
                env,
                &note.subscription_ref,
                &note.evidence,
            )
            .await?;
        }
        if note.kind == NotificationKind::Cancelled {
            lifecycle::advance_preference(&mut tx, store, env, &note.subscription_ref).await?;
        } else if note.kind != NotificationKind::Noop {
            lifecycle::advance(
                &mut tx,
                store,
                env,
                &note.subscription_ref,
                &note.evidence,
                terminal,
                note.kind == NotificationKind::Cancelled,
                false,
            )
            .await?;
        }
        tx.commit().await?;
        return Ok(Applied::NoRight);
    };
    let outcome = match note.kind {
        NotificationKind::Noop => Applied::Nothing,
        NotificationKind::Renewed => {
            let Some(expires) = note.expires_at else {
                return Ok(Applied::RenewalWithoutPeriod(right.id));
            };
            if lifecycle::transaction_reversed(
                &mut tx,
                store,
                env,
                &note.subscription_ref,
                &note.evidence,
            )
            .await?
                || lifecycle::transaction_expired(
                    &mut tx,
                    store,
                    env,
                    &note.subscription_ref,
                    &state,
                    &note.evidence,
                )
                .await?
            {
                tx.rollback().await?;
                return Ok(Applied::Nothing);
            }
            let previous_terminal = state
                .terminal_at
                .or_else(|| (right.status != LicenseStatus::Active).then_some(right.updated_at));
            let reconciled = lifecycle::reconcile_history(
                &mut tx,
                store,
                env,
                &note.subscription_ref,
                &state,
                &note.evidence,
            )
            .await?;
            if !reconciled && previous_terminal.is_some() {
                tx.rollback().await?;
                return Ok(Applied::Nothing);
            }
            let incoming = if note.evidence.transaction_id.is_some() {
                association(
                    &mut tx,
                    store,
                    env,
                    &note.subscription_ref,
                    note.evidence.transaction_id.as_deref(),
                    note.evidence.store_product_id.as_deref(),
                    expires,
                )
                .await?
            } else {
                StorePaidPeriod {
                    product_id: right.product_id,
                    plan_id: right.plan_id,
                    expires_at: expires,
                    store_product_id: String::new(),
                }
            };
            if incoming.product_id != right.product_id {
                return Err(Error::ValidationError(
                    "A store renewal cannot move between products".into(),
                ));
            }
            let paid_period = lifecycle::paid_period(
                &mut tx,
                store,
                env,
                &note.subscription_ref,
                &note.evidence,
                expires,
                incoming.product_id,
                incoming.plan_id,
                &incoming.store_product_id,
                reconciled,
            )
            .await?;
            if paid_period.is_none()
                && (previous_terminal.is_some_and(|time| !state.may_restore(&note.evidence, time))
                    || (previous_terminal.is_none() && expires < right.expires_at))
            {
                tx.rollback().await?;
                return Ok(Applied::Nothing);
            }
            let period = paid_period.clone().unwrap_or(incoming);
            let id = UsageRightRepository::grant_store_in_tx(
                &mut tx,
                &right.tenant_id,
                &period,
                env,
                store,
                previous_terminal.is_some(),
                paid_period.is_some(),
            )
            .await?;
            if !period.store_product_id.is_empty() {
                StoreRepository::link_in_tx(
                    &mut tx,
                    id,
                    store,
                    &note.subscription_ref,
                    &period.store_product_id,
                )
                .await?;
            }
            lifecycle::advance(
                &mut tx,
                store,
                env,
                &note.subscription_ref,
                &note.evidence,
                false,
                false,
                previous_terminal.is_some(),
            )
            .await?;
            if paid_period.is_some() {
                lifecycle::reconcile_paid_state(&mut tx, store, env, &note.subscription_ref)
                    .await?;
            }
            announce_right_in_tx(&mut tx, id, WebhookEventType::RightCreated, false).await?;
            Applied::Changed(id, note.kind)
        }
        NotificationKind::Cancelled => {
            lifecycle::advance_preference(&mut tx, store, env, &note.subscription_ref).await?;
            // Renewal preference does not revoke the already-paid period.
            announce_right_in_tx(&mut tx, right.id, WebhookEventType::RightCreated, true).await?;
            Applied::Changed(right.id, note.kind)
        }
        NotificationKind::Refunded | NotificationKind::Expired => {
            if let Some(Some(ref period)) = reversed_period {
                // Remove the reversed transaction's contribution even when the
                // newer purchase arrived while the aggregate was still active.
                let changed = right.status != LicenseStatus::Active
                    || right.expires_at != period.expires_at
                    || right.plan_id != period.plan_id;
                UsageRightRepository::grant_store_in_tx(
                    &mut tx,
                    &right.tenant_id,
                    period,
                    env,
                    store,
                    right.status != LicenseStatus::Active,
                    true,
                )
                .await?;
                StoreRepository::link_in_tx(
                    &mut tx,
                    right.id,
                    store,
                    &note.subscription_ref,
                    &period.store_product_id,
                )
                .await?;
                lifecycle::reconcile_paid_state(&mut tx, store, env, &note.subscription_ref)
                    .await?;
                if changed {
                    announce_right_in_tx(
                        &mut tx,
                        right.id,
                        WebhookEventType::RightCreated,
                        state.renewal_disabled,
                    )
                    .await?;
                }
                tx.commit().await?;
                return Ok(if changed {
                    Applied::Changed(right.id, note.kind)
                } else {
                    Applied::Nothing
                });
            }
            if reversed_period.is_none() && state.superseded(&note.evidence) {
                // No transaction identity: do not pretend this event was applied.
                tx.rollback().await?;
                return Ok(Applied::Nothing);
            }
            let status = if note.kind == NotificationKind::Refunded {
                LicenseStatus::Revoked
            } else {
                LicenseStatus::Expired
            };
            // Only an event whose scope cannot be established quarantines the
            // history; a known expiry keeps it so a newer purchase restores.
            if reversed_period.is_none() {
                lifecycle::invalidate_history(
                    &mut tx,
                    store,
                    env,
                    &note.subscription_ref,
                    &note.evidence,
                )
                .await?;
            }
            StoreRepository::end_by_subscription_in_tx(
                &mut tx,
                store,
                &note.subscription_ref,
                status,
            )
            .await?;
            lifecycle::advance(
                &mut tx,
                store,
                env,
                &note.subscription_ref,
                &note.evidence,
                true,
                state.renewal_disabled,
                false,
            )
            .await?;
            announce_right_in_tx(
                &mut tx,
                right.id,
                WebhookEventType::RightEnded,
                state.renewal_disabled,
            )
            .await?;
            Applied::Changed(right.id, note.kind)
        }
    };
    tx.commit().await?;
    Ok(outcome)
}
