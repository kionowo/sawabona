//! Subscription-scoped accounting with durable, immutable provider operations.
use crate::{error::ApiError, state::AppState};
use actix_web::HttpRequest;
use chrono::{DateTime, Utc};
use sawabona_core::{
    error::{Error, Result},
    services::payments::{PaymentProviderTrait, UsageReport, UsageSettlement},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{PgPool, Postgres};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Scope {
    pub tenant_id: String,
    pub provider: String,
    pub subscription_ref: String,
    pub provider_account: String,
    pub environment: String,
    pub product_id: Uuid,
    pub product_slug: String,
    pub plan_slug: String,
}
const CANDIDATES:&str="SELECT DISTINCT * FROM (
    SELECT l.tenant_id,s.provider,s.subscription_ref,s.provider_account,l.environment,l.product_id,p.slug AS product_slug,pl.slug AS plan_slug
    FROM license_subscriptions s JOIN licenses l ON l.id=s.license_id JOIN products p ON p.id=l.product_id JOIN plans pl ON pl.id=l.plan_id
    UNION ALL
    SELECT r.tenant_id,s.provider,s.subscription_ref,s.provider_account,r.environment,r.product_id,p.slug AS product_slug,pl.slug AS plan_slug
    FROM usage_right_subscriptions s JOIN usage_rights r ON r.id=s.usage_right_id JOIN products p ON p.id=r.product_id JOIN plans pl ON pl.id=r.plan_id
) scopes WHERE tenant_id=$1 AND provider=$2 AND ($3::text IS NULL OR subscription_ref=$3) AND ($4::text IS NULL OR product_slug=$4)";
async fn candidates<'e, E: sqlx::Executor<'e, Database = Postgres>>(
    executor: E,
    tenant: &str,
    provider: &str,
    subscription: Option<&str>,
    product: Option<&str>,
) -> Result<Vec<Scope>> {
    Ok(sqlx::query_as(CANDIDATES)
        .bind(tenant)
        .bind(provider)
        .bind(subscription)
        .bind(product)
        .fetch_all(executor)
        .await?)
}
pub async fn internal_scopes(
    pool: &PgPool,
    tenant: &str,
    provider: &str,
    subscription: Option<&str>,
    product: Option<&str>,
) -> Result<Vec<Scope>> {
    candidates(pool, tenant, provider, subscription, product).await
}
pub async fn resolve(
    req: &HttpRequest,
    state: &AppState,
    tenant: &str,
    provider: &str,
    subscription: Option<&str>,
    product: Option<&str>,
) -> std::result::Result<Scope, ApiError> {
    let mut rows = candidates(state.db(), tenant, provider, subscription, product)
        .await
        .map_err(ApiError::from)?;
    if rows.is_empty() {
        return Err(ApiError::NotFound(
            "No subscription matches this tenant and product".into(),
        ));
    }
    if rows.len() > 1 {
        use actix_web::HttpMessage;
        if let Some(environment) = req
            .extensions()
            .get::<crate::middleware::auth::RequestEnvironment>()
        {
            rows.retain(|scope| scope.environment == environment.0);
            if rows.is_empty() {
                return Err(ApiError::Forbidden(
                    "This API key may not access another environment".into(),
                ));
            }
        }
    }
    if rows.len() != 1 {
        return Err(ApiError::Conflict(
            "Multiple subscriptions or products match; specify subscription_ref and product".into(),
        ));
    }
    let scope = rows.remove(0);
    crate::middleware::tenant::enforce_tenant_ownership(req, &scope.tenant_id)?;
    crate::middleware::enforce_product_scope(req, state, scope.product_id).await?;
    crate::middleware::auth::enforce_license_environment(req, &scope.environment)?;
    if matches!(scope.provider_account.as_str(), "@legacy" | "@unreconciled") {
        return Err(ApiError::Conflict(
            "The subscription collecting account requires reconciliation".into(),
        ));
    }
    Ok(scope)
}
impl Scope {
    pub fn key(&self, meter: &str, period: &str) -> String {
        sawabona_core::crypto::sha256_hex(
            serde_json::json!([
                self.tenant_id,
                self.provider,
                self.subscription_ref,
                self.provider_account,
                self.environment,
                self.product_id,
                meter,
                period
            ])
            .to_string()
            .as_bytes(),
        )
    }
    fn price(&self, meter: &str) -> String {
        format!(
            "{meter}_{}",
            self.plan_slug.rsplit('_').next().unwrap_or(&self.plan_slug)
        )
    }
}
#[derive(Debug, Serialize)]
pub struct Summary {
    pub reported_total: u64,
    pub reserved_total: u64,
    pub settled_total: u64,
    pub block_size: u64,
    pub pending: bool,
}
pub async fn summary(pool: &PgPool, key: &str) -> Result<Summary> {
    let row:Option<(i64,i64,i64,i64,bool)>=sqlx::query_as("SELECT reported_total,reserved_total,settled_total,block_size,
        EXISTS(SELECT 1 FROM metered_usage_operations WHERE scope_key=$1 AND status<>'applied') FROM metered_usage_reports WHERE scope_key=$1")
        .bind(key).fetch_optional(pool).await?;
    let (reported, reserved, settled, block, pending) = row.unwrap_or((0, 0, 0, 1, false));
    Ok(Summary {
        reported_total: reported.max(0) as u64,
        reserved_total: reserved.max(0) as u64,
        settled_total: settled.max(0) as u64,
        block_size: block.max(1) as u64,
        pending,
    })
}

/// Reserve a non-overlapping report or settlement range under a row lock.
pub async fn reserve(
    pool: &PgPool,
    scope: &Scope,
    meter: &str,
    period: &str,
    quantity: Option<u64>,
    block_size: Option<u64>,
    immediate: bool,
) -> Result<Option<Uuid>> {
    if meter.is_empty()
        || meter.len() > 128
        || period.is_empty()
        || period.len() > 16
        || quantity.is_some_and(|n| n > i64::MAX as u64)
        || block_size.is_some_and(|n| n == 0 || n > i64::MAX as u64)
    {
        return Err(Error::ValidationError(
            "Invalid meter, period, quantity or block size".into(),
        ));
    }
    let key = scope.key(meter, period);
    let mut tx = pool.begin().await?;
    // Legacy totals are preserved; current subscriptions cannot prove their historical identity.
    let legacy:Option<bool>=sqlx::query_scalar("SELECT TRUE FROM metered_usage_reports WHERE tenant_id=$1 AND provider=$2 AND meter=$3 AND period=$4 AND subscription_ref='' FOR UPDATE")
        .bind(&scope.tenant_id).bind(&scope.provider).bind(meter).bind(period).fetch_optional(&mut *tx).await?;
    if legacy.is_some() {
        return Err(Error::ValidationError("Legacy metered totals have no verified subscription/account/environment identity; reconcile them explicitly before billing".into()));
    }
    // Only a usage report establishes accounting and its immutable block size.
    // A settlement of an absent period is a no-op, not a unit-sized report.
    if quantity.is_some() {
        sqlx::query("INSERT INTO metered_usage_reports(tenant_id,provider,subscription_ref,provider_account,environment,product_id,meter,period,scope_key,block_size)
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT DO NOTHING")
        .bind(&scope.tenant_id).bind(&scope.provider).bind(&scope.subscription_ref).bind(&scope.provider_account)
        .bind(&scope.environment).bind(scope.product_id).bind(meter).bind(period).bind(&key).bind(block_size.unwrap_or(1) as i64)
        .execute(&mut *tx).await?;
    }
    let row:Option<(i64,i64,i64)>=sqlx::query_as(
        "SELECT reserved_total,reserved_settled_total,block_size FROM metered_usage_reports WHERE scope_key=$1 FOR UPDATE"
    ).bind(&key).fetch_optional(&mut *tx).await?;
    let Some((reserved, settled, block)) = row else {
        tx.commit().await?;
        return Ok(None);
    };
    if block_size.is_some_and(|n| n != block as u64) {
        return Err(Error::ValidationError(
            "The block size cannot change inside a billing period".into(),
        ));
    }
    let (kind, from, to) = match quantity {
        Some(total) => ("report", reserved, total as i64),
        None => ("settle", settled, reserved),
    };
    if to <= from
        || (kind == "settle"
            && (to as u64).div_ceil(block as u64) <= (from as u64).div_ceil(block as u64))
    {
        tx.commit().await?;
        return Ok(None);
    }
    let id = Uuid::new_v4();
    let payload = if kind == "report" {
        serde_json::to_value(UsageReport {
            subscription_ref: scope.subscription_ref.clone(),
            meter: meter.into(),
            quantity: to as u64,
            already_reported: from as u64,
            period: period.into(),
            idempotency_key: format!("usage:{id}"),
            price_lookup_key: Some(scope.price(meter)),
        })
    } else {
        serde_json::to_value(UsageSettlement {
            subscription_ref: scope.subscription_ref.clone(),
            price_lookup_key: scope.price(meter),
            blocks: (to as u64).div_ceil(block as u64) - (from as u64).div_ceil(block as u64),
            immediate,
            reference: format!("usage:{id}"),
        })
    }
    .map_err(|e| Error::InternalError(e.to_string()))?;
    sqlx::query("INSERT INTO metered_usage_operations(id,scope_key,scope,kind,from_total,to_total,payload) VALUES($1,$2,$3,$4,$5,$6,$7)")
        .bind(id).bind(&key).bind(serde_json::to_value(scope).map_err(|e|Error::InternalError(e.to_string()))?)
        .bind(kind).bind(from).bind(to).bind(payload).execute(&mut *tx).await?;
    let update = if kind == "report" {
        "UPDATE metered_usage_reports SET reserved_total=$2,updated_at=NOW() WHERE scope_key=$1"
    } else {
        "UPDATE metered_usage_reports SET reserved_settled_total=$2,updated_at=NOW() WHERE scope_key=$1"
    };
    sqlx::query(update)
        .bind(&key)
        .bind(to)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(Some(id))
}

#[derive(sqlx::FromRow)]
struct Operation {
    id: Uuid,
    kind: String,
    to_total: i64,
    payload: Value,
    status: String,
    lease_until: Option<DateTime<Utc>>,
    created_at: DateTime<Utc>,
    attempts: i32,
}
/// Dispatch oldest-first. A lease fences replicas; provider calls happen outside SQL transactions.
pub async fn drain(
    pool: &PgPool,
    key: &str,
    provider: &dyn PaymentProviderTrait,
) -> Result<Summary> {
    for _ in 0..32 {
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT scope_key FROM metered_usage_reports WHERE scope_key=$1 FOR UPDATE")
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;
        let op:Option<Operation>=sqlx::query_as("SELECT id,kind,to_total,payload,status,lease_until,created_at,attempts FROM metered_usage_operations WHERE scope_key=$1 AND status<>'applied' ORDER BY sequence LIMIT 1 FOR UPDATE")
            .bind(key).fetch_optional(&mut *tx).await?;
        let Some(op) = op else {
            tx.commit().await?;
            break;
        };
        if op.status == "ambiguous" {
            return Err(Error::InternalError(format!(
                "usage_operation_ambiguous: {} requires provider reconciliation",
                op.id
            )));
        }
        if op.lease_until.is_some_and(|until| until > Utc::now()) {
            tx.commit().await?;
            break;
        }
        let replay_safe = (op.kind == "report" && provider.usage_report_is_side_effect_free())
            || provider
                .usage_retry_window_secs()
                .is_some_and(|window| (Utc::now() - op.created_at).num_seconds() < window as i64);
        if op.attempts > 0 && !replay_safe {
            sqlx::query("UPDATE metered_usage_operations SET status='ambiguous',last_error='Uncertain dispatch cannot be safely retried' WHERE id=$1")
                .bind(op.id).execute(&mut *tx).await?;
            tx.commit().await?;
            return Err(Error::InternalError(format!(
                "usage_operation_ambiguous: {} requires provider reconciliation",
                op.id
            )));
        }
        let lease = Uuid::new_v4();
        sqlx::query("UPDATE metered_usage_operations SET status='dispatching',lease_token=$2,lease_until=NOW()+INTERVAL '2 minutes',attempts=attempts+1 WHERE id=$1")
            .bind(op.id).bind(lease).execute(&mut *tx).await?;
        tx.commit().await?;
        let outcome = if op.kind == "report" {
            let report: UsageReport = serde_json::from_value(op.payload)
                .map_err(|e| Error::InternalError(e.to_string()))?;
            provider.report_usage(&report).await
        } else {
            let settlement: UsageSettlement = serde_json::from_value(op.payload)
                .map_err(|e| Error::InternalError(e.to_string()))?;
            provider.settle_usage(&settlement).await
        };
        if let Err(error) = outcome {
            let retry = replay_safe;
            sqlx::query("UPDATE metered_usage_operations SET status=$3,last_error=$4,lease_until=NOW()+INTERVAL '30 seconds' WHERE id=$1 AND lease_token=$2")
                .bind(op.id).bind(lease).bind(if retry {"pending"} else {"ambiguous"}).bind(error.to_string()).execute(pool).await?;
            return Err(error);
        }
        // The operation result and accounting counters commit together. A DB error
        // leaves the original immutable operation for a safe replay/reconciliation.
        let mut tx = pool.begin().await?;
        sqlx::query("SELECT scope_key FROM metered_usage_reports WHERE scope_key=$1 FOR UPDATE")
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;
        let applied=sqlx::query("UPDATE metered_usage_operations SET status='applied',applied_at=NOW(),lease_until=NULL,last_error=NULL WHERE id=$1 AND lease_token=$2 AND status='dispatching'")
            .bind(op.id).bind(lease).execute(&mut *tx).await?.rows_affected();
        if applied != 1 {
            return Err(Error::InternalError(
                "Usage dispatch lease was superseded".into(),
            ));
        }
        let update = if op.kind == "report" {
            "UPDATE metered_usage_reports SET reported_total=GREATEST(reported_total,$2),updated_at=NOW() WHERE scope_key=$1"
        } else {
            "UPDATE metered_usage_reports SET settled_total=GREATEST(settled_total,$2),updated_at=NOW() WHERE scope_key=$1"
        };
        sqlx::query(update)
            .bind(key)
            .bind(op.to_total)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    summary(pool, key).await
}

pub async fn recover(state: &AppState) -> Result<()> {
    let rows:Vec<(String,Value)>=sqlx::query_as("SELECT DISTINCT scope_key,scope FROM metered_usage_operations WHERE status IN ('pending','dispatching') AND (lease_until IS NULL OR lease_until<NOW()) LIMIT 64")
        .fetch_all(state.db()).await?;
    for (key, data) in rows {
        let scope: Scope =
            serde_json::from_value(data).map_err(|e| Error::InternalError(e.to_string()))?;
        let provider = sawabona_core::services::payments::PaymentProvider::ALL
            .iter()
            .find(|provider| format!("{provider:?}") == scope.provider)
            .copied()
            .ok_or_else(|| Error::ValidationError("Unknown usage-operation provider".into()))?;
        let factory = sawabona_core::services::payments::factory::PaymentProviderFactory::new(
            state.db().clone(),
        );
        match factory
            .get_provider_for_recorded_account(provider, &scope.provider_account)
            .await
        {
            Ok(provider) => {
                if provider
                    .is_test_mode()
                    .is_some_and(|test| test != (scope.environment == "test"))
                {
                    continue;
                }
                if let Err(e) = drain(state.db(), &key, provider.as_ref()).await {
                    tracing::warn!("Usage recovery for {key}: {e}");
                }
            }
            Err(e) => tracing::warn!("Usage recovery account {}: {e}", scope.provider_account),
        }
    }
    Ok(())
}

pub fn spawn_recovery(state: AppState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Err(error) = recover(&state).await {
                tracing::warn!("Metered-usage recovery: {error}");
            }
        }
    });
}
