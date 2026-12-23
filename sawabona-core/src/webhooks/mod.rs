//! Outgoing webhooks: event enqueue, HMAC signing, and the delivery worker.
//!
//! Business mutations call [`enqueue_event_in_tx`] before committing. Their
//! announcement obligation and matching `webhook_deliveries` commit together.
//! Missing subscribers leave a durable obligation. A background [`WebhookDispatcher`]
//! then claims due rows, POSTs the signed payload, and drives each to
//! `delivered` or `dead` with exponential backoff. Delivery is at-least-once;
//! consumers dedup on the event id (the `Sawabona-Event-Id` header / payload
//! `id`, stable across all endpoints for one logical event).
pub async fn enqueue_event(
    pool: &Pool<Postgres>,
    event_type: WebhookEventType,
    product_id: Uuid,
    tenant_id: &str,
    data: serde_json::Value,
) -> Result<usize> {
    let mut tx = pool.begin().await?;
    let count = enqueue_event_in_tx(&mut tx, event_type, product_id, tenant_id, data).await?;
    tx.commit().await?;
    Ok(count)
}

/// Persist the announcement in the same transaction as the business mutation.
/// A missing subscriber leaves an obligation for the dispatcher to expand later.
pub async fn enqueue_event_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    event_type: WebhookEventType,
    product_id: Uuid,
    tenant_id: &str,
    data: serde_json::Value,
) -> Result<usize> {
    let event_key = data["license_id"]
        .as_str()
        .zip(data["revision"].as_str())
        .map(|(id, revision)| format!("{}:{id}:{revision}", event_type.as_str()));
    match record_obligation(tx, event_type, product_id, tenant_id, data, event_key).await? {
        Some(event) => expand_obligation(tx, &event).await,
        None => Ok(0),
    }
}

/// Write the obligation under `event_key`, or nothing when that key is
/// already held. `None` is "announced before": the unique index on
/// `event_key` is what makes a replayed act announce once.
async fn record_obligation(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    event_type: WebhookEventType,
    product_id: Uuid,
    tenant_id: &str,
    data: serde_json::Value,
    event_key: Option<String>,
) -> Result<Option<WebhookEvent>> {
    let event = WebhookEvent {
        id: Uuid::new_v4(),
        event_type: event_type.as_str().into(),
        created_at: Utc::now(),
        product_id,
        tenant_id: tenant_id.into(),
        data,
    };
    let payload = serde_json::to_value(&event).map_err(|e| Error::InternalError(e.to_string()))?;
    let inserted=sqlx::query("INSERT INTO webhook_event_obligations(id,event_type,product_id,tenant_id,payload,created_at,event_key) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(event_key) DO NOTHING")
        .bind(event.id).bind(&event.event_type).bind(product_id).bind(tenant_id)
        .bind(payload).bind(event.created_at).bind(event_key).execute(&mut **tx).await?.rows_affected();
    Ok((inserted > 0).then_some(event))
}

async fn expand_obligation(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    event: &WebhookEvent,
) -> Result<usize> {
    let endpoints = WebhookEndpointRepository::find_matching(
        &mut **tx,
        event.product_id,
        &event.tenant_id,
        &event.event_type,
    )
    .await?;
    if endpoints.is_empty() {
        sqlx::query("UPDATE webhook_event_obligations SET next_attempt_at=NOW()+INTERVAL '1 minute' WHERE id=$1")
            .bind(event.id).execute(&mut **tx).await?;
        return Ok(0);
    }
    let payload = serde_json::to_value(event).map_err(|e| Error::InternalError(e.to_string()))?;
    let now = Utc::now();
    let deliveries: Vec<_> = endpoints
        .iter()
        .map(|endpoint| WebhookDelivery {
            id: Uuid::new_v4(),
            endpoint_id: endpoint.id,
            event_id: event.id,
            event_type: event.event_type.clone(),
            payload: payload.clone(),
            status: delivery_status::PENDING.into(),
            attempts: 0,
            next_attempt_at: now,
            last_error: None,
            response_status: None,
            created_at: now,
            updated_at: now,
            delivered_at: None,
        })
        .collect();
    WebhookDeliveryRepository::enqueue_batch_in_tx(tx, &deliveries).await?;
    sqlx::query("UPDATE webhook_event_obligations SET expanded_at=NOW() WHERE id=$1")
        .bind(event.id)
        .execute(&mut **tx)
        .await?;
    Ok(deliveries.len())
}

/// Recover committed obligations after a restart or later subscriber setup.
pub async fn expand_pending_obligations(pool: &Pool<Postgres>, limit: i64) -> Result<usize> {
    let mut tx = pool.begin().await?;
    let rows:Vec<serde_json::Value>=sqlx::query_scalar(
        "SELECT payload FROM webhook_event_obligations WHERE expanded_at IS NULL AND next_attempt_at<=NOW() ORDER BY next_attempt_at FOR UPDATE SKIP LOCKED LIMIT $1"
    ).bind(limit.clamp(1,1000)).fetch_all(&mut *tx).await?;
    let mut count = 0;
    for row in rows {
        let event: WebhookEvent =
            serde_json::from_value(row).map_err(|e| Error::InternalError(e.to_string()))?;
        count += expand_obligation(&mut tx, &event).await?;
    }
    tx.commit().await?;
    Ok(count)
}
pub mod expiry;
pub mod ssrf;
#[allow(clippy::too_many_arguments)]
pub async fn enqueue_license_event_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    event: WebhookEventType,
    license: &crate::models::License,
    billing_interval: Option<&str>,
    duration_days: Option<i32>,
    payment: Option<serde_json::Value>,
    buyer_email: Option<&str>,
) -> Result<usize> {
    let data = license_event_data(
        tx,
        license,
        billing_interval,
        duration_days,
        payment,
        buyer_email,
    )
    .await?;
    enqueue_event_in_tx(tx, event, license.product_id, &license.tenant_id, data).await
}

/// Announce `license.suspended` for a licence this transaction has just
/// suspended, with the reason — `"subscription_ended"` from a provider's
/// terminal event.
///
/// The licence must be read back AFTER the suspension: its new `updated_at`
/// is the revision in the dedupe key, so the act announces once and a later,
/// separate suspension of the same licence (after a reactivation) announces
/// again.
pub async fn enqueue_license_suspended_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    license: &crate::models::License,
    reason: &str,
) -> Result<usize> {
    let mut data = license_event_data(tx, license, None, None, None, None).await?;
    data["reason"] = serde_json::json!(reason);
    data["superseded_by"] = serde_json::json!(superseding_license(tx, license, Utc::now()).await?);
    enqueue_event_in_tx(
        tx,
        WebhookEventType::LicenseSuspended,
        license.product_id,
        &license.tenant_id,
        data,
    )
    .await
}

/// The dedupe key of one expiry: the licence and the date it reached.
///
/// Whole seconds, floored — the sweep's SQL computes the same string with
/// `FLOOR(EXTRACT(EPOCH ...))`, and the two must agree to the character or
/// the sweep keeps picking a licence it has already announced.
pub fn license_expired_event_key(license_id: Uuid, expires_at: chrono::DateTime<Utc>) -> String {
    format!("license.expired:{license_id}:{}", expires_at.timestamp())
}

/// Announce `license.expired`, once per (licence, `expires_at`). Returns
/// whether this call is the one that announced it.
pub async fn enqueue_license_expired_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    license: &crate::models::License,
    now: chrono::DateTime<Utc>,
) -> Result<bool> {
    let mut data = license_event_data(tx, license, None, None, None, None).await?;
    data["reason"] = serde_json::json!("expired");
    data["superseded_by"] = serde_json::json!(superseding_license(tx, license, now).await?);
    let key = license_expired_event_key(license.id, license.expires_at);
    match record_obligation(
        tx,
        WebhookEventType::LicenseExpired,
        license.product_id,
        &license.tenant_id,
        data,
        Some(key),
    )
    .await?
    {
        Some(event) => {
            expand_obligation(tx, &event).await?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// The dedupe key of one renewal: the licence and the date it now reaches.
///
/// Whole seconds, like [`license_expired_event_key`]. A provider retry of the
/// same payment leaves `expires_at` where the first delivery put it, so it
/// finds the key held and announces nothing; the next period's payment moves
/// the date and has a key of its own.
pub fn license_renewed_event_key(license_id: Uuid, expires_at: chrono::DateTime<Utc>) -> String {
    format!("license.renewed:{license_id}:{}", expires_at.timestamp())
}

/// Announce `license.renewed` for a licence a paid renewal has just put on its
/// term, once per (licence, `expires_at`). Returns whether this call is the
/// one that announced it.
///
/// The licence must be read back AFTER the renewal's writes: the payload is
/// what a gateway raises the plan from (`plan_slug`, `plan_tier`) and the
/// key is the date it reaches. `reactivated` says the licence had lapsed
/// before this payment — expired, or suspended — which is the case the event
/// exists for: a gateway that lowered the plan on the lapse raises it again.
pub async fn enqueue_license_renewed_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    license: &crate::models::License,
    billing_interval: Option<&str>,
    reactivated: bool,
) -> Result<bool> {
    let mut data = license_event_data(tx, license, billing_interval, None, None, None).await?;
    data["reactivated"] = serde_json::json!(reactivated);
    let key = license_renewed_event_key(license.id, license.expires_at);
    match record_obligation(
        tx,
        WebhookEventType::LicenseRenewed,
        license.product_id,
        &license.tenant_id,
        data,
        Some(key),
    )
    .await?
    {
        Some(event) => {
            expand_obligation(tx, &event).await?;
            Ok(true)
        }
        None => Ok(false),
    }
}

/// Another licence of the same holder for the same product that still
/// stands at `now` — the subscription the customer took out again before this
/// one ran out. A gateway must not lower the plan of somebody who is still
/// paying, so the ending names it and the gateway leaves the plan alone.
async fn superseding_license(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    license: &crate::models::License,
    now: chrono::DateTime<Utc>,
) -> Result<Option<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT id FROM licenses \
          WHERE tenant_id = $1 AND product_id = $2 AND id <> $3 \
            AND status IN ('active', 'pending_activation') AND expires_at > $4 \
          ORDER BY expires_at DESC, id LIMIT 1",
    )
    .bind(&license.tenant_id)
    .bind(license.product_id)
    .bind(license.id)
    .bind(now)
    .fetch_optional(&mut **tx)
    .await?)
}

/// The snapshot every licence event carries.
async fn license_event_data(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    license: &crate::models::License,
    billing_interval: Option<&str>,
    duration_days: Option<i32>,
    payment: Option<serde_json::Value>,
    buyer_email: Option<&str>,
) -> Result<serde_json::Value> {
    let product =
        crate::db::repositories::ProductRepository::get_by_id(&mut **tx, license.product_id)
            .await?;
    let plan =
        crate::db::repositories::PlanRepository::get_by_id_on(&mut **tx, license.plan_id).await?;
    Ok(serde_json::json!({
        "license_id":license.id,"revision":license.updated_at.to_rfc3339(),
        "product_id":license.product_id,"tenant_id":license.tenant_id,"plan_id":license.plan_id,
        "product_tenant_id":product.as_ref().map(|p|&p.tenant_id),"buyer_email":buyer_email,
        "product_name":product.as_ref().map(|p|&p.name),"product_slug":product.as_ref().map(|p|&p.slug),
        "plan_name":plan.as_ref().map(|p|&p.name),"plan_slug":plan.as_ref().map(|p|&p.slug),
        "plan_tier":plan.as_ref().map(|p|&p.tier),"plan_description":plan.as_ref().and_then(|p|p.description.as_ref()),
        "billing_interval":billing_interval,"duration_days":duration_days,
        "status":license.status.to_string(),"environment":license.environment,
        "issued_at":license.issued_at.to_rfc3339(),"expires_at":license.expires_at.to_rfc3339(),
        "max_activations":license.max_activations,"current_activations":license.current_activations,
        "key_hash":license.key_hash,"payment":payment,
    }))
}

use crate::crypto::encryption::{Cipher, Keyring};
use crate::crypto::hmac_sha256;
use crate::db::repositories::{WebhookDeliveryRepository, WebhookEndpointRepository};
use crate::error::{Error, Result};
use crate::models::{
    webhook::delivery_status, WebhookDelivery, WebhookEndpoint, WebhookEvent, WebhookEventType,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{Duration, Utc};
use sqlx::{Pool, Postgres};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;

/// TCP connect timeout for a webhook POST (seconds). Distinct from the overall
/// request timeout: it bounds only the connection-establishment phase so a
/// destination that accepts SYNs slowly can't tie up a delivery slot. Also
/// feeds the lease-config validation (worst-case delivery ≈ connect + request).
pub const CONNECT_TIMEOUT_SECS: u64 = 5;

/// Headroom (seconds) the claim lease should keep over a single delivery's
/// worst-case duration, so a lease never expires mid-delivery under normal
/// timing. Renewal is the primary guard; this margin sizes the recommended
/// minimum lease reported by [`WebhookDispatchConfig::validate_lease`].
pub const LEASE_SAFETY_MARGIN_SECS: u64 = 5;

/// Max number of distinct `(scheme, host, port)` pinned delivery clients the
/// dispatcher caches at once (C6). Bounds memory/FD use; the
/// least-recently-validated entry is evicted when a new destination would
/// exceed it.
pub const MAX_CACHED_CLIENTS: usize = 256;

/// How long a cached pinned client may be reused WITHOUT re-resolving its host
/// (seconds). Within this bounded window the client keeps connecting only to the
/// addresses the SSRF check validated when it was built, so it still reaches
/// only safe addresses; past it the destination is re-resolved and revalidated
/// and the client is replaced if the validated address set changed. This is the
/// accepted freshness-vs-connection-reuse security tradeoff (C6).
pub const PINNED_CLIENT_REVALIDATION_SECS: u64 = 60;

/// Extract the host (lowercased, no scheme/userinfo/port/path) from an endpoint
/// URL, for per-host concurrency bucketing (C12). Best-effort — an unparseable
/// URL just buckets under its raw string, which still bounds it.
fn host_of(url: &str) -> String {
    let after_scheme = url.split("://").nth(1).unwrap_or(url);
    let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
    let host_port = authority.rsplit('@').next().unwrap_or(authority);
    host_port
        .split(':')
        .next()
        .unwrap_or(host_port)
        .to_lowercase()
}

/// HMAC-SHA256 over `"{timestamp}.{body}"`, hex-encoded — the `v1` signature.
pub fn sign_v1(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    let mut signed = timestamp.to_string().into_bytes();
    signed.push(b'.');
    signed.extend_from_slice(body);
    hex::encode(hmac_sha256(secret, &signed))
}

/// The `Sawabona-Signature` header value: `t=<unix>,v1=<hex>` (Stripe-style).
pub fn signature_header(secret: &[u8], timestamp: i64, body: &[u8]) -> String {
    format!("t={},v1={}", timestamp, sign_v1(secret, timestamp, body))
}

/// Exponential backoff for retry `attempts` (1-based): `base * 2^(attempts-1)`,
/// capped at `cap`. Saturating so it never overflows.
pub fn backoff_secs(attempts: i32, base: u64, cap: u64) -> u64 {
    let shift = (attempts.max(1) - 1).min(20) as u32;
    base.saturating_mul(2u64.saturating_pow(shift)).min(cap)
}

/// Encrypt an endpoint's signing secret for at-rest storage. AAD = endpoint id,
/// so a ciphertext leaked from one row can't be replayed under another id
/// (mirrors the pending-license-key posture).
///
/// Through the keyring, so the ciphertext records its key version. The raw
/// `encrypt` labelled every secret version 1, and after a rotation the
/// dispatcher, holding only the new raw key, could not open any secret written
/// before it: every delivery to those endpoints was parked dead at once.
pub fn encrypt_secret(keyring: &Keyring, endpoint_id: Uuid, secret: &str) -> Result<String> {
    let cipher = keyring
        .seal(secret.as_bytes(), Some(endpoint_id.as_bytes()))
        .map_err(|e| Error::InternalError(format!("encrypt webhook secret: {e}")))?;
    let json = serde_json::to_vec(&cipher)
        .map_err(|e| Error::InternalError(format!("serialise cipher: {e}")))?;
    Ok(STANDARD.encode(&json))
}

/// Inverse of [`encrypt_secret`].
pub fn decrypt_secret(keyring: &Keyring, endpoint_id: Uuid, encoded: &str) -> Result<String> {
    decrypt_secret_reporting(keyring, endpoint_id, encoded).map(|(secret, _)| secret)
}

/// [`decrypt_secret`], also saying whether the stored ciphertext was a
/// mislabelled legacy one that is worth rewriting.
pub fn decrypt_secret_reporting(
    keyring: &Keyring,
    endpoint_id: Uuid,
    encoded: &str,
) -> Result<(String, bool)> {
    let json = STANDARD
        .decode(encoded)
        .map_err(|e| Error::InternalError(format!("base64 decode secret: {e}")))?;
    let cipher: Cipher = serde_json::from_slice(&json)
        .map_err(|e| Error::InternalError(format!("parse cipher: {e}")))?;
    let (bytes, recovered) = keyring
        .open_reporting(&cipher, Some(endpoint_id.as_bytes()))
        .map_err(|e| Error::InternalError(format!("decrypt webhook secret: {e}")))?;
    let secret =
        String::from_utf8(bytes).map_err(|e| Error::InternalError(format!("utf-8 secret: {e}")))?;
    Ok((secret, recovered))
}

/// Tunables for the delivery worker.
#[derive(Debug, Clone)]
pub struct WebhookDispatchConfig {
    /// Max deliveries fetched per sweep.
    pub batch_size: i64,
    /// Attempts before a delivery is parked as `dead`.
    pub max_attempts: i32,
    /// First-retry backoff (seconds); doubles each attempt.
    pub base_backoff_secs: u64,
    /// Backoff ceiling (seconds).
    pub backoff_cap_secs: u64,
    /// Per-request HTTP timeout (seconds).
    pub request_timeout_secs: u64,
    /// Max deliveries POSTed concurrently per sweep (global cap). One slow
    /// destination can occupy at most `max_per_host` of these, so fast
    /// endpoints are never stuck behind a slow one (C12).
    pub max_concurrency: usize,
    /// Max concurrent deliveries to any single destination host (C12).
    pub max_per_host: usize,
    /// Per-claim lease duration (seconds): how long a claimed delivery is owned
    /// before another worker may re-claim it (crash recovery). Must comfortably
    /// exceed one sweep's worst-case delivery time (C9).
    pub claim_lease_secs: u64,
}

impl WebhookDispatchConfig {
    /// Worst-case wall-clock for a single delivery: connection establishment
    /// plus the request timeout. Computed from the ACTUAL configured
    /// `request_timeout_secs` and [`CONNECT_TIMEOUT_SECS`] — not a magic number.
    pub fn worst_case_delivery_secs(&self) -> u64 {
        self.request_timeout_secs
            .saturating_add(CONNECT_TIMEOUT_SECS)
    }

    /// The lease the dispatcher would want so a row is never reclaimed
    /// mid-delivery on timing alone: worst-case delivery + a safety margin.
    pub fn recommended_min_lease_secs(&self) -> u64 {
        self.worst_case_delivery_secs()
            .saturating_add(LEASE_SAFETY_MARGIN_SECS)
    }

    /// Validate the lease against the configured timeouts (C9). `Err(msg)`
    /// describes the shortfall when `claim_lease_secs` is below the recommended
    /// minimum. Per-delivery renewal still keeps a short lease alive, so callers
    /// treat this as a hard WARNING rather than a fatal error — but a lease that
    /// clears the minimum needs no renewal to survive a single attempt.
    pub fn validate_lease(&self) -> std::result::Result<(), String> {
        let min = self.recommended_min_lease_secs();
        if self.claim_lease_secs < min {
            return Err(format!(
                "claim_lease_secs={} is below the recommended minimum {}s \
                 (request_timeout {} + connect {} + margin {}); per-delivery lease renewal \
                 covers it, but a longer lease reduces renewal pressure",
                self.claim_lease_secs,
                min,
                self.request_timeout_secs,
                CONNECT_TIMEOUT_SECS,
                LEASE_SAFETY_MARGIN_SECS,
            ));
        }
        Ok(())
    }
}

impl Default for WebhookDispatchConfig {
    fn default() -> Self {
        Self {
            batch_size: 100,
            max_attempts: 8,
            base_backoff_secs: 30,
            backoff_cap_secs: 6 * 3600,
            request_timeout_secs: 10,
            max_concurrency: 16,
            max_per_host: 4,
            claim_lease_secs: 300,
        }
    }
}

/// Shared, cheaply-clonable delivery state (behind an `Arc` in
/// [`WebhookDispatcher`]) so each delivery can run as its own bounded task.
struct DispatcherInner {
    pool: Pool<Postgres>,
    /// Every key version, so a secret opens under the key that sealed it.
    keyring: Keyring,
    cfg: WebhookDispatchConfig,
    /// Unique per-process owner token stamped on claimed rows (C9).
    worker_id: Uuid,
    /// Bounded cache of pinned delivery clients keyed by (scheme, host, port),
    /// so repeated deliveries to a stable endpoint reuse one connection pool and
    /// TLS client instead of rebuilding per POST (C6).
    clients: PinnedClientCache,
}

/// Owns the HTTP client + master key so the API layer can run the worker
/// without depending on `reqwest`. Single-instance claiming, but delivers a
/// sweep's rows with bounded concurrency (C12).
pub struct WebhookDispatcher {
    inner: Arc<DispatcherInner>,
}

impl WebhookDispatcher {
    /// Build a dispatcher. Reads the at-rest master key once (used to decrypt
    /// signing secrets). Delivery clients are PINNED to the exact addresses the
    /// SSRF check validated — reqwest never runs its own second DNS lookup that
    /// could rebind to a private target (C10) — and CACHED per
    /// (scheme, host, port) so repeated deliveries to a stable endpoint reuse a
    /// connection pool and TLS client instead of rebuilding both per POST, with
    /// re-resolution/revalidation on a bounded interval (C6).
    pub fn new(pool: Pool<Postgres>, cfg: WebhookDispatchConfig) -> Result<Self> {
        let keyring = Keyring::from_env()
            .map_err(|e| Error::InternalError(format!("load encryption keyring: {e}")))?;
        Ok(Self::with_keyring(pool, cfg, keyring))
    }

    /// [`Self::new`] with a keyring the caller built — every version the
    /// stored secrets were sealed under.
    pub fn with_keyring(
        pool: Pool<Postgres>,
        cfg: WebhookDispatchConfig,
        keyring: Keyring,
    ) -> Self {
        // C9: surface a misconfigured lease loudly at startup. Renewal keeps a
        // short lease alive, so this is a hard warning, not a fatal error.
        if let Err(msg) = cfg.validate_lease() {
            tracing::warn!("webhook lease config: {msg}");
        }
        Self {
            inner: Arc::new(DispatcherInner {
                pool,
                keyring,
                cfg,
                worker_id: Uuid::new_v4(),
                clients: PinnedClientCache::new(MAX_CACHED_CLIENTS),
            }),
        }
    }

    /// Process one batch of due deliveries. Returns how many were attempted.
    ///
    /// Endpoints are batch-loaded ONCE per sweep (not per row), and deliveries
    /// run concurrently under a global cap plus a per-host cap, so one slow or
    /// timing-out destination cannot stall the fast ones (C12). Each row still
    /// records its own retry/dead outcome independently.
    pub async fn run_once(&self) -> Result<usize> {
        let inner = &self.inner;
        expand_pending_obligations(&inner.pool, inner.cfg.batch_size).await?;
        let due = WebhookDeliveryRepository::claim_due(
            &inner.pool,
            inner.cfg.batch_size,
            inner.worker_id,
            inner.cfg.claim_lease_secs as i64,
        )
        .await?;
        let n = due.len();
        if due.is_empty() {
            return Ok(0);
        }

        // One query for every endpoint referenced by the sweep.
        let ids: Vec<Uuid> = {
            let mut v: Vec<Uuid> = due.iter().map(|d| d.endpoint_id).collect();
            v.sort();
            v.dedup();
            v
        };
        let endpoints = WebhookEndpointRepository::get_by_ids(&inner.pool, &ids).await?;

        let global = Arc::new(Semaphore::new(inner.cfg.max_concurrency.max(1)));
        let mut host_sems: HashMap<String, Arc<Semaphore>> = HashMap::new();
        let mut set: JoinSet<()> = JoinSet::new();

        for d in due {
            let endpoint = match endpoints.get(&d.endpoint_id) {
                Some(e) => e.clone(),
                None => {
                    // Endpoint deleted between enqueue and dispatch — park it.
                    match WebhookDeliveryRepository::mark_failed(
                        &inner.pool,
                        d.id,
                        Utc::now(),
                        "endpoint deleted",
                        None,
                        true,
                        inner.worker_id,
                    )
                    .await
                    {
                        Ok(false) => tracing::warn!(
                            delivery_id = %d.id, worker_id = %inner.worker_id,
                            "webhook lease ownership lost before parking deleted-endpoint delivery"
                        ),
                        Ok(true) => {}
                        Err(e) => tracing::warn!(
                            delivery_id = %d.id, error = %e,
                            "failed to park deleted-endpoint webhook delivery"
                        ),
                    }
                    continue;
                }
            };
            let host_sem = host_sems
                .entry(host_of(&endpoint.url))
                .or_insert_with(|| Arc::new(Semaphore::new(inner.cfg.max_per_host.max(1))))
                .clone();
            let global = global.clone();
            let inner = inner.clone();
            set.spawn(async move {
                // The lease is stamped at CLAIM for the whole batch, but a row
                // may sit here queued on the semaphores (below) and then in
                // flight far longer than one sweep. Renew the lease on an
                // interval for the WHOLE lifetime — queued AND in flight — so
                // another replica never re-claims a row we are actively working
                // (which would double-POST). Cancelled when the delivery
                // finalizes; if a renewal reports lost ownership, abort (C9).
                let lease_secs = inner.cfg.claim_lease_secs.max(1);
                let renew_every = std::time::Duration::from_secs((lease_secs / 3).max(1));

                let deliver = async {
                    // Acquire the per-host permit FIRST (without holding a global
                    // one) so a saturated host can't consume global slots other
                    // hosts need. Both released when this future is dropped.
                    let _host = host_sem.acquire_owned().await;
                    let _slot = global.acquire_owned().await;
                    inner.deliver_one(&d, &endpoint).await;
                };
                tokio::pin!(deliver);

                let mut ticker = tokio::time::interval(renew_every);
                // The first tick fires immediately; consume it so the first
                // renewal happens after `renew_every`, not at t=0.
                ticker.tick().await;

                loop {
                    tokio::select! {
                        biased;
                        _ = &mut deliver => break,
                        _ = ticker.tick() => {
                            match WebhookDeliveryRepository::renew_lease(
                                &inner.pool, d.id, inner.worker_id, lease_secs as i64,
                            )
                            .await
                            {
                                Ok(true) => {}
                                Ok(false) => {
                                    // Another worker owns it now — abort to avoid
                                    // a duplicate POST. Dropping `deliver` releases
                                    // the semaphores and cancels any in-flight send.
                                    tracing::warn!(
                                        delivery_id = %d.id, worker_id = %inner.worker_id,
                                        "webhook lease ownership lost (expired & reclaimed); \
                                         aborting delivery to avoid duplicate POST"
                                    );
                                    break;
                                }
                                Err(e) => tracing::warn!(
                                    delivery_id = %d.id, error = %e,
                                    "webhook lease renewal query failed; delivery continues"
                                ),
                            }
                        }
                    }
                }
            });
        }

        while set.join_next().await.is_some() {}
        Ok(n)
    }
}

/// Build an HTTP client PINNED to `addrs` for `host`: reqwest connects only to
/// these validated addresses (via `resolve_to_addrs`) and does NOT run its own
/// second DNS lookup, closing the SSRF rebinding window — yet keeps `host` for
/// the HTTP `Host` header and TLS SNI. Redirects stay disabled (a 3xx could
/// escape the check), and both a connect timeout and an overall request timeout
/// are applied (C10). reqwest ignores the port inside the pinned `SocketAddr`s
/// and uses the URL's port, which the SSRF check already restricted to 80/443.
///
/// TLS 1.2 at least, 1.3 whenever the destination can: it is the customer's
/// server, and one still on 1.2 must keep receiving its events
/// ([`crate::tls::MinTls::Tls12`]).
pub fn pinned_delivery_client(
    host: &str,
    addrs: &[std::net::SocketAddr],
    request_timeout: std::time::Duration,
    connect_timeout: std::time::Duration,
) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .use_preconfigured_tls(crate::tls::client_config(crate::tls::MinTls::Tls12))
        .timeout(request_timeout)
        .connect_timeout(connect_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, addrs)
        .build()
        .map_err(|e| Error::InternalError(format!("build pinned http client: {e}")))
}

/// Cache key for a pinned delivery client: the destination's scheme, lowercased
/// host, and port. Two endpoints sharing all three can safely share one pinned
/// client — same TLS config and same validated address set (C6).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientKey {
    pub scheme: String,
    pub host: String,
    pub port: u16,
}

impl ClientKey {
    /// Derive the cache key from a destination URL. Errors if the URL is
    /// unparseable or lacks a host/port — the same conditions the SSRF check
    /// rejects, so a bad URL fails the delivery rather than caching under a
    /// degenerate key.
    pub fn from_url(raw: &str) -> Result<Self> {
        let url = url::Url::parse(raw)
            .map_err(|e| Error::validation(format!("invalid webhook url: {e}")))?;
        let host = url
            .host_str()
            .ok_or_else(|| Error::validation("webhook url has no host"))?
            .to_lowercase();
        let port = url
            .port_or_known_default()
            .ok_or_else(|| Error::validation("webhook url has no port"))?;
        Ok(Self {
            scheme: url.scheme().to_string(),
            host,
            port,
        })
    }
}

/// A pinned client plus the exact validated address set it is pinned to and when
/// that set was last confirmed.
struct CachedClient {
    client: reqwest::Client,
    /// Sorted, validated addresses this client is pinned to.
    addrs: Vec<std::net::SocketAddr>,
    validated_at: std::time::Instant,
}

/// Outcome of a [`PinnedClientCache::reconcile`], exposed so tests can observe
/// whether a delivery reused a cached client or built a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientCacheOutcome {
    /// No entry existed — a fresh client was built and inserted.
    BuiltFresh,
    /// An entry existed and the freshly resolved addr set matched — client reused.
    ReusedSameAddrs,
    /// An entry existed but the validated addr set changed — a new client was
    /// built and replaced it.
    RebuiltAddrsChanged,
}

/// Bounded, concurrency-safe cache of pinned delivery clients, shared across all
/// delivery tasks (it lives inside the `Arc<DispatcherInner>`). Reusing a client
/// preserves its connection pool and TLS setup across deliveries to the same
/// endpoint instead of rebuilding both on every POST (C6), while the bounded
/// revalidation interval keeps the SSRF pinning fresh.
pub struct PinnedClientCache {
    inner: tokio::sync::Mutex<HashMap<ClientKey, CachedClient>>,
    max: usize,
}

impl PinnedClientCache {
    /// Build an empty cache capped at `max` distinct clients (min 1).
    pub fn new(max: usize) -> Self {
        Self {
            inner: tokio::sync::Mutex::new(HashMap::new()),
            max: max.max(1),
        }
    }

    /// Fast path: return the cached client for `key` if its last validation was
    /// within `interval` of `now` — WITHOUT re-resolving. The client is already
    /// pinned to validated addresses, so it still connects only to safe ones;
    /// the bounded `interval` caps how stale that pinning may be.
    pub async fn get_if_fresh(
        &self,
        key: &ClientKey,
        now: std::time::Instant,
        interval: std::time::Duration,
    ) -> Option<reqwest::Client> {
        let cache = self.inner.lock().await;
        cache.get(key).and_then(|e| {
            (now.saturating_duration_since(e.validated_at) < interval).then(|| e.client.clone())
        })
    }

    /// Slow path: reconcile the cache for `key` against a freshly resolved,
    /// SORTED `addrs` set. Reuses the existing client when the addr set is
    /// unchanged (refreshing `validated_at`); otherwise builds a NEW pinned
    /// client and replaces the entry. Evicts the least-recently-validated entry
    /// when a brand-new key would exceed the size cap. Redirect/timeout
    /// restrictions come from [`pinned_delivery_client`], unchanged.
    pub async fn reconcile(
        &self,
        key: &ClientKey,
        host: &str,
        addrs: &[std::net::SocketAddr],
        request_timeout: std::time::Duration,
        connect_timeout: std::time::Duration,
        now: std::time::Instant,
    ) -> Result<(reqwest::Client, ClientCacheOutcome)> {
        let mut cache = self.inner.lock().await;

        if let Some(entry) = cache.get_mut(key) {
            if entry.addrs == addrs {
                entry.validated_at = now;
                return Ok((entry.client.clone(), ClientCacheOutcome::ReusedSameAddrs));
            }
            // Validated addr set changed — rebuild the pinned client in place.
            let client = pinned_delivery_client(host, addrs, request_timeout, connect_timeout)?;
            entry.client = client.clone();
            entry.addrs = addrs.to_vec();
            entry.validated_at = now;
            return Ok((client, ClientCacheOutcome::RebuiltAddrsChanged));
        }

        // New key: build + insert, evicting the least-recently-validated entry
        // first if we are at capacity.
        let client = pinned_delivery_client(host, addrs, request_timeout, connect_timeout)?;
        if cache.len() >= self.max {
            if let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, e)| e.validated_at)
                .map(|(k, _)| k.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(
            key.clone(),
            CachedClient {
                client: client.clone(),
                addrs: addrs.to_vec(),
                validated_at: now,
            },
        );
        Ok((client, ClientCacheOutcome::BuiltFresh))
    }

    /// Number of cached clients — an observability/test aid.
    pub async fn len(&self) -> usize {
        self.inner.lock().await.len()
    }

    /// Whether the cache currently holds no clients.
    pub async fn is_empty(&self) -> bool {
        self.inner.lock().await.is_empty()
    }
}

impl DispatcherInner {
    /// Rewrite a secret the keyring could open only through the legacy
    /// fallback, sealed with the current key and its real version. Best effort
    /// and compare-and-set: a failure leaves the old ciphertext, which still
    /// opens, and an endpoint changed meanwhile is left alone. Once every row
    /// has been rewritten the fallback is no longer needed.
    async fn relabel_secret(&self, endpoint_id: Uuid, stored: &str, secret: &str) {
        let resealed = match encrypt_secret(&self.keyring, endpoint_id, secret) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("could not reseal webhook secret of {endpoint_id}: {e}");
                return;
            }
        };
        match WebhookEndpointRepository::replace_secret_if_unchanged(
            &self.pool,
            endpoint_id,
            stored,
            &resealed,
        )
        .await
        {
            Ok(true) => tracing::info!(
                "webhook secret of {endpoint_id} rewritten under the current key version"
            ),
            Ok(false) => {}
            Err(e) => tracing::warn!("could not rewrite webhook secret of {endpoint_id}: {e}"),
        }
    }

    /// Deliver a single row against an already-resolved endpoint, updating its
    /// outbox state. Never returns Err — a failure is recorded on the row
    /// (retry/dead), not propagated.
    async fn deliver_one(&self, d: &WebhookDelivery, endpoint: &WebhookEndpoint) {
        // C10: re-validate the destination against the SSRF policy at delivery
        // time AND capture the exact validated addresses, so the client below
        // connects ONLY to them — reqwest performs no independent second lookup
        // that a DNS name could rebind to a private/metadata target between
        // validation and connect (TOCTOU). The client keeps the original host
        // for Host header + TLS SNI.
        // C6: reuse a cached pinned client for this (scheme, host, port) when
        // it was validated within PINNED_CLIENT_REVALIDATION_SECS — no
        // re-resolve, so the connection pool + TLS client are preserved. Past
        // the interval (or on a cache miss) re-resolve+revalidate and replace
        // the client if the validated addr set changed.
        //
        // **There is no other branch.** A `bool` on this struct used to choose
        // an unvalidated client instead, for a test delivering to its own
        // listener on loopback. The struct is public, so any consumer of this
        // crate could set it — an embedded runtime, a product linking the core
        // — and it turned the SSRF guard off for every delivery that dispatcher
        // made. A test reaches its listener the way an operator reaches a
        // private service: by naming it in `SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS`,
        // one host and one port, which goes through the same validation as
        // everything else.
        let client = {
            let key = match ClientKey::from_url(&endpoint.url) {
                Ok(k) => k,
                Err(e) => {
                    // A URL that won't even parse into a key won't fix itself.
                    self.finalize_failed(
                        d,
                        Utc::now(),
                        &format!("blocked destination: {e}"),
                        None,
                        true,
                    )
                    .await;
                    return;
                }
            };
            let interval = std::time::Duration::from_secs(PINNED_CLIENT_REVALIDATION_SECS);
            if let Some(c) = self
                .clients
                .get_if_fresh(&key, std::time::Instant::now(), interval)
                .await
            {
                c
            } else {
                let validated = match ssrf::validate_and_resolve(&endpoint.url, false).await {
                    Ok(v) => v,
                    Err(e) => {
                        self.finalize_failed(
                            d,
                            Utc::now(),
                            &format!("blocked destination: {e}"),
                            None,
                            true,
                        )
                        .await;
                        return;
                    }
                };
                let mut addrs = validated.addrs.clone();
                addrs.sort();
                match self
                    .clients
                    .reconcile(
                        &key,
                        &validated.host,
                        &addrs,
                        std::time::Duration::from_secs(self.cfg.request_timeout_secs),
                        std::time::Duration::from_secs(CONNECT_TIMEOUT_SECS),
                        std::time::Instant::now(),
                    )
                    .await
                {
                    Ok((c, _outcome)) => c,
                    Err(e) => {
                        let _ = self.fail(d, &format!("{e}"), None).await;
                        return;
                    }
                }
            }
        };

        let secret = match decrypt_secret_reporting(
            &self.keyring,
            endpoint.id,
            &endpoint.secret_encrypted,
        ) {
            Ok((s, recovered)) => {
                if recovered {
                    self.relabel_secret(endpoint.id, &endpoint.secret_encrypted, &s)
                        .await;
                }
                s
            }
            Err(e) => {
                // Undecryptable secret won't fix itself — park it.
                self.finalize_failed(d, Utc::now(), &format!("secret: {e}"), None, true)
                    .await;
                return;
            }
        };

        let body = match serde_json::to_vec(&d.payload) {
            Ok(b) => b,
            Err(e) => {
                self.fail(d, &format!("serialise payload: {e}"), None).await;
                return;
            }
        };
        let ts = Utc::now().timestamp();
        let sig = signature_header(secret.as_bytes(), ts, &body);

        let res = client
            .post(&endpoint.url)
            .header("Content-Type", "application/json")
            .header("Sawabona-Event-Id", d.event_id.to_string())
            .header("Sawabona-Event-Type", d.event_type.as_str())
            .header("Sawabona-Delivery-Id", d.id.to_string())
            .header("Sawabona-Signature", sig)
            .body(body)
            .send()
            .await;

        match res {
            Ok(resp) => {
                let code = resp.status().as_u16() as i32;
                if resp.status().is_success() {
                    match WebhookDeliveryRepository::mark_delivered(
                        &self.pool,
                        d.id,
                        code,
                        self.worker_id,
                    )
                    .await
                    {
                        Ok(true) => {}
                        Ok(false) => tracing::warn!(
                            delivery_id = %d.id, worker_id = %self.worker_id,
                            "webhook lease ownership lost before marking delivered (lease expired \
                             & row reclaimed) — another worker may re-deliver"
                        ),
                        Err(e) => tracing::warn!(
                            delivery_id = %d.id, error = %e,
                            "failed to mark webhook delivery delivered"
                        ),
                    }
                } else {
                    self.fail(d, &format!("HTTP {code}"), Some(code)).await;
                }
            }
            Err(e) => {
                self.fail(d, &format!("request error: {e}"), None).await;
            }
        }
    }

    /// Record a failed attempt: schedule a backed-off retry, or park as `dead`
    /// once attempts are exhausted.
    async fn fail(&self, d: &WebhookDelivery, err: &str, response_status: Option<i32>) {
        let attempts_after = d.attempts + 1;
        let dead = attempts_after >= self.cfg.max_attempts;
        let next = Utc::now()
            + Duration::seconds(backoff_secs(
                attempts_after,
                self.cfg.base_backoff_secs,
                self.cfg.backoff_cap_secs,
            ) as i64);
        self.finalize_failed(d, next, err, response_status, dead)
            .await;
    }

    /// Owner-gated failure finalize with lost-ownership logging (C9). Wraps
    /// [`WebhookDeliveryRepository::mark_failed`]: a `false` return means the
    /// lease expired and the row was re-claimed by another worker, so THIS
    /// attempt's outcome was not recorded — logged, never silently dropped.
    async fn finalize_failed(
        &self,
        d: &WebhookDelivery,
        next_at: chrono::DateTime<Utc>,
        err: &str,
        response_status: Option<i32>,
        dead: bool,
    ) {
        match WebhookDeliveryRepository::mark_failed(
            &self.pool,
            d.id,
            next_at,
            err,
            response_status,
            dead,
            self.worker_id,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => tracing::warn!(
                delivery_id = %d.id, worker_id = %self.worker_id,
                "webhook lease ownership lost before recording failure (lease expired & row \
                 reclaimed) — another worker owns it now"
            ),
            Err(e) => tracing::warn!(
                delivery_id = %d.id, error = %e,
                "failed to record webhook delivery failure"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_is_deterministic_and_keyed() {
        let body = br#"{"type":"license.revoked"}"#;
        let a = sign_v1(b"secret", 1000, body);
        let b = sign_v1(b"secret", 1000, body);
        assert_eq!(a, b, "same inputs → same signature");
        // hex of a 32-byte HMAC
        assert_eq!(a.len(), 64);
        // Different secret / timestamp / body all change the signature.
        assert_ne!(a, sign_v1(b"other", 1000, body));
        assert_ne!(a, sign_v1(b"secret", 1001, body));
        assert_ne!(a, sign_v1(b"secret", 1000, b"{}"));
    }

    #[test]
    fn test_signature_header_format() {
        let h = signature_header(b"k", 1700000000, b"x");
        assert!(h.starts_with("t=1700000000,v1="));
    }

    #[test]
    fn test_validate_lease_flags_short_lease() {
        // Worst-case delivery = request_timeout + CONNECT_TIMEOUT_SECS; the
        // recommended minimum adds LEASE_SAFETY_MARGIN_SECS on top.
        let cfg = WebhookDispatchConfig {
            request_timeout_secs: 10,
            claim_lease_secs: 2,
            ..Default::default()
        };
        let min = cfg.recommended_min_lease_secs();
        assert_eq!(min, 10 + CONNECT_TIMEOUT_SECS + LEASE_SAFETY_MARGIN_SECS);
        assert!(
            cfg.validate_lease().is_err(),
            "2s lease is below the minimum"
        );

        let ok = WebhookDispatchConfig {
            claim_lease_secs: min,
            ..cfg
        };
        assert!(
            ok.validate_lease().is_ok(),
            "lease at the minimum is accepted"
        );
    }

    #[test]
    fn test_backoff_doubles_and_caps() {
        assert_eq!(backoff_secs(1, 30, 6 * 3600), 30); // 30 * 2^0
        assert_eq!(backoff_secs(2, 30, 6 * 3600), 60); // 30 * 2^1
        assert_eq!(backoff_secs(3, 30, 6 * 3600), 120);
        // Caps out rather than growing unbounded.
        assert_eq!(backoff_secs(100, 30, 6 * 3600), 6 * 3600);
    }
}

#[cfg(test)]
mod signature_interop_tests {
    use super::signature_header;

    /// Cross-language vector, mirrored in a gateway's
    /// `HmacTimestampWebhookVerifier` tests. If either side changes the
    /// scheme, its own copy of this vector fails — the gateway can never
    /// silently stop being able to verify what the engine signs.
    #[test]
    fn signature_header_matches_the_shared_vector() {
        assert_eq!(
            signature_header(b"whsec_test", 1_700_000_000, br#"{"id":"evt_1"}"#),
            "t=1700000000,v1=c89214b5b5da833daed6f0b8c5bb6bd58cea9022bd80ccc78230f3942d632925"
        );
    }
}
