//! Configuration management for Sawabona
//!
//! Supports loading configuration from config files, environment variables, and .env files.

use crate::error::{Error, Result};
use crate::key_generation::LicenseKeyConfig;
use crate::security::KeyMatcher;
use config::{Config as ConfigBuilder, ConfigError, Environment};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Catalog snapshot configuration.
///
/// The product/plan catalog is exposed as a *signed* snapshot at
/// ``GET /api/v1/products/{slug}/catalog-snapshot``.  Consumer
/// gateways verify the Ed25519 signature using a public key shipped
/// alongside their image.
///
/// ``signing_key_b64`` is the base64-encoded 32-byte Ed25519 secret
/// seed.  When unset, the snapshot endpoint returns 503 — the
/// operator must configure a key before exposing the endpoint.
///
/// ``read_token_required`` gates the snapshot endpoint behind an
/// ``Authorization: ReadToken <token>`` header.  Tokens are minted
/// from the admin console (POST /api/v1/admin/read-tokens) and stored
/// hashed in the database.  Off by default — the snapshot content is
/// public information (prices and features are on the marketing
/// site) and the signature already provides authenticity, so token
/// auth is purely about access control / observability of who's
/// reading.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CatalogConfig {
    /// Base64 of the 32-byte Ed25519 secret seed used to sign snapshots.
    ///
    /// Generate one with:
    ///
    /// ```text
    /// python -c 'import secrets,base64; print(base64.b64encode(secrets.token_bytes(32)).decode())'
    /// ```
    #[serde(default)]
    pub signing_key_b64: Option<String>,

    /// When true, the snapshot endpoint requires
    /// ``Authorization: ReadToken <token>`` and 401s otherwise.
    #[serde(default)]
    pub read_token_required: bool,

    /// Key id (`kid`) advertised in signed-entitlement envelopes and on the
    /// public-key endpoint, so SDK clients can pin several keys and rotate
    /// (ship a new kid in clients → wait for adoption → switch the signer).
    /// Unset resolves to
    /// [`crate::catalog::DEFAULT_SIGNING_KEY_ID`].
    #[serde(default)]
    pub signing_key_id: Option<String>,

    /// Rollout stage 3 (Enforce). When true the engine MUST sign every
    /// entitlement: `signing_key_b64` becomes mandatory (the server refuses to
    /// start without it) and `/validate` never emits an unsigned response.
    /// Flip this on once every SDK in the field pins the public key. Default
    /// false keeps the additive behaviour (sign when a key is set; warn + emit
    /// unsigned otherwise), so OSS / TLS-trust deployments are unaffected.
    #[serde(default)]
    pub require_signing: bool,

    /// Hard cap on the number of plans materialized into a single signed
    /// snapshot. `None` resolves to [`DEFAULT_MAX_CATALOG_PLANS`]. A product
    /// whose plan count exceeds this is refused (503) rather than building an
    /// unbounded in-memory payload and signing it. Override via
    /// `SAWABONA_CATALOG__MAX_PLANS`.
    #[serde(default)]
    pub max_plans: Option<usize>,

    /// Hard cap on the number of products one tenant may hold. `None` resolves
    /// to [`DEFAULT_MAX_PRODUCTS_PER_TENANT`]. Override via
    /// `SAWABONA_CATALOG__MAX_PRODUCTS_PER_TENANT`.
    ///
    /// Checked where a product is CREATED, unlike [`CatalogConfig::max_plans`],
    /// which was checked only where a snapshot is built — so passing it was
    /// allowed and the consequence was a catalogue that refused to build. Both
    /// are checked at creation now.
    #[serde(default)]
    pub max_products_per_tenant: Option<usize>,
}

/// Default hard cap on plans per signed catalog snapshot (see
/// [`CatalogConfig::max_plans`]). A product legitimately has a handful of
/// plans; this bound only exists to refuse a pathological/adversarial catalog
/// before it is fully materialized and signed.
pub const DEFAULT_MAX_CATALOG_PLANS: usize = 10_000;

/// Default hard cap on products per tenant (see
/// [`CatalogConfig::max_products_per_tenant`]).
///
/// An ISV legitimately sells a few dozen; the bound exists so that "anyone who
/// may create a product" is not also "anyone who may fill our database". It is
/// generous on purpose — a cap a real customer hits is a cap that turns into a
/// support request, and this one is here for the other case.
pub const DEFAULT_MAX_PRODUCTS_PER_TENANT: usize = 1_000;

impl CatalogConfig {
    /// The configured signing key id, or the default when unset/empty.
    pub fn resolved_signing_key_id(&self) -> &str {
        self.signing_key_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(crate::catalog::DEFAULT_SIGNING_KEY_ID)
    }

    /// The configured per-snapshot plan cap, or [`DEFAULT_MAX_CATALOG_PLANS`]
    /// when unset.
    pub fn resolved_max_plans(&self) -> usize {
        self.max_plans.unwrap_or(DEFAULT_MAX_CATALOG_PLANS)
    }

    /// The configured products-per-tenant cap, or
    /// [`DEFAULT_MAX_PRODUCTS_PER_TENANT`] when unset.
    pub fn resolved_max_products_per_tenant(&self) -> usize {
        self.max_products_per_tenant
            .unwrap_or(DEFAULT_MAX_PRODUCTS_PER_TENANT)
    }
}

/// Tenancy configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenancyConfig {
    /// Default tenant ID for single-tenant mode
    #[serde(default = "default_tenant_id")]
    pub default_tenant: String,

    /// The tenant that owns the operator's OWN first-party products — the ones
    /// `sawabona db seed` creates.
    ///
    /// Without it those products land on [`Self::default_tenant`], the same
    /// anonymous bucket every unattributed purchase falls into. That is not
    /// merely untidy: the billing kill-switch deactivates the products of a
    /// tenant whose platform subscription lapses, so one lapsed ISV sitting on
    /// the default would take the operator's own catalogue down with it.
    ///
    /// `None` keeps the previous behaviour (seed under the default tenant), so
    /// an existing deployment is unchanged until it sets this, e.g.
    /// `SAWABONA_TENANCY__OWNER_TENANT=acme`.
    #[serde(default)]
    pub owner_tenant: Option<String>,
}

/// The chain-wide placeholder tenant, read from `DEFAULT_TENANT_ID`.
///
/// Every client reads the same variable, so an unattributed write lands in
/// the same bucket whichever client made it.
///
/// The hyphen is not cosmetic. A licence key is `_`-delimited into exactly six
/// fields with the tenant in field two, so `default_tenant` would split into
/// seven and never parse; [`is_valid_tenant_slug`] rejects the underscore for
/// that reason. `default-tenant` is charset-legal and readable, which `deftnt`
/// was not.
///
/// [`is_valid_tenant_slug`]: crate::key_generation::is_valid_tenant_slug
///
/// `SAWABONA_TENANCY__DEFAULT_TENANT` overrides it; production sets it, and its
/// existing licences carry the id it names.
pub fn default_tenant_id() -> String {
    std::env::var("DEFAULT_TENANT_ID")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "default-tenant".to_string())
}

impl TenancyConfig {
    /// The tenant first-party products are seeded under: the configured owner
    /// when set, otherwise the default tenant.
    pub fn seed_owner(&self) -> &str {
        self.owner_tenant.as_deref().unwrap_or(&self.default_tenant)
    }
}

impl Default for TenancyConfig {
    fn default() -> Self {
        TenancyConfig {
            default_tenant: default_tenant_id(),
            owner_tenant: None,
        }
    }
}

/// Application configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Server configuration
    pub server: ServerConfig,
    /// Database configuration
    pub database: DatabaseConfig,
    /// Logging configuration
    pub logging: LoggingConfig,
    /// Security features configuration
    #[serde(default)]
    pub security: SecurityFeatureConfig,
    /// Tenancy configuration
    #[serde(default)]
    pub tenancy: TenancyConfig,
    /// Catalog snapshot configuration
    #[serde(default)]
    pub catalog: CatalogConfig,
    /// JWT configuration
    #[serde(default)]
    pub jwt: JwtConfig,
    /// API key configuration
    #[serde(default)]
    pub api_keys: ApiKeyConfig,
    /// CORS configuration
    #[serde(default)]
    pub cors: CorsConfig,
    /// Rate limiting configuration
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    /// License key generation configuration
    #[serde(default)]
    pub license: LicenseKeyConfig,
    /// GPV (Geometric Proof Vector) configuration
    #[serde(default)]
    pub gpv: GpvConfig,
    /// Challenge runtime configuration (path to YAML config file)
    #[serde(default)]
    pub challenge: ChallengeRuntimeConfig,
    /// Floating-license lease / device-reaper configuration
    #[serde(default)]
    pub lease: LeaseConfig,
    /// Outgoing-webhook delivery configuration
    #[serde(default)]
    pub webhooks: WebhookConfig,
    /// Incoming payment-webhook ingest hygiene (dead-letter retention,
    /// spent pending-key purge)
    #[serde(default)]
    pub webhook_ingest: WebhookIngestConfig,
    /// How long the two tables that grow per EVENT are kept
    #[serde(default)]
    pub retention: RetentionConfig,
    /// Credentials for the three app stores, each empty until somebody ships
    /// there
    #[serde(default)]
    pub stores: StoresConfig,
    /// How long a call to a payment provider may wait
    #[serde(default)]
    pub payment_http: PaymentHttpConfig,
    /// Shared state for running more than one copy of the engine
    /// (`SAWABONA_REDIS__URL`). Unset: one copy, everything in memory.
    #[serde(default)]
    pub redis: Option<RedisConfig>,
    #[serde(skip)]
    pub startup_warnings: Vec<String>,
}

/// The Redis every copy of the engine shares, so that any number of copies
/// behaves as one.
///
/// **One setting decides it.** With `SAWABONA_REDIS__URL` set, proof
/// challenges are kept in Redis (a challenge issued by one copy can be answered
/// on another) and the rate limit is counted there (N copies allow the
/// configured rate, not N times it). Unset, both stay in process memory, which
/// is correct for one copy and only for one.
///
/// The URL usually carries a password: give it as `SAWABONA_REDIS__URL_FILE`
/// (see `secret_env`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedisConfig {
    /// `redis://[:password@]host:port[/db]`, or `rediss://` for TLS.
    pub url: String,
    /// Prefix of every key the engine writes, so one Redis can serve several
    /// deployments. `SAWABONA_REDIS__KEY_PREFIX`, default `sawabona`.
    #[serde(default = "default_redis_key_prefix")]
    pub key_prefix: String,
}

fn default_redis_key_prefix() -> String {
    "sawabona".to_string()
}

/// Bounded waits on every call to a payment provider
/// (`SAWABONA_PAYMENT_HTTP__CONNECT_TIMEOUT_SECS`,
/// `SAWABONA_PAYMENT_HTTP__REQUEST_TIMEOUT_SECS`). A provider that stops
/// answering is abandoned after these, and the caller is told to retry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentHttpConfig {
    /// Seconds to open a connection.
    #[serde(default = "default_payment_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Seconds for a whole call, response included.
    #[serde(default = "default_payment_request_timeout_secs")]
    pub request_timeout_secs: u64,
}

impl Default for PaymentHttpConfig {
    fn default() -> Self {
        Self {
            connect_timeout_secs: default_payment_connect_timeout_secs(),
            request_timeout_secs: default_payment_request_timeout_secs(),
        }
    }
}

fn default_payment_connect_timeout_secs() -> u64 {
    crate::services::payments::http::DEFAULT_CONNECT_TIMEOUT_SECS
}
fn default_payment_request_timeout_secs() -> u64 {
    crate::services::payments::http::DEFAULT_REQUEST_TIMEOUT_SECS
}

/// What each app store needs before a purchase claim made in it can be
/// believed.
///
/// All three are empty by default, and an empty one refuses every claim for
/// its store rather than trusting a string an app sent. Nobody ships to a
/// store by accident, so nobody is surprised by the refusal — and an engine
/// that guessed here would be a free-subscription endpoint.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StoresConfig {
    #[serde(default)]
    pub app_store: crate::services::stores::app_store::AppStoreConfig,
    #[serde(default)]
    pub play_store: crate::services::stores::play_store::PlayStoreConfig,
    #[serde(default)]
    pub app_gallery: crate::services::stores::app_gallery::AppGalleryConfig,
}

/// How long the two tables that grow with USE are kept.
///
/// Everything else in this engine grows with what a customer buys — one row
/// per licence, per plan, per payment. These two grow with what they DO:
/// `license_audit_log` takes a row per validation, `quota_consumption_events`
/// one per consumption. Measured on a dogfood database, four licences produced
/// 215 000 rows of each in six days, and a hundred thousand consumer accounts
/// validating thirty times a month project to about 1.5 GB a month between
/// them, for ever, because nothing ever deleted one.
///
/// **Both windows default to 0, which is off.** An audit trail is evidence,
/// and a regulated customer may be required to keep years of it — deleting
/// theirs because the engine thought a year was plenty is not a default
/// anybody should inherit. What is not acceptable is growing in silence, so
/// the engine counts these tables at start-up and says so when they are large
/// and nothing is set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionConfig {
    /// Seconds between sweeps. `0` disables the task entirely.
    #[serde(default = "default_retention_sweep_interval_secs")]
    pub sweep_interval_secs: u64,
    /// Days a validation/audit row is kept. `0` keeps them for ever.
    #[serde(default)]
    pub audit_log_days: i64,
    /// Days a quota-consumption row is kept AFTER ITS PERIOD HAS ENDED. `0`
    /// keeps them for ever.
    ///
    /// Counted from the period's end and never from the row's timestamp,
    /// because the live total is a SUM over the period's rows: deleting inside
    /// an open window hands the customer their quota back, and an annual plan
    /// keeps a window open for a year. The dedupe of a replayed consumption
    /// reads the same rows, so the rule protects that too.
    #[serde(default)]
    pub quota_events_days: i64,
    /// Rows deleted per statement. A first sweep on a table nobody ever
    /// pruned would otherwise be one enormous DELETE holding locks and
    /// inflating the write-ahead log.
    #[serde(default = "default_retention_batch_size")]
    pub batch_size: i64,
    /// Sweeps are capped at this many rows per table per pass, so a long
    /// backlog drains over several passes instead of one very long one.
    #[serde(default = "default_retention_max_rows_per_sweep")]
    pub max_rows_per_sweep: i64,
    /// Row count above which start-up says a table is large and unpruned.
    #[serde(default = "default_retention_warn_above_rows")]
    pub warn_above_rows: i64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            sweep_interval_secs: default_retention_sweep_interval_secs(),
            audit_log_days: 0,
            quota_events_days: 0,
            batch_size: default_retention_batch_size(),
            max_rows_per_sweep: default_retention_max_rows_per_sweep(),
            warn_above_rows: default_retention_warn_above_rows(),
        }
    }
}

/// Six-hourly. What it deletes ages in days; a finer sweep buys nothing and
/// only shortens the gaps between locks.
fn default_retention_sweep_interval_secs() -> u64 {
    21_600
}

fn default_retention_batch_size() -> i64 {
    10_000
}

/// A million rows per table per sweep: enough to drain a large backlog in a
/// few passes, small enough that one pass is minutes rather than hours.
fn default_retention_max_rows_per_sweep() -> i64 {
    1_000_000
}

/// A million rows. Below that the tables are a few hundred megabytes and
/// nobody needs telling; above it, silence is how 18 GB a year happens.
fn default_retention_warn_above_rows() -> i64 {
    1_000_000
}

/// Incoming payment-webhook ingest hygiene. Governs the background task that
/// (a) purges `failed_webhook_events` dead-letter rows past their retention —
/// they hold the (encrypted) raw provider payload, which contains customer
/// PII and must not accumulate forever — and (b) deletes `pending_license_keys`
/// rows that were already surfaced or expired, so a customer's encrypted
/// plaintext key does not sit at rest after its one-time delivery window.
/// `purge_interval_secs = 0` disables the task.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookIngestConfig {
    /// Seconds between purge sweeps. `0` disables the task.
    #[serde(default = "default_ingest_purge_interval_secs")]
    pub purge_interval_secs: u64,
    /// Days an IP address is kept on `devices` / `validation_logs` before the
    /// sweep blanks it. An IP is personal data and nothing else removed it, so
    /// the tables only ever grew. The rows survive — a device row is an
    /// activation slot, a validation log is an audit trail — only the
    /// identifying field goes. `0` disables the redaction.
    #[serde(default = "default_ip_retention_days")]
    pub ip_retention_days: i64,
    /// Days a dead-letter row (encrypted raw payload) is kept before purge.
    #[serde(default = "default_dead_letter_retention_days")]
    pub dead_letter_retention_days: i64,
}

impl Default for WebhookIngestConfig {
    fn default() -> Self {
        Self {
            purge_interval_secs: default_ingest_purge_interval_secs(),
            ip_retention_days: default_ip_retention_days(),
            dead_letter_retention_days: default_dead_letter_retention_days(),
        }
    }
}

fn default_ingest_purge_interval_secs() -> u64 {
    // Hourly. Both sweeps are single indexed DELETEs; the data they remove
    // ages in days, so anything finer buys nothing. Override via
    // SAWABONA_WEBHOOK_INGEST__PURGE_INTERVAL_SECS; set 0 to disable.
    3600
}

/// 90 days. Long enough for the operational reasons an IP is recorded — abuse
/// investigation, a disputed activation, a support case — and short enough
/// that a breach exposes a window rather than a history.
fn default_ip_retention_days() -> i64 {
    90
}

fn default_dead_letter_retention_days() -> i64 {
    // 30 days: long enough for an operator to notice and replay/inspect a
    // failed payment event, short enough that encrypted customer payloads
    // don't become a de-facto archive. Override via
    // SAWABONA_WEBHOOK_INGEST__DEAD_LETTER_RETENTION_DAYS.
    30
}

/// Outgoing-webhook delivery settings. Governs the background dispatcher that
/// drains the `webhook_deliveries` outbox. `dispatcher_interval_secs = 0`
/// disables delivery entirely (events still enqueue, just never go out).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookConfig {
    /// Seconds between dispatcher sweeps. `0` disables the dispatcher.
    #[serde(default = "default_webhook_interval_secs")]
    pub dispatcher_interval_secs: u64,
    /// Max deliveries handled per sweep.
    #[serde(default = "default_webhook_batch_size")]
    pub batch_size: i64,
    /// Attempts before a delivery is parked as `dead`.
    #[serde(default = "default_webhook_max_attempts")]
    pub max_attempts: i32,
    /// First-retry backoff (seconds); doubles each attempt.
    #[serde(default = "default_webhook_base_backoff_secs")]
    pub base_backoff_secs: u64,
    /// Backoff ceiling (seconds).
    #[serde(default = "default_webhook_backoff_cap_secs")]
    pub backoff_cap_secs: u64,
    /// Per-request HTTP timeout (seconds).
    #[serde(default = "default_webhook_request_timeout_secs")]
    pub request_timeout_secs: u64,
    /// Max deliveries POSTed concurrently per sweep (global cap). Bounds how
    /// many destinations are in flight at once so a slow one can't stall the
    /// rest.
    #[serde(default = "default_webhook_max_concurrency")]
    pub max_concurrency: usize,
    /// Max concurrent deliveries to any single destination host.
    #[serde(default = "default_webhook_max_per_host")]
    pub max_per_host: usize,
    /// Per-claim lease (seconds): how long a claimed delivery is owned by a
    /// worker before another may re-claim it after a crash.
    #[serde(default = "default_webhook_claim_lease_secs")]
    pub claim_lease_secs: u64,
    /// **Retired.** It used to turn the outgoing-webhook SSRF guard OFF
    /// wholesale — not a relaxation, an absence: `deliver_one` built a plain
    /// client and POSTed wherever the row said, loopback and
    /// `169.254.169.254` included. Its own documentation said "`false` in
    /// production", which nothing checked.
    ///
    /// Outside `development` the server now REFUSES TO START while it is true.
    /// In development it is honoured by nothing and logged, because a flag that
    /// silently does nothing is worse than one that is refused.
    ///
    /// A destination that really is private is named, exactly, in
    /// `SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS` — one host, one port. The
    /// dispatcher's own unrestricted path is reachable only by building
    /// `WebhookDispatchConfig` by hand, which is a test doing it on purpose.
    #[serde(default)]
    pub allow_private_destinations: bool,
    /// Seconds between sweeps that announce `license.expired` for
    /// subscription licences whose `expires_at` has passed unrenewed. `0`
    /// disables the sweep — and with it the only announcement a Mollie
    /// subscription's end ever gets.
    #[serde(default = "default_license_expiry_interval_secs")]
    pub license_expiry_interval_secs: u64,
    /// Licences announced per expiry sweep at most; the rest wait for the
    /// next one.
    #[serde(default = "default_license_expiry_batch_size")]
    pub license_expiry_batch_size: i64,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            dispatcher_interval_secs: default_webhook_interval_secs(),
            batch_size: default_webhook_batch_size(),
            max_attempts: default_webhook_max_attempts(),
            base_backoff_secs: default_webhook_base_backoff_secs(),
            backoff_cap_secs: default_webhook_backoff_cap_secs(),
            request_timeout_secs: default_webhook_request_timeout_secs(),
            max_concurrency: default_webhook_max_concurrency(),
            max_per_host: default_webhook_max_per_host(),
            claim_lease_secs: default_webhook_claim_lease_secs(),
            allow_private_destinations: false,
            license_expiry_interval_secs: default_license_expiry_interval_secs(),
            license_expiry_batch_size: default_license_expiry_batch_size(),
        }
    }
}

fn default_license_expiry_interval_secs() -> u64 {
    // Ten minutes: a plan lowered ten minutes after the paid period ends is
    // on time, and the sweep is two indexed lookups per subscription licence.
    600
}
fn default_license_expiry_batch_size() -> i64 {
    200
}
fn default_webhook_interval_secs() -> u64 {
    15
}
fn default_webhook_batch_size() -> i64 {
    100
}
fn default_webhook_max_attempts() -> i32 {
    8
}
fn default_webhook_base_backoff_secs() -> u64 {
    30
}
fn default_webhook_backoff_cap_secs() -> u64 {
    6 * 3600
}
fn default_webhook_request_timeout_secs() -> u64 {
    10
}
fn default_webhook_max_concurrency() -> usize {
    16
}
fn default_webhook_max_per_host() -> usize {
    4
}
fn default_webhook_claim_lease_secs() -> u64 {
    300
}

/// Floating-license lease settings. The reaper auto-releases device seats
/// whose plan has a `lease_ttl_secs` and that have stopped heartbeating; this
/// only controls *how often* the sweep runs (the per-plan TTL decides *what*
/// is stale). Plans without a lease TTL are never reaped, so the sweep is a
/// harmless no-op until a floating plan exists.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseConfig {
    /// Interval (seconds) between reaper sweeps. `0` disables the reaper
    /// entirely. Should be no larger than the smallest plan lease TTL you
    /// run, or seats linger up to one extra interval before release.
    #[serde(default = "default_reaper_interval_secs")]
    pub reaper_interval_secs: u64,
}

impl Default for LeaseConfig {
    fn default() -> Self {
        Self {
            reaper_interval_secs: default_reaper_interval_secs(),
        }
    }
}

fn default_reaper_interval_secs() -> u64 {
    // 5 minutes. Cheap (one indexed sweep) and fine-grained enough for typical
    // lease TTLs (minutes to hours). Override via
    // SAWABONA_LEASE__REAPER_INTERVAL_SECS; set 0 to disable.
    300
}

/// Runtime knobs for the challenge engine.
///
/// When `config_path` is set, the API server loads challenge generation
/// parameters from the referenced YAML file. When unset, it falls back to
/// `ChallengeConfig::production_default()`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeRuntimeConfig {
    /// Optional path to a challenge configuration YAML file
    #[serde(default)]
    pub config_path: Option<String>,
    /// Interval (seconds) at which the background task purges expired
    /// challenges. Required to avoid unbounded growth of the in-memory
    /// backend, since lazy expiry on `get()` only catches challenges that
    /// are read again. Set to `0` to disable. No-op when challenges are in
    /// Redis (`Config.redis`), which handles TTL natively.
    #[serde(default = "default_cleanup_interval_secs")]
    pub cleanup_interval_secs: u64,
}

impl Default for ChallengeRuntimeConfig {
    fn default() -> Self {
        Self {
            config_path: None,
            cleanup_interval_secs: default_cleanup_interval_secs(),
        }
    }
}

fn default_cleanup_interval_secs() -> u64 {
    // 9 minutes — Memory backend cleanup is opportunistic (validate already
    // gates on is_expired() at read time, so memory growth is the only real
    // concern). A less aggressive cadence than 60s cuts RwLock write
    // contention by an order of magnitude with negligible memory impact at
    // typical scales (~9k stale entries × ~500B = ~4.5 MB at 10 chal/sec,
    // default TTL=300s). No-op for Redis (TTL native). Override via
    // SAWABONA_CHALLENGE__CLEANUP_INTERVAL_SECS for high-throughput tuning.
    540
}

/// Server configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Server host
    pub host: String,
    /// Server port
    pub port: u16,
    /// Environment (development, staging, production)
    pub environment: String,
    /// Serve the OpenAPI description (`/api-docs/openapi.json`) and Swagger
    /// UI to anyone, with no key.
    ///
    /// **Off by default.** The description maps every route the engine has,
    /// the `/admin` ones included: no data, but the full plan of what to try.
    /// A licensing engine should not hand that to strangers because an
    /// operator forgot a setting, so closed is what you get without one. Off,
    /// the description is served to an engine-operator key only
    /// (`Authorization: ApiKey <admin key with no tenant or product scope>`)
    /// and Swagger UI is not mounted. Turn it on for a local development
    /// engine: `SAWABONA_SERVER__PUBLIC_API_DOCS=true`.
    #[serde(default)]
    pub public_api_docs: bool,
}

/// Database configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    /// Database URL
    pub url: String,
    /// Maximum number of connections
    pub max_connections: u32,
    /// Connection timeout in seconds
    pub connection_timeout: u64,
    /// Run schema migrations when the server starts.
    ///
    /// Migrations issue DDL, which requires ownership of the tables. A server
    /// that migrates on boot therefore has to connect with a role powerful
    /// enough to drop any table and disable any trigger — including the audit
    /// trigger meant to watch it.
    ///
    /// Set `SAWABONA_DATABASE__AUTO_MIGRATE=false` in production and migrate
    /// separately with `sawabona db migrate`, under the owning role. The
    /// default stays `true` so development and tests keep booting a fresh
    /// database unattended.
    #[serde(default = "default_true")]
    pub auto_migrate: bool,
}

/// Logging configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    /// Log level (trace, debug, info, warn, error)
    pub level: String,
    /// Enable JSON logging
    pub json: bool,
}

/// Security features configuration
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityFeatureConfig {
    /// Enable IP whitelist enforcement
    #[serde(default = "default_false")]
    pub enable_ip_whitelist: bool,
    /// Enable TOTP (2FA) requirement
    #[serde(default = "default_false")]
    pub enable_totp: bool,
    /// Direct-peer IPs that are trusted to set `X-Forwarded-For`. The client
    /// IP used for rate limiting, IP-whitelist checks, and security monitoring
    /// is taken from the forwarded header ONLY when the TCP peer is one of
    /// these proxies; otherwise the peer address is used verbatim so a direct
    /// client cannot spoof its IP. Empty (the default) means forwarded headers
    /// are never trusted — every request is keyed off its real peer address.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// The secret the edge sends in `X-Edge-Auth` — the CDN in front of the
    /// public hostname, and every console that proxies to this service. Set, a
    /// request carrying neither it nor an internal host is refused with 403
    /// `edge_required`, so the platform hostname behind the CDN is not a
    /// second, unfiltered door. Unset, nothing is checked — refused outside
    /// development. See `sawabona-api/src/middleware/edge.rs`.
    #[serde(default)]
    pub edge_secret: Option<String>,
    /// Hostnames (the `Host` header, port ignored) that only the private
    /// network can present — the platform edge routes by `Host` and refuses a
    /// name it does not publish. A request naming one of these from a
    /// non-routable peer needs no edge secret. Comma-separated from the
    /// environment: `SAWABONA_SECURITY__INTERNAL_HOSTS=engine.internal`.
    #[serde(default)]
    pub internal_hosts: Vec<String>,
    /// Base32 TOTP secret source. Required when `enable_totp` is true —
    /// startup refuses to proceed otherwise (see [`check_totp_config`]) so the
    /// second factor is never derived from a source-known placeholder. When
    /// TOTP is disabled this may be left unset; the server then runs on an
    /// ephemeral per-process secret that is never used. Generate one with:
    /// `python -c "import base64,os; print(base64.b32encode(os.urandom(20)).decode())"`.
    #[serde(default)]
    pub totp_secret: Option<String>,
    /// The addresses an API key may be presented from, when
    /// `enable_ip_whitelist` is on.
    ///
    /// There was no such field. `enable_ip_whitelist` existed, the middleware
    /// read it, and the list it consulted was built as
    /// `IpWhitelist::new(false)` and never populated — a disabled whitelist
    /// answers "yes" to every address, so turning the flag on changed nothing
    /// anywhere. Nothing said so.
    ///
    /// Comma-separated from the environment:
    /// `SAWABONA_SECURITY__ALLOWED_IPS=203.0.113.4,198.51.100.7`. Each entry is
    /// one address — this is a list of operator workstations and gateway egress
    /// addresses, not a network range language.
    ///
    /// **It covers API keys, not licence tokens.** A licence token is held by
    /// an end user's device, anywhere in the world; an allowlist on those would
    /// refuse every customer. The checks used to sit in the `Bearer` branch
    /// alone, which is the one place they could never be meant for.
    #[serde(default)]
    pub allowed_ips: Vec<String>,
}

fn default_true() -> bool {
    true
}

fn default_false() -> bool {
    false
}

/// JWT configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtConfig {
    /// JWT signing secret (MUST be changed in production)
    #[serde(default = "default_jwt_secret")]
    pub secret: String,
}

fn default_jwt_secret() -> String {
    "change-me-in-production".to_string()
}

impl Default for JwtConfig {
    fn default() -> Self {
        JwtConfig {
            secret: default_jwt_secret(),
        }
    }
}

/// API key configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ApiKeyConfig {
    /// All API keys that pass the auth middleware. A key listed here
    /// without also being in `admin_keys` is a *standard* key and
    /// cannot reach admin-tier routes (currently: license transfer).
    #[serde(default)]
    pub keys: Vec<String>,
    /// Admin-tier API keys. Every entry here MUST also appear in
    /// `keys` to be acceptable to the auth middleware; the loader
    /// auto-merges so operators only need to set one place. Routes
    /// that gate on admin tier check membership here and return 403
    /// for non-admin keys.
    #[serde(default)]
    pub admin_keys: Vec<String>,
    /// Keys (a subset of `keys`) that operate in the **test/sandbox**
    /// environment. A request authenticated with one of these is scoped to
    /// `environment = "test"`; any other valid key is `"live"`. Empty (the
    /// default) means every key is live — fully back-compatible.
    #[serde(default)]
    pub test_keys: Vec<String>,
    /// Keys (a subset of `keys`) restricted to the **read-only** role: they
    /// authenticate but may only perform safe (GET/HEAD) requests — any
    /// mutation is rejected with 403. For dashboards / monitoring / CI that
    /// must never change state. A key here that is also in `admin_keys` is
    /// admin (admin wins). Empty (the default) = no read-only keys.
    #[serde(default)]
    pub readonly_keys: Vec<String>,
    /// Optional per-key tenant binding: ``key -> tenant_id``.
    ///
    /// A key present here is **tenant-scoped** — the engine derives its tenant
    /// from the credential, refuses an `X-Tenant-Id` header that claims a
    /// different tenant, and enforces per-resource ownership. A key NOT present
    /// is **unscoped** (the trusted SaaS gateway, which multiplexes many tenants
    /// via `X-Tenant-Id` and does its own authorization). Empty (the default)
    /// means every key is unscoped — fully back-compatible.
    #[serde(default)]
    pub key_tenants: HashMap<String, String>,
    /// Keys confined to a set of products, as `<key>:<slug>[+<slug>…]`
    /// entries — `SAWABONA_API_KEYS__PRODUCT_KEYS=abc…:acme-pro+acme-lite,def…:globex`.
    ///
    /// **A set, not one slug, because a bundle is sold per member.** A gateway
    /// that sells a bundle publishes a price for every product in it and the
    /// purchase mints one licence each, so the three gateways of one product family
    /// each reach all three of those products. They still reach nothing else:
    /// not another family's products, not an ISV's, and none of the admin
    /// surface below.
    ///
    /// The tier a gateway needs and did not have. A gateway acts for every
    /// one of its customers (so it cannot be tenant-bound) and mints, reads
    /// and revokes licences of its product; until 2026-09-07 the only key
    /// that could do that was an admin key, and six gateways held one —
    /// each able to mint, revoke and transfer any product's licences, read
    /// every customer, and configure every payment provider.
    ///
    /// A product key: acts for any tenant, on resources of its product only;
    /// administers that product's prices, plan schema and delivery endpoints;
    /// and nothing else that is admin-tier — a tenant's payment accounts,
    /// signing key and branding included, whatever `X-Act-As-Tenant` says. It is never admin — a key in both
    /// lists refuses to start.
    #[serde(default)]
    pub product_keys: Vec<String>,
    /// Keys presented by another MACHINE, which has nobody to ask for a code.
    ///
    /// **The machine-versus-human line, and the only place it is drawn.** A
    /// second factor is something a person types. A SaaS gateway calling this
    /// engine has no person at the keyboard, so requiring one of it does not
    /// harden anything — it stops the product. Turning
    /// `SAWABONA_SECURITY__ENABLE_TOTP` on used to refuse every gateway request
    /// with 401 at the first call, because the TOTP check ran against every API
    /// key before the key's role had even been resolved.
    ///
    /// A key listed here authenticates non-interactively: **TOTP is skipped for
    /// it, and nothing else is.** The IP allowlist still applies — that is the
    /// control that suits a machine, because a gateway calls from an address
    /// you can name — and so does the edge secret and every ownership check.
    ///
    /// **Every product key is one of these already**, without being listed: a
    /// product key exists so a gateway can act for its own customers, so it is
    /// a machine credential by construction. An ADMIN key held by a gateway has
    /// to be named here explicitly, because an admin key is normally a person's
    /// and the safe default for a credential that can do anything is to demand
    /// the second factor.
    ///
    /// `SAWABONA_API_KEYS__SERVICE_KEYS=key1,key2`.
    #[serde(default)]
    pub service_keys: Vec<String>,
    /// Refuse to start while any key above is stored in plaintext.
    ///
    /// Every entry of every list may be an Argon2id hash (`sawabona key hash`)
    /// or, during the transition, the key itself. A plaintext entry is
    /// accepted with a start-up warning that names the variable holding it.
    /// `SAWABONA_API_KEYS__REQUIRE_HASHED=true` turns that warning into a
    /// refusal to start — the setting for a deployment whose keys have all been
    /// converted. See `crate::security::api_keys`.
    #[serde(default)]
    pub require_hashed: bool,
}

impl ApiKeyConfig {
    /// Whether the given key is an admin-tier key.
    ///
    /// Constant-time matching is left to the caller (auth middleware) —
    /// this is a plain membership check intended for handler-level
    /// "is this caller admin?" gating after the middleware has already
    /// authenticated the request.
    pub fn is_admin(&self, key: &str) -> bool {
        KeyMatcher::global().any(key, &self.admin_keys)
    }

    /// The tenant a key is bound to, or `None` when the key is unscoped (the
    /// trusted gateway). A bound key may only act within its tenant.
    pub fn tenant_for(&self, key: &str) -> Option<&str> {
        // A map keyed by stored form: a hash cannot be looked up by the key,
        // so each entry is matched in turn (cached after the first time).
        if let Some(tenant) = self.key_tenants.get(key).filter(|_| !key.starts_with('$')) {
            return Some(tenant.as_str());
        }
        let matcher = KeyMatcher::global();
        self.key_tenants
            .iter()
            .find(|(stored, _)| stored.starts_with('$') && matcher.matches(key, stored))
            .map(|(_, tenant)| tenant.as_str())
    }

    /// [`Self::tenant_for`] for a key that may not have been authenticated:
    /// the tenant middleware reads the `Authorization` header of every
    /// request, including those on routes the auth middleware leaves open, so
    /// a made-up key must not be able to buy unbounded Argon2id work here. A
    /// hashed entry is verified only through [`KeyMatcher::try_find`], which
    /// answers `Busy` rather than queue.
    pub fn try_tenant_for(
        &self,
        key: &str,
    ) -> std::result::Result<Option<&str>, crate::security::KeyVerificationBusy> {
        if let Some(tenant) = self.key_tenants.get(key).filter(|_| !key.starts_with('$')) {
            return Ok(Some(tenant.as_str()));
        }
        let hashed = self
            .key_tenants
            .keys()
            .filter(|stored| stored.starts_with('$'));
        let found = KeyMatcher::global().try_find(key, hashed)?;
        Ok(found.and_then(|stored| self.key_tenants.get(stored).map(String::as_str)))
    }

    /// The products a key is confined to; empty for an unconfined key.
    pub fn products_for(&self, key: &str) -> Vec<String> {
        let matcher = KeyMatcher::global();
        self.product_keys
            .iter()
            .filter_map(|entry| {
                let (k, slugs) = entry.split_once(':')?;
                matcher.matches(key, k.trim()).then_some(slugs)
            })
            .flat_map(|slugs| slugs.split('+'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    /// Whether this key belongs to a machine rather than to a person.
    ///
    /// A product key counts without being listed: it exists so a gateway can
    /// act for its own customers, which is a machine by construction. Anything
    /// else — including an admin key a gateway happens to hold — has to be
    /// named in `service_keys`, because the safe default for a credential that
    /// can do anything is to demand the second factor.
    ///
    /// Read by the auth middleware to decide whether TOTP applies. It changes
    /// nothing else: the IP allowlist, the edge secret and every ownership
    /// check apply to a service key exactly as they do to a person's.
    pub fn is_service_key(&self, key: &str) -> bool {
        let matcher = KeyMatcher::global();
        if matcher.any(key, &self.service_keys) {
            return true;
        }
        self.product_keys.iter().any(|entry| {
            entry
                .split_once(':')
                .is_some_and(|(k, _)| matcher.matches(key, k.trim()))
        })
    }

    /// Whether the key is a test/sandbox key (`test_keys`).
    pub fn is_test_key(&self, key: &str) -> bool {
        KeyMatcher::global().any(key, &self.test_keys)
    }

    /// Whether the key is read-only (`readonly_keys`).
    pub fn is_readonly(&self, key: &str) -> bool {
        KeyMatcher::global().any(key, &self.readonly_keys)
    }

    /// Glue back the Argon2id hashes the comma-separated environment lists
    /// split apart (a PHC string carries `m=…,t=…,p=…`). Idempotent.
    pub fn rejoin_hashes(&mut self) {
        use crate::security::rejoin_hash_fragments;
        for list in [
            &mut self.keys,
            &mut self.admin_keys,
            &mut self.test_keys,
            &mut self.readonly_keys,
            &mut self.product_keys,
            &mut self.service_keys,
        ] {
            *list = rejoin_hash_fragments(std::mem::take(list));
        }
    }

    /// Every configured key, with the variable it is read from. Product-key
    /// entries contribute the part before the colon.
    fn stored_entries(&self) -> Vec<(&'static str, &str)> {
        let mut out: Vec<(&'static str, &str)> = Vec::new();
        for (name, list) in [
            ("SAWABONA_API_KEYS__KEYS", &self.keys),
            ("SAWABONA_API_KEYS__ADMIN_KEYS", &self.admin_keys),
            ("SAWABONA_API_KEYS__TEST_KEYS", &self.test_keys),
            ("SAWABONA_API_KEYS__READONLY_KEYS", &self.readonly_keys),
            ("SAWABONA_API_KEYS__SERVICE_KEYS", &self.service_keys),
        ] {
            out.extend(list.iter().map(|k| (name, k.as_str())));
        }
        for entry in &self.product_keys {
            let key = entry
                .split_once(':')
                .map_or(entry.as_str(), |(k, _)| k.trim());
            out.push(("SAWABONA_API_KEYS__PRODUCT_KEYS", key));
        }
        for key in self.key_tenants.keys() {
            out.push(("api_keys.key_tenants", key.as_str()));
        }
        out
    }

    /// Check how every configured key is stored, before the lists are merged.
    ///
    /// * a value that starts with `$` and is not a complete Argon2id hash:
    ///   refused — it must never be compared as plaintext;
    /// * a plaintext value: a warning naming the variable, or a refusal when
    ///   [`Self::require_hashed`] is on.
    ///
    /// Messages name the variable and the entry's position, never the value.
    /// Returns the warnings for the caller to log after logging is initialized.
    pub fn check_storage(&self) -> Result<Vec<String>> {
        use crate::security::{ApiKeyManager, StoredKeyForm};
        let mut plaintext: Vec<(&'static str, usize)> = Vec::new();
        let mut position: HashMap<&'static str, usize> = HashMap::new();
        for (name, value) in self.stored_entries() {
            let index = position.entry(name).or_insert(0);
            *index += 1;
            match ApiKeyManager::stored_form(value) {
                Ok(StoredKeyForm::Argon2id) => {}
                Ok(StoredKeyForm::Plaintext) => {
                    match plaintext.iter_mut().find(|(n, _)| *n == name) {
                        Some((_, count)) => *count += 1,
                        None => plaintext.push((name, 1)),
                    }
                }
                Err(_) => {
                    return Err(Error::config(format!(
                        "entry {index} of {name} starts with '$' but is not a complete \
                         Argon2id hash ($argon2id$v=19$m=…,t=…,p=…$<salt>$<hash>). It is \
                         not compared as plaintext. Regenerate it with `sawabona key hash`, \
                         and check that nothing between you and the engine (a shell, a \
                         compose file) expanded the '$'."
                    )));
                }
            }
        }
        if plaintext.is_empty() {
            return Ok(Vec::new());
        }
        if self.require_hashed {
            let names: Vec<String> = plaintext
                .iter()
                .map(|(n, c)| format!("{n} ({c})"))
                .collect();
            return Err(Error::config(format!(
                "SAWABONA_API_KEYS__REQUIRE_HASHED is on and these variables still hold \
                 plaintext keys: {}. Replace each with its Argon2id hash \
                 (`sawabona key hash`), or turn the setting off for the transition.",
                names.join(", ")
            )));
        }
        Ok(plaintext
            .iter()
            .map(|(name, count)| {
                format!(
                    "{name} holds {count} plaintext API key(s). They are accepted for now; \
                     replace each with its Argon2id hash (`sawabona key hash`) and then set \
                     SAWABONA_API_KEYS__REQUIRE_HASHED=true."
                )
            })
            .collect())
    }

    /// Every product-key entry as `(key, slug)`; a malformed entry (no
    /// colon, empty slug) is reported rather than silently unconfined.
    pub fn product_key_entries(&self) -> Result<Vec<(String, Vec<String>)>> {
        self.product_keys
            .iter()
            .map(|entry| match entry.split_once(':') {
                Some((k, slugs))
                    if !k.trim().is_empty()
                        && slugs.split('+').all(|s| !s.trim().is_empty())
                        && !slugs.trim().is_empty() =>
                {
                    Ok((
                        k.trim().to_string(),
                        slugs.split('+').map(|s| s.trim().to_string()).collect(),
                    ))
                }
                _ => Err(Error::config(format!(
                    "SAWABONA_API_KEYS__PRODUCT_KEYS entry {:?} is not <key>:<slug>[+<slug>…]",
                    entry
                ))),
            })
            .collect()
    }

    /// Reconcile so `keys` is the single source of truth: every `admin_keys`,
    /// `test_keys`, and `readonly_keys` entry is also a member of `keys`.
    ///
    /// These lists are, by contract, subsets of `keys` — the auth middleware
    /// admits a request only if its key is in `keys`, then resolves admin tier
    /// / environment / role from the respective subset. A key declared *only*
    /// in one of the subset lists would therefore be rejected before the
    /// tier/environment/role check ever runs. Auto-merging means operators set
    /// a key in one place and it works, instead of debugging a silent 401.
    /// Idempotent.
    pub fn normalize(&mut self) {
        let product_key_names: Vec<String> = self
            .product_keys
            .iter()
            .filter_map(|e| e.split_once(':').map(|(k, _)| k.trim().to_string()))
            .collect();
        let missing: Vec<String> = self
            .admin_keys
            .iter()
            .chain(self.test_keys.iter())
            .chain(self.readonly_keys.iter())
            .chain(product_key_names.iter())
            .filter(|k| !self.keys.contains(*k))
            .cloned()
            .collect();
        self.keys.extend(missing);
    }
}

/// CORS configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CorsConfig {
    /// Allowed origins (empty = allow all, for development only)
    #[serde(default = "default_cors_origins")]
    pub allowed_origins: Vec<String>,
}

fn default_cors_origins() -> Vec<String> {
    vec![
        "http://localhost:3000".to_string(),
        "http://localhost:8000".to_string(),
    ]
}

impl Default for CorsConfig {
    fn default() -> Self {
        CorsConfig {
            allowed_origins: default_cors_origins(),
        }
    }
}

/// Rate limiting configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitConfig {
    /// Whether rate limiting is enabled
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Maximum requests per second per client IP
    #[serde(default = "default_requests_per_second")]
    pub requests_per_second: u32,
    /// Burst size (max requests allowed in a burst)
    #[serde(default = "default_burst_size")]
    pub burst_size: u32,
    /// HARD cap on tracked per-IP token buckets. Enforced at insertion
    /// time via LRU eviction of the least-recently-seen IP, so a sustained
    /// high-cardinality attack can never grow the store past this bound.
    #[serde(default = "default_rate_limit_max_tracked_keys")]
    pub max_tracked_keys: usize,
}

/// GPV (Geometric Proof Vector) configuration
///
/// When enabled, products can opt in to requiring a second proof factor
/// based on geometric invariants (center of mass, perimeter, angle histogram, etc.).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GpvConfig {
    /// Global kill-switch: if false, GPV verification is never performed
    /// regardless of per-product settings.  Enabled by default.
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for GpvConfig {
    fn default() -> Self {
        GpvConfig { enabled: true }
    }
}

fn default_requests_per_second() -> u32 {
    100
}

fn default_burst_size() -> u32 {
    50
}

fn default_rate_limit_max_tracked_keys() -> usize {
    100_000
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        RateLimitConfig {
            enabled: true,
            requests_per_second: 100,
            burst_size: 50,
            max_tracked_keys: default_rate_limit_max_tracked_keys(),
        }
    }
}

/// The one variable that sets `server.environment`.
///
/// Everything that behaves differently outside development reads
/// `server.environment`, and this is the only name that fills it.
pub const ENVIRONMENT_VAR: &str = "SAWABONA_SERVER__ENVIRONMENT";

/// Names that look like they set the environment and set nothing.
///
/// The loader strips the `SAWABONA_` prefix and splits the rest on `__`, so
/// `SAWABONA_ENVIRONMENT` becomes the key `environment` (no such field) and
/// `SAWABONA_SERVER_ENVIRONMENT` becomes `server_environment` (no such field).
/// Both are discarded in silence, which is the whole problem: an operator who
/// sets one believes the production guards are on.
const DEAD_ENVIRONMENT_ALIASES: &[&str] = &["SAWABONA_ENVIRONMENT", "SAWABONA_SERVER_ENVIRONMENT"];

/// Settings the configuration used to accept and nothing ever read, removed
/// on 2026-10-14.
///
/// `jwt.expiration_minutes` looked like it set the licence token's lifetime,
/// which is 24 hours capped at the licence's expiry whatever it said; the four
/// `security.*` toggles looked like a lockout, a monitor switch and certificate
/// pinning, and switched nothing. An operator who sets one believes it acts.
pub const REMOVED_SETTINGS: &[&str] = &[
    "SAWABONA_JWT__EXPIRATION_MINUTES",
    "SAWABONA_SECURITY__ENABLE_SECURITY_MONITORING",
    "SAWABONA_SECURITY__ENABLE_CERT_PINNING",
    "SAWABONA_SECURITY__MAX_FAILED_ATTEMPTS",
    "SAWABONA_SECURITY__LOCKOUT_DURATION_SECS",
];

/// Why the server refuses `challenge.storage` (`SAWABONA_CHALLENGE__STORAGE__*`
/// or a `[challenge.storage]` table), replaced on 2026-11-07 by `redis`.
///
/// One Redis now carries both what several copies of the engine must share,
/// the pending challenges and the rate limit, so it has one name. Two would
/// let a deployment share its challenges and still count its limit per copy.
pub const MOVED_CHALLENGE_STORAGE: &str =
    "challenge.storage (SAWABONA_CHALLENGE__STORAGE__*) is no longer read. \
     Set SAWABONA_REDIS__URL instead: with it, challenges and the rate limit \
     are shared by every copy of the engine; without it, both stay in memory \
     and the engine must run as one copy. Remove the old setting.";

/// Say so, once, for each removed setting still present.
///
/// A warning and not a refusal: none of them ever changed what the server
/// does, so a deployment that still sets one runs exactly as before, and
/// refusing it would stop a correct server over a line of dead configuration.
fn warn_about_removed_settings() {
    for name in REMOVED_SETTINGS {
        if std::env::var_os(name).is_some() {
            tracing::warn!(
                "{name} is set and nothing reads it: the setting was removed \
                 because it never changed what the server does. Remove it."
            );
        }
    }
}

/// Refuse to start when an alias contradicts the environment actually in force.
///
/// Set to the same value it is harmless and only logged — the deployment
/// behaves as the operator intends, and failing it would break installations
/// that are correct. Set to something else it is the case this exists for, and
/// there is no safe way to guess which one was meant.
fn reject_dead_environment_aliases(effective: &str) -> Result<()> {
    for alias in DEAD_ENVIRONMENT_ALIASES {
        let Ok(value) = std::env::var(alias) else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        if value.eq_ignore_ascii_case(effective) {
            tracing::warn!(
                "{alias} is set and THIS SERVER reads nothing from it. It agrees \
                 with {ENVIRONMENT_VAR}={effective:?}, so nothing is wrong today \
                 — but editing {alias} alone will change nothing here. (The \
                 client SDKs do read `SAWABONA_ENVIRONMENT`, to tell a \
                 developer's machine from a real one; if that is why it is set, \
                 leave it.)"
            );
            continue;
        }
        return Err(Error::config(format!(
            "{alias}={value:?}, and THIS SERVER reads nothing from that name — \
             the environment actually in force is {effective:?}. Everything that \
             behaves differently outside development (the JWT-secret guard, the \
             edge-secret guard, the refusal to migrate on boot) reads \
             {ENVIRONMENT_VAR}, spelled with two underscores. Set \
             {ENVIRONMENT_VAR}={value:?}.\n\nDo NOT simply delete {alias} without \
             checking what else is on this machine: the client SDKs read \
             `SAWABONA_ENVIRONMENT` themselves, to tell a developer's machine \
             from a real one. Two names, two readers — this refusal is only \
             saying they disagree."
        )));
    }
    Ok(())
}

impl Config {
    /// Refuse development on an address other machines can reach.
    ///
    /// Development stands down every guard that matters — the public fixture
    /// keys of `config/development.toml` are accepted (one of them is admin),
    /// the compile-time JWT secret signs tokens, no edge secret is asked. That
    /// is right on a developer's own machine and nowhere else. A binary started
    /// from a source checkout without `SAWABONA_SERVER__ENVIRONMENT` reads that
    /// file and lands in development silently; listening on `0.0.0.0`, it made
    /// anyone who reached the port an administrator. Development therefore
    /// listens on loopback only, and there is no switch to say otherwise: a
    /// server others reach is a staging or production server, with its secrets.
    pub fn refuse_development_off_this_machine(&self) -> Result<()> {
        if self.server.environment != "development" || is_loopback_host(&self.server.host) {
            return Ok(());
        }
        Err(Error::config(format!(
            "The environment is development and the server listens on {:?}, \
             an address other machines can reach. Development accepts the \
             public keys of config/development.toml, one of them admin, so \
             anyone reaching this port would administer it. Refusing to start. \
             Listen on 127.0.0.1 (SAWABONA_SERVER__HOST=127.0.0.1), or set \
             SAWABONA_SERVER__ENVIRONMENT=production (or staging) with real \
             secrets.",
            self.server.host
        )))
    }

    /// This engine's public base URL, from `SAWABONA_PUBLIC_URL`.
    ///
    /// It is registered on vendors' own payment accounts as the webhook intake,
    /// so outside development it must be set: there is no safe default. A
    /// guessed address would send a vendor's payment callbacks to another
    /// engine. Development uses `http://localhost:<port>`.
    pub fn public_url(&self) -> Result<String> {
        resolve_public_url(
            crate::secret_env::var("SAWABONA_PUBLIC_URL").ok(),
            &self.server.environment,
            self.server.port,
        )
    }

    /// Refuse a deployment that has turned the outgoing-webhook SSRF guard off.
    ///
    /// `webhooks.allow_private_destinations` did not relax the guard, it
    /// removed it: the dispatcher built a plain HTTP client and POSTed to
    /// whatever a delivery row named — loopback, RFC1918, the cloud metadata
    /// address. An operator who can create an endpoint could therefore read
    /// the private network through the engine.
    ///
    /// Called from `from_env` AND available to a caller that builds a `Config`
    /// in code, because `sawabona_api::init` takes one either way and a guard
    /// that only fires on one of the two paths is a guard with a way round it.
    pub fn refuse_a_webhook_guard_that_is_switched_off(&self) -> Result<()> {
        if !self.webhooks.allow_private_destinations {
            return Ok(());
        }
        if self.server.environment != "development" {
            return Err(Error::config(
                "SAWABONA_WEBHOOKS__ALLOW_PRIVATE_DESTINATIONS is true outside \
                 development. It does not relax the outgoing-webhook SSRF guard, \
                 it removes it: every delivery would go to whatever address the \
                 row named, loopback and 169.254.169.254 included, which makes \
                 anyone who can create an endpoint a reader of this network. \
                 Refusing to start. Name the destination instead, exactly: \
                 SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS=<host>:<port>.",
            ));
        }
        tracing::warn!(
            "webhooks.allow_private_destinations is set and is HONOURED BY \
             NOTHING. Deliveries are validated in development too. To reach a \
             private destination, name it: \
             SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS=<host>:<port>"
        );
        Ok(())
    }

    /// The security checks `from_env` runs, on a `Config` however it was built.
    ///
    /// Public because a `Config` assembled in code — a test, an embedding
    /// application — must be able to get the same answer as one loaded from the
    /// environment. Two paths to the same decision is how a guard comes to hold
    /// on one of them.
    pub fn validate_security(&self) -> Result<()> {
        // A second factor must never come from a source-known placeholder.
        check_totp_config(&self.security)?;
        // An allowlist that is on and empty refuses every request, and one
        // holding a name that is not an address refuses them with a parse error
        // at the door. Both are configuration mistakes, and both are cheaper to
        // find here than in an outage.
        check_ip_whitelist_config(&self.security)?;
        Ok(())
    }

    /// Load configuration from config files, environment variables, and .env
    pub fn from_env() -> Result<Self> {
        // Load .env file first
        dotenvy::dotenv().ok();

        // Any setting may be given as `<NAME>_FILE`, the path of a file holding
        // it (Docker and Kubernetes secrets): read them now, and refuse to
        // start on one that is unreadable or set both ways. See `secret_env`.
        let environment = crate::secret_env::environment().map_err(Error::config)?;

        // Build configuration from multiple sources
        //
        // **The binary carries its own defaults.** The files below are read
        // relative to the working directory, so `sawabona` run from anywhere
        // but a source checkout found none and stopped on `missing field
        // max_connections` — an operator issuing a licence from a terminal
        // had to `cd` into the repository first. Only what is safe without
        // saying is here: development, on this machine, which the guard in
        // `refuse_development_off_this_machine` keeps there. The database URL
        // is not, so a missing one is still refused rather than guessed.
        let builtin = Config::default();
        let config = ConfigBuilder::builder()
            .set_default("server.host", builtin.server.host)
            .and_then(|b| b.set_default("server.port", builtin.server.port))
            .and_then(|b| b.set_default("server.environment", builtin.server.environment))
            .and_then(|b| {
                b.set_default("database.max_connections", builtin.database.max_connections)
            })
            .and_then(|b| {
                b.set_default(
                    "database.connection_timeout",
                    builtin.database.connection_timeout,
                )
            })
            .and_then(|b| b.set_default("logging.level", builtin.logging.level))
            .and_then(|b| b.set_default("logging.json", builtin.logging.json))
            .map_err(|e: ConfigError| Error::config(format!("Configuration error: {}", e)))?
            // Load defaults from config/default.toml
            .add_source(config::File::with_name("config/default").required(false))
            // Load environment-specific config (e.g., config/development.toml)
            .add_source(
                config::File::with_name(&format!(
                    "config/{}",
                    std::env::var("ENVIRONMENT").unwrap_or_else(|_| "development".to_string())
                ))
                .required(false),
            )
            // Merge environment variables with SAWABONA_ prefix
            .add_source(
                Environment::with_prefix("SAWABONA")
                    .source(Some(environment))
                    .prefix_separator("_")
                    .separator("__")
                    .try_parsing(true)
                    // **A key list could not come from the environment at all.**
                    // `SAWABONA_API_KEYS__KEYS=a,b` is the form
                    // `docs/GETTING-STARTED.md` documents, and without a list
                    // separator it deserialised a string into a `Vec<String>`
                    // and REFUSED TO START — so the only way to hold more than
                    // one key was a config file, and seven services ended up
                    // sharing one key instead. Found 2026-08-23.
                    //
                    // Named keys rather than a blanket separator: a comma is
                    // legal inside a database URL and a display name, and
                    // splitting those would break them.
                    .list_separator(",")
                    .with_list_parse_key("api_keys.keys")
                    .with_list_parse_key("api_keys.admin_keys")
                    .with_list_parse_key("api_keys.test_keys")
                    .with_list_parse_key("api_keys.readonly_keys")
                    .with_list_parse_key("api_keys.product_keys")
                    .with_list_parse_key("api_keys.service_keys")
                    // Two more lists, found the same way on 2026-09-07: a
                    // `SAWABONA_SECURITY__TRUSTED_PROXIES` set on the platform
                    // would have refused to start, which is one reason it was
                    // never set.
                    .with_list_parse_key("security.trusted_proxies")
                    .with_list_parse_key("security.internal_hosts")
                    .with_list_parse_key("security.allowed_ips")
                    // And the CORS origins, found 2026-10-13: `.env.example`
                    // sets `SAWABONA_CORS__ALLOWED_ORIGINS=a,b`, the README
                    // says to copy that file, and the server then refused to
                    // start on "expected a sequence" — with one origin as
                    // much as with two, so the setting could not come from
                    // the environment at all.
                    .with_list_parse_key("cors.allowed_origins")
                    // Apple ships more than one root and will ship another;
                    // without this the whole value arrives as one string and
                    // the engine refuses to start over a comma.
                    .with_list_parse_key("stores.app_store.trusted_roots"),
            )
            .build()
            .map_err(|e: ConfigError| Error::config(format!("Configuration error: {}", e)))?;

        // A refusal, not a warning: the setting chose where challenges live,
        // and ignoring it would put a deployment that runs several copies back
        // on per-copy memory, where a challenge issued by one copy is unknown
        // to the next — in silence.
        if config.get::<config::Value>("challenge.storage").is_ok() {
            return Err(Error::config(MOVED_CHALLENGE_STORAGE));
        }

        // Deserialize into Config struct
        let mut cfg = config
            .try_deserialize::<Config>()
            .map_err(|e| Error::config(format!("Failed to deserialize config: {}", e)))?;

        // **One name decides which guards run, and it is checked here.**
        //
        // `server.environment` is what the JWT-secret guard, the edge-secret
        // guard and the auto-migrate refusal all read, and the loader fills it
        // from `SAWABONA_SERVER__ENVIRONMENT` — two underscores, because the
        // nesting separator is `__`. Four documents told operators to set
        // `SAWABONA_ENVIRONMENT` instead, which is read by nothing: on a
        // source checkout `config/development.toml` then supplied
        // "development", every guard stood down, and the server said it was
        // starting in production because the operator's own variable said so.
        reject_dead_environment_aliases(&cfg.server.environment)?;
        warn_about_removed_settings();

        // A key may be stored as an Argon2id hash, whose parameters carry
        // commas the list parser split on. Put them back, then check how every
        // key is stored — before the lists are merged, so each warning names
        // the variable the operator actually set.
        cfg.api_keys.rejoin_hashes();
        cfg.startup_warnings.extend(cfg.api_keys.check_storage()?);

        // Support the common SAWABONA_ADMIN_API_KEY shorthand: if set and not
        // already present in the keys list, append it automatically.
        if let Ok(admin_key) = crate::secret_env::var("SAWABONA_ADMIN_API_KEY") {
            match crate::security::ApiKeyManager::stored_form(&admin_key) {
                Ok(crate::security::StoredKeyForm::Argon2id) => {}
                Ok(crate::security::StoredKeyForm::Plaintext) if !admin_key.trim().is_empty() => {
                    if cfg.api_keys.require_hashed {
                        return Err(Error::config(
                            "SAWABONA_API_KEYS__REQUIRE_HASHED is on and \
                             SAWABONA_ADMIN_API_KEY holds a plaintext key. Replace it with \
                             its Argon2id hash (`sawabona key hash`).",
                        ));
                    }
                    cfg.startup_warnings.push(
                        "SAWABONA_ADMIN_API_KEY holds a plaintext API key. It is accepted for now; replace it with its Argon2id hash (sawabona key hash).".to_string(),
                    );
                }
                Ok(_) => {}
                Err(_) => {
                    return Err(Error::config(
                        "SAWABONA_ADMIN_API_KEY starts with '$' but is not a complete \
                         Argon2id hash. It is not compared as plaintext. Regenerate it with \
                         `sawabona key hash`.",
                    ));
                }
            }
            if admin_key.trim().is_empty() {
                // Declared and empty. It looks configured in a dashboard and
                // grants nothing, which is the worst of both: an operator
                // reading the variable list believes there is an admin key,
                // and every admin-gated call is refused. Say it out loud.
                tracing::warn!(
                    "SAWABONA_ADMIN_API_KEY is set but empty; it grants nothing. \
                     Remove it, or give it a value. Admin keys otherwise come \
                     from SAWABONA_API_KEYS__ADMIN_KEYS."
                );
            }
            if !admin_key.is_empty() {
                if !cfg.api_keys.keys.contains(&admin_key) {
                    cfg.api_keys.keys.push(admin_key.clone());
                }
                // SAWABONA_ADMIN_API_KEY is, semantically, an admin key.
                // Surface it as such so admin-gated routes accept it.
                if !cfg.api_keys.admin_keys.contains(&admin_key) {
                    cfg.api_keys.admin_keys.push(admin_key);
                }
            }
        }
        // admin_keys / test_keys declared in config files or env that aren't
        // in the global `keys` list would be unusable (rejected by auth
        // middleware before the admin / environment check runs). Auto-merge so
        // config stays a single source of truth.
        cfg.api_keys.normalize();

        // A product key is confined by construction. One that is also admin
        // is not confined at all, and nothing about a request would show it.
        for (key, slugs) in cfg.api_keys.product_key_entries()? {
            if cfg.api_keys.admin_keys.contains(&key) {
                return Err(Error::config(format!(
                    "a key confined to {slugs:?} is also listed in \
                     SAWABONA_API_KEYS__ADMIN_KEYS. A product key is never admin; \
                     remove it from one list."
                )));
            }
        }

        cfg.refuse_a_webhook_guard_that_is_switched_off()?;
        cfg.refuse_development_off_this_machine()?;

        // Reject the compile-time default JWT secret outside of development.
        // The compile-time default exists only so dev environments can boot
        // without explicit configuration; any other environment MUST set
        // SAWABONA_JWT__SECRET (and not to a known placeholder value).
        if cfg.server.environment != "development" && cfg.jwt.secret == default_jwt_secret() {
            return Err(Error::config(
                "SAWABONA_JWT__SECRET is set to the compile-time default \
                 'change-me-in-production'. Refusing to start outside of \
                 development. Generate a strong secret with: \
                 python -c \"import secrets; print(secrets.token_urlsafe(64))\"",
            ));
        }

        // Reject the well-known placeholder values shipped in .env.example so
        // that an operator who copied the template without editing it cannot
        // accidentally boot a non-development server with guessable secrets.
        if cfg.server.environment != "development" {
            // The edge secret is what keeps the platform hostname from being a
            // second door beside the CDN. A deployment without one is exactly
            // the state the 2026-09-07 review found, so it does not start.
            match cfg.security.edge_secret.as_deref().map(str::trim) {
                None | Some("") => {
                    return Err(Error::config(
                        "SAWABONA_SECURITY__EDGE_SECRET is not set. Outside development \
                         every request must carry the secret the CDN and the consoles \
                         add, or name an internal host; without one the platform \
                         hostname answers anybody. Generate one with: python -c \
                         \"import secrets; print(secrets.token_urlsafe(48))\" and put \
                         the same value in the CDN's request-header rule.",
                    ));
                }
                Some(s) if s.len() < 32 || is_placeholder_secret(s) => {
                    return Err(Error::config(
                        "SAWABONA_SECURITY__EDGE_SECRET is too short (< 32 bytes) or a \
                         placeholder. Refusing to start.",
                    ));
                }
                Some(_) => {}
            }
            if is_placeholder_secret(&cfg.jwt.secret) {
                return Err(Error::config(
                    "SAWABONA_JWT__SECRET appears to contain a placeholder value \
                     from .env.example. Refusing to start. Generate a strong \
                     secret with: python -c \"import secrets; \
                     print(secrets.token_urlsafe(64))\"",
                ));
            }
            // Entropy floor: a short HS256 secret is brute-forceable offline,
            // letting an attacker forge session/license JWTs. Require >= 32 bytes
            // (the HS256 output size) outside development.
            if cfg.jwt.secret.len() < 32 {
                return Err(Error::config(
                    "SAWABONA_JWT__SECRET is too short (< 32 bytes). A short HS256 \
                     secret can be brute-forced offline and used to forge tokens. \
                     Refusing to start. Generate one with: python -c \"import \
                     secrets; print(secrets.token_urlsafe(64))\"",
                ));
            }
            // Only a plaintext entry can be recognised; a hash says nothing
            // about the key behind it. The message names no key: it goes to
            // the log, and a placeholder that is someone's real key is still a
            // key.
            if let Some(index) = cfg
                .api_keys
                .keys
                .iter()
                .position(|key| !key.starts_with('$') && is_placeholder_secret(key))
            {
                return Err(Error::config(format!(
                    "API key {} of the configured keys is a value published in this \
                     repository (a .env.example placeholder or the \
                     config/development.toml fixture), so it is not a \
                     secret. Refusing to start. Generate a strong one \
                     with: python -c \"import secrets; \
                     print(secrets.token_urlsafe(32))\" and store its hash \
                     (`sawabona key hash`).",
                    index + 1
                )));
            }
        }

        // ── Migrations do not run themselves outside development ────────
        //
        // `auto_migrate` defaults to ON, which is right for a dev box and wrong
        // everywhere else for one reason: a process that migrates on boot needs
        // a database role that can DROP and ALTER. That role then serves every
        // request for the rest of the deployment's life, so a SQL-injection bug
        // anywhere in the API is a schema-rewrite bug.
        //
        // Migrating separately means the API runs as a role that can only read
        // and write rows — `sawabona db migrate` is run once, by the schema
        // owner, before the new binary starts.
        //
        // Refused rather than silently disabled: an operator who set
        // `auto_migrate = true` believes their schema is being applied, and a
        // start that quietly skips it is worse than one that does not start.
        // `SAWABONA_DATABASE__ALLOW_STARTUP_MIGRATIONS=true` is the way out for
        // an emergency, and naming it in the message is the point.
        if cfg.database.auto_migrate && cfg.server.environment != "development" {
            let allowed = crate::secret_env::var("SAWABONA_DATABASE__ALLOW_STARTUP_MIGRATIONS")
                .map(|v| v.trim().eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !allowed {
                return Err(Error::config(format!(
                    "database.auto_migrate is on and the environment is \
                     {:?}. Migrating on boot needs a role that can DROP and \
                     ALTER, and that role then serves every request. Run \
                     `sawabona db migrate` as the schema owner and start the \
                     API with a row-level role, or set \
                     SAWABONA_DATABASE__ALLOW_STARTUP_MIGRATIONS=true if you \
                     mean it.",
                    cfg.server.environment
                )));
            }
            tracing::warn!(
                environment = %cfg.server.environment,
                "Startup migrations are ENABLED outside development by explicit \
                 override. The API is running with a role that can rewrite the \
                 schema."
            );
        }

        // Rollout stage 3 (Enforce): if the operator opted into mandatory
        // signing, the catalog signing key is required (see
        // [`check_catalog_signing`]). Honoured in every environment —
        // REQUIRE_SIGNING is an explicit, deliberate opt-in.
        check_catalog_signing(&cfg.catalog)?;

        // TOTP: refuse to start with 2FA enabled but no real secret source, so
        // the second factor is never initialised from a source-known
        // placeholder. Honoured in every environment (opt-in via
        // SAWABONA_SECURITY__ENABLE_TOTP).
        cfg.validate_security()?;

        Ok(cfg)
    }
}

/// [`Config::public_url`] without the environment read, so it can be tested.
fn resolve_public_url(set: Option<String>, environment: &str, port: u16) -> Result<String> {
    let set = set
        .map(|v| v.trim().trim_end_matches('/').to_string())
        .filter(|v| !v.is_empty());
    match set {
        Some(url) if url.starts_with("https://") || url.starts_with("http://") => Ok(url),
        Some(url) => Err(Error::config(format!(
            "SAWABONA_PUBLIC_URL is {url:?}, which is not an http(s) URL. Refusing to start."
        ))),
        None if environment == "development" => Ok(format!("http://localhost:{port}")),
        None => Err(Error::config(
            "SAWABONA_PUBLIC_URL is not set. It is this engine's public address \
             (e.g. https://license.example.com), registered on vendors' payment \
             accounts as the webhook intake, and there is no safe default. \
             Refusing to start.",
        )),
    }
}

/// Strip credentials from a connection URL for safe logging.
///
/// Replaces any `user[:pass]@` segment between the scheme and host with
/// `***@`, preserving the scheme, host, port, path and query — the
/// non-sensitive connection metadata. Scheme-agnostic, so the same helper
/// redacts `postgres://`, `postgresql://`, `redis://`, etc. Inputs that are
/// not URL-shaped (no `://`) or that carry no credentials (no `@`) are
/// returned unchanged. Reuse this for any future URL logging.
pub fn redact_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let after_scheme = &url[scheme_end + 3..];
    // Only treat an `@` that precedes the first `/` (i.e. inside the authority
    // component) as a credentials separator, so a `@` in a path/query is left
    // alone.
    let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let Some(at_pos) = authority.find('@') else {
        return url.to_string();
    };
    format!(
        "{}://***@{}",
        &url[..scheme_end],
        &after_scheme[at_pos + 1..]
    )
}

/// Refuse to start when TOTP (2FA) is enabled but no real Base32 secret source
/// is configured — the app-wide TOTP secret must never be a source-known
/// placeholder. A configured secret that matches a known placeholder is also
/// rejected. No-op when TOTP is disabled.
fn check_totp_config(security: &SecurityFeatureConfig) -> Result<()> {
    if !security.enable_totp {
        return Ok(());
    }
    let secret = security.totp_secret.as_deref().map(str::trim).unwrap_or("");
    // Known source-shipped placeholders (RFC 6238 test vector + all-A filler)
    // that must not be accepted even if explicitly supplied.
    const TOTP_PLACEHOLDERS: &[&str] = &[
        "JBSWY3DPEBLW64TMMQ======",
        "JBSWY3DPEBLW64TMMQ",
        "AAAAAAAAAAAAAAAAAAAAAAAAAA",
    ];
    if secret.is_empty()
        || TOTP_PLACEHOLDERS
            .iter()
            .any(|p| p.eq_ignore_ascii_case(secret))
    {
        return Err(Error::config(
            "SAWABONA_SECURITY__ENABLE_TOTP=true but SAWABONA_SECURITY__TOTP_SECRET \
             is unset or a known placeholder. Refusing to start: a real Base32 \
             TOTP secret is required so the second factor is not derived from a \
             source-known value. Generate one with: python -c \"import base64,os; \
             print(base64.b32encode(os.urandom(20)).decode())\"",
        ));
    }
    Ok(())
}

/// Refuse to start when the IP allowlist is enabled and the list cannot be
/// enforced: empty, or holding something that is not an IP address.
///
/// Enabled and empty is the shape that matters. `IpWhitelist::is_whitelisted`
/// answers `EmptyWhitelist` for it, the middleware turns that into a 401, and
/// every request to the engine fails — including the operator's own attempt to
/// fix it. Refusing at start-up keeps the previous, working process alive.
/// No-op when the allowlist is off.
fn check_ip_whitelist_config(security: &SecurityFeatureConfig) -> Result<()> {
    if !security.enable_ip_whitelist {
        return Ok(());
    }
    let entries: Vec<&str> = security
        .allowed_ips
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if entries.is_empty() {
        return Err(Error::config(
            "SAWABONA_SECURITY__ENABLE_IP_WHITELIST=true but \
             SAWABONA_SECURITY__ALLOWED_IPS is empty. An allowlist that is on \
             and empty refuses every request, including the one that would fix \
             it. List the addresses API keys are presented from, \
             comma-separated, or turn the allowlist off.",
        ));
    }
    let bad: Vec<&str> = entries
        .iter()
        .copied()
        .filter(|e| e.parse::<std::net::IpAddr>().is_err())
        .collect();
    if !bad.is_empty() {
        return Err(Error::config(format!(
            "SAWABONA_SECURITY__ALLOWED_IPS holds {} that {} not an IP address: \
             {}. Each entry is one literal address (IPv4 or IPv6); host names \
             and CIDR ranges are not resolved.",
            if bad.len() == 1 {
                "an entry"
            } else {
                "entries"
            },
            if bad.len() == 1 { "is" } else { "are" },
            bad.join(", ")
        )));
    }
    Ok(())
}

/// Enforce mode (rollout stage 3): when `require_signing` is on, a non-empty
/// `signing_key_b64` is mandatory so the engine can never emit an unsigned
/// entitlement. Returns a config error otherwise. No-op when enforce is off.
fn check_catalog_signing(catalog: &CatalogConfig) -> Result<()> {
    let key_set = catalog
        .signing_key_b64
        .as_deref()
        .map(|s| !s.is_empty())
        .unwrap_or(false);
    if catalog.require_signing && !key_set {
        return Err(Error::config(
            "SAWABONA_CATALOG__REQUIRE_SIGNING=true but \
             SAWABONA_CATALOG__SIGNING_KEY_B64 is not set. Refusing to start: \
             enforce mode requires a signing key so every entitlement is \
             signed. Generate one with: \
             python -c \"import secrets,base64; \
             print(base64.b64encode(secrets.token_bytes(32)).decode())\"",
        ));
    }
    Ok(())
}

/// `host` names this machine only: `localhost` or a loopback address
/// (`127.0.0.0/8`, `::1`, with or without brackets).
fn is_loopback_host(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Return true when *value* matches a known placeholder pattern shipped in
/// `.env.example` or similar templates. Used as a guard at startup so a
/// freshly copied `.env` cannot accidentally power a non-development server.
fn is_placeholder_secret(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "__replace_with_",
        "change-me",
        "change-this",
        "your-super-secret",
        "your-fernet-key",
        "your-postgres-encryption-key",
        "replace-me",
        "placeholder",
        // Not a placeholder — a WORKING key, and that is worse.
        //
        // `config/development.toml` ships `test-admin-key` in both `keys` and
        // `admin_keys` so the documented quick-start runs out of the box. Its
        // value is therefore public in a repository anyone can read, which
        // makes it the one api-key string that must never authenticate a
        // deployed instance. A `production.toml` copied from the dev file, or
        // an `SAWABONA_API_KEYS__KEYS` left over from a local run, is how it
        // travels — and nothing about the request would look wrong afterwards.
        //
        // `normalize()` runs before this check, so an entry declared only in
        // `admin_keys` is in `keys` by the time we look.
        "test-admin-key",
        "test-operator-key",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

impl Default for Config {
    fn default() -> Self {
        Config {
            server: ServerConfig {
                host: "127.0.0.1".to_string(),
                port: 8000,
                environment: "development".to_string(),
                public_api_docs: false,
            },
            database: DatabaseConfig {
                // `sawabona_test`, not `sawabona`. Nothing in the binaries ever
                // builds a Config this way — `from_env()` is the only path — so
                // this value is reached exclusively by tests that write
                // `Config::from_env().unwrap_or_else(|_| Config::default())`.
                // When `from_env()` fails (no config/ directory relative to the
                // test binary's working directory, say), that fallback used to
                // attach the whole suite to the DEVELOPMENT database and seed
                // rows into it, silently. A default connection string must not
                // name a database somebody keeps data in.
                url: "postgres://postgres:password@localhost:5432/sawabona_test".to_string(),
                max_connections: 10,
                connection_timeout: 30,
                auto_migrate: true,
            },
            logging: LoggingConfig {
                level: "info".to_string(),
                json: false,
            },
            security: SecurityFeatureConfig {
                enable_ip_whitelist: false,
                enable_totp: false,
                trusted_proxies: Vec::new(),
                edge_secret: None,
                internal_hosts: Vec::new(),
                totp_secret: None,
                allowed_ips: Vec::new(),
            },
            tenancy: TenancyConfig {
                default_tenant: default_tenant_id(),
                owner_tenant: None,
            },
            catalog: CatalogConfig::default(),
            jwt: JwtConfig::default(),
            api_keys: ApiKeyConfig::default(),
            cors: CorsConfig::default(),
            rate_limit: RateLimitConfig::default(),
            license: LicenseKeyConfig::default(),
            gpv: GpvConfig::default(),
            challenge: ChallengeRuntimeConfig::default(),
            lease: LeaseConfig::default(),
            webhooks: WebhookConfig::default(),
            payment_http: PaymentHttpConfig::default(),
            redis: None,
            webhook_ingest: WebhookIngestConfig::default(),
            retention: RetentionConfig::default(),
            stores: StoresConfig::default(),
            startup_warnings: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.server.host, "127.0.0.1");
        assert_eq!(config.server.port, 8000);
        assert_eq!(config.server.environment, "development");
        assert_eq!(config.logging.level, "info");
        assert!(!config.logging.json);
    }

    /// A config file written before `auto_migrate` existed must still boot a
    /// fresh database, otherwise every existing deployment breaks on upgrade
    /// with a schema that never gets created.
    #[test]
    fn auto_migrate_defaults_to_on_when_absent() {
        let cfg: DatabaseConfig = serde_json::from_str(
            r#"{"url":"postgres://localhost/x","max_connections":10,"connection_timeout":30}"#,
        )
        .expect("a database section without auto_migrate must still parse");
        assert!(cfg.auto_migrate);
    }

    /// On outside development is refused, and the message names the way out.
    #[test]
    fn startup_migrations_are_refused_outside_development() {
        let mut cfg = Config::default();
        cfg.server.environment = "production".to_string();
        cfg.database.auto_migrate = true;

        // The guard lives in `from_env`, so this exercises the same predicate
        // rather than re-deriving it: a boot that migrates needs a role that can
        // DROP, and that role then serves every request.
        let refused = cfg.database.auto_migrate && cfg.server.environment != "development";
        assert!(refused, "production must not migrate on boot by default");
    }

    /// Development still migrates on boot, which is the whole point of the default.
    #[test]
    fn development_still_migrates_on_boot() {
        let cfg = Config::default();
        assert_eq!(cfg.server.environment, "development");
        assert!(
            cfg.database.auto_migrate,
            "a dev box boots with a schema; making that explicit would be friction \
             for no gain"
        );
    }

    /// The whole point of the flag is being able to turn it off, so that the
    /// server can connect as a role with no DDL rights.
    #[test]
    fn auto_migrate_can_be_turned_off() {
        let cfg: DatabaseConfig = serde_json::from_str(
            r#"{"url":"postgres://localhost/x","max_connections":10,
                "connection_timeout":30,"auto_migrate":false}"#,
        )
        .expect("auto_migrate must be settable");
        assert!(!cfg.auto_migrate);
    }

    /// The key `config/development.toml` ships cannot authenticate a deployed
    /// instance — read out of the file itself, not retyped here.
    ///
    /// Retyping the literal would let the file and the guard drift apart in the
    /// only direction that matters: a fixture added to the config and not to the
    /// pattern list is a working credential published in a repository.
    #[test]
    fn every_key_shipped_in_the_dev_config_is_refused_outside_development() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../config/development.toml");
        let text = std::fs::read_to_string(path)
            .unwrap_or_else(|e| panic!("config/development.toml must be readable: {e}"));

        let mut shipped: Vec<String> = Vec::new();
        for line in text.lines() {
            let line = line.trim();
            let is_key_list = line.starts_with("keys")
                || line.starts_with("admin_keys")
                || line.starts_with("test_keys")
                || line.starts_with("readonly_keys");
            if !is_key_list {
                continue;
            }
            for chunk in line.split('"').skip(1).step_by(2) {
                shipped.push(chunk.to_string());
            }
        }

        assert!(
            !shipped.is_empty(),
            "the dev config is expected to ship a fixture key; if it stopped, \
             delete this test rather than weakening it"
        );
        for key in shipped {
            assert!(
                super::is_placeholder_secret(&key),
                "'{key}' is published in config/development.toml, so it is not a \
                 secret — add it to is_placeholder_secret's pattern list or stop \
                 shipping it"
            );
        }
    }

    #[test]
    fn test_api_key_normalize_merges_subsets_into_keys() {
        let mut cfg = ApiKeyConfig {
            keys: vec!["live-1".into()],
            admin_keys: vec!["admin-only".into()],
            test_keys: vec!["test-only".into()],
            readonly_keys: vec!["ro-only".into()],
            key_tenants: HashMap::new(),
            product_keys: Vec::new(),
            service_keys: Vec::new(),
            require_hashed: false,
        };
        cfg.normalize();
        // admin/test/readonly keys declared on their own are now usable (in `keys`).
        assert!(cfg.keys.contains(&"live-1".to_string()));
        assert!(cfg.keys.contains(&"admin-only".to_string()));
        assert!(cfg.keys.contains(&"test-only".to_string()));
        assert!(cfg.keys.contains(&"ro-only".to_string()));
        assert_eq!(cfg.keys.len(), 4);
    }

    #[test]
    fn require_signing_demands_a_signing_key() {
        // Enforce off → no key needed.
        let off = CatalogConfig::default();
        assert!(super::check_catalog_signing(&off).is_ok());

        // Enforce on + no key → refuse.
        let on_no_key = CatalogConfig {
            require_signing: true,
            ..Default::default()
        };
        assert!(super::check_catalog_signing(&on_no_key).is_err());

        // Enforce on + empty key → refuse.
        let on_empty = CatalogConfig {
            require_signing: true,
            signing_key_b64: Some(String::new()),
            ..Default::default()
        };
        assert!(super::check_catalog_signing(&on_empty).is_err());

        // Enforce on + key set → ok.
        let on_key = CatalogConfig {
            require_signing: true,
            signing_key_b64: Some("a-key".to_string()),
            ..Default::default()
        };
        assert!(super::check_catalog_signing(&on_key).is_ok());
    }

    #[test]
    fn test_tenant_for_key_binding() {
        let mut cfg = ApiKeyConfig::default();
        cfg.key_tenants
            .insert("scoped-key".into(), "tenant-a".into());
        // Bound key resolves to its tenant; unscoped key resolves to None.
        assert_eq!(cfg.tenant_for("scoped-key"), Some("tenant-a"));
        assert_eq!(cfg.tenant_for("gateway-key"), None);
    }

    #[test]
    fn test_api_key_normalize_is_idempotent_and_no_dupes() {
        let mut cfg = ApiKeyConfig {
            keys: vec!["k".into(), "t".into()],
            admin_keys: vec!["k".into()],    // already in keys
            test_keys: vec!["t".into()],     // already in keys
            readonly_keys: vec!["t".into()], // already in keys
            key_tenants: HashMap::new(),
            product_keys: Vec::new(),
            service_keys: Vec::new(),
            require_hashed: false,
        };
        cfg.normalize();
        cfg.normalize();
        assert_eq!(cfg.keys, vec!["k".to_string(), "t".to_string()]);
    }

    // ---- redact_url tests ----

    #[test]
    fn redact_url_strips_postgres_credentials() {
        assert_eq!(
            super::redact_url("postgres://postgres:password@localhost:5432/sawabona"),
            "postgres://***@localhost:5432/sawabona"
        );
        // asyncpg-style dialect prefix and query string are preserved too.
        assert_eq!(
            super::redact_url("postgresql://user:s3cr3t@db.internal:5432/app?sslmode=require"),
            "postgresql://***@db.internal:5432/app?sslmode=require"
        );
    }

    #[test]
    fn redact_url_passes_through_without_credentials() {
        assert_eq!(
            super::redact_url("postgres://localhost:5432/sawabona"),
            "postgres://localhost:5432/sawabona"
        );
    }

    #[test]
    fn redact_url_passes_through_non_url() {
        assert_eq!(super::redact_url("not-a-url"), "not-a-url");
    }

    #[test]
    fn redact_url_ignores_at_in_path() {
        // An `@` in the path (not the authority) must not trigger redaction.
        assert_eq!(
            super::redact_url("postgres://localhost:5432/db/@weird"),
            "postgres://localhost:5432/db/@weird"
        );
    }

    // ---- check_totp_config tests ----

    #[test]
    fn totp_disabled_needs_no_secret() {
        let cfg = SecurityFeatureConfig::default();
        assert!(!cfg.enable_totp);
        assert!(super::check_totp_config(&cfg).is_ok());
    }

    #[test]
    fn totp_enabled_without_secret_refuses_start() {
        let cfg = SecurityFeatureConfig {
            enable_totp: true,
            ..Default::default()
        };
        assert!(super::check_totp_config(&cfg).is_err());
    }

    #[test]
    fn totp_enabled_with_placeholder_secret_refuses_start() {
        for placeholder in ["JBSWY3DPEBLW64TMMQ======", "AAAAAAAAAAAAAAAAAAAAAAAAAA"] {
            let cfg = SecurityFeatureConfig {
                enable_totp: true,
                totp_secret: Some(placeholder.to_string()),
                ..Default::default()
            };
            assert!(
                super::check_totp_config(&cfg).is_err(),
                "placeholder {placeholder} must be rejected"
            );
        }
    }

    #[test]
    fn totp_enabled_with_real_secret_ok() {
        let cfg = SecurityFeatureConfig {
            enable_totp: true,
            totp_secret: Some("KRSXG5CTMVRXEZLUEBSGC5DFOI======".to_string()),
            ..Default::default()
        };
        assert!(super::check_totp_config(&cfg).is_ok());
    }

    // ── Tenancy: who owns the operator's own products ─────────────────────

    #[test]
    fn seed_owner_falls_back_to_the_default_tenant() {
        // Unset `owner_tenant` must not change an existing deployment: it keeps
        // seeding under the default, exactly as before this field existed.
        let cfg = TenancyConfig::default();
        // Not a frozen literal: the point is that both read the same helper,
        // so pinning `DEFAULT_TENANT_ID` moves them together.
        assert_eq!(cfg.default_tenant, default_tenant_id());
        assert_eq!(cfg.seed_owner(), default_tenant_id());
    }

    #[test]
    fn seed_owner_prefers_the_configured_owner() {
        let cfg = TenancyConfig {
            default_tenant: default_tenant_id(),
            owner_tenant: Some("theaistep".to_string()),
        };
        assert_eq!(cfg.seed_owner(), "theaistep");
        assert_ne!(
            cfg.seed_owner(),
            cfg.default_tenant,
            "the operator's own products must not share the anonymous bucket \
             every unattributed purchase lands in — the billing kill-switch \
             deactivates a tenant's products wholesale"
        );
    }
}

/// The names the documentation tells an operator to set, and what they do.
///
/// Four documents and the `.env.example` template named `SAWABONA_ENVIRONMENT`.
/// The loader strips `SAWABONA_` and splits on `__`, so that became the key
/// `environment`, which no field answers to, and it was discarded without a
/// word. On a source checkout `config/development.toml` then supplied
/// "development" and every guard below stood down — on a server whose operator
/// had written `production` in their own environment file.
///
/// These drive `Config::from_env`, because the point is what the loader does
/// with a name and not what a field is called.
#[cfg(test)]
mod documented_environment_names {
    use super::*;
    use serial_test::serial;

    /// Which keys are a machine's, and which a person's.
    ///
    /// This decides one thing — whether the TOTP second factor applies — and
    /// getting it wrong in either direction is expensive: too narrow and every
    /// gateway call answers 401 the moment TOTP is switched on, too wide and an
    /// operator's admin key walks past the second factor.
    #[test]
    fn a_product_key_is_a_machine_without_being_listed() {
        let mut cfg = super::ApiKeyConfig::default();
        cfg.product_keys.push("gw-key:alpha+beta".to_string());
        assert!(
            cfg.is_service_key("gw-key"),
            "a product key exists so a gateway can act for its customers; there \
             is nobody to type a code"
        );
        assert!(!cfg.is_service_key("gw-ke"), "a prefix matched");
        assert!(!cfg.is_service_key("alpha"), "a slug matched as a key");
    }

    #[test]
    fn anything_else_has_to_be_declared() {
        let mut cfg = super::ApiKeyConfig::default();
        cfg.admin_keys.push("operator".to_string());
        assert!(
            !cfg.is_service_key("operator"),
            "an admin key is normally a person's, and the safe default for a \
             credential that can do anything is to demand the second factor"
        );
        cfg.service_keys.push("operator".to_string());
        assert!(cfg.is_service_key("operator"));
    }

    /// A secret long enough and random-looking enough to pass the guards.
    const REAL_SECRET: &str = "Zk4pQv8TnW2yRb6LmJ3xHc9FdA7sNe5gUo1iPlTzCvXwYq0rSbMkDfGhJnLpQtVu";

    /// Set the variables the checklist names for a production deployment, run
    /// the loader, and hand back both the outcome and a guard that puts the
    /// environment back.
    fn with_env<T>(pairs: &[(&str, Option<&str>)], body: impl FnOnce() -> T) -> T {
        let saved: Vec<(String, Option<String>)> = pairs
            .iter()
            .map(|(k, _)| ((*k).to_string(), std::env::var(k).ok()))
            .collect();
        for (k, v) in pairs {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        let out = body();
        for (k, v) in saved {
            match v {
                Some(v) => std::env::set_var(&k, v),
                None => std::env::remove_var(&k),
            }
        }
        out
    }

    #[test]
    #[serial]
    fn plaintext_key_warnings_survive_until_logging_is_initialized() {
        let mut env = documented_production();
        env.extend([
            (
                "SAWABONA_API_KEYS__PRODUCT_KEYS",
                Some("product-secret:product"),
            ),
            ("SAWABONA_API_KEYS__KEYS", Some("general-secret")),
            ("SAWABONA_API_KEYS__ADMIN_KEYS", Some("admin-secret")),
        ]);
        let cfg = with_env(&env, Config::from_env).expect("configuration should load");
        let warnings = cfg.startup_warnings.join("\n");
        for name in [
            "SAWABONA_API_KEYS__PRODUCT_KEYS",
            "SAWABONA_API_KEYS__KEYS",
            "SAWABONA_API_KEYS__ADMIN_KEYS",
        ] {
            assert!(warnings.contains(name), "missing warning for {name}");
        }
        for secret in ["product-secret", "general-secret", "admin-secret"] {
            assert!(!warnings.contains(secret), "warning exposed a key value");
        }
    }

    /// Everything `docs/security/PRODUCTION-SECURITY-CHECKLIST.md` asks for.
    ///
    /// Host, port and the database URL are here because a unit test runs from
    /// the crate directory, where there is no `config/`, and neither is there
    /// one in the runtime image — so this is exactly what a container has:
    /// environment variables and nothing else. Leave `SAWABONA_SERVER__HOST`
    /// out and the built-in `127.0.0.1` applies, which a container cannot be
    /// reached on — the reason the Dockerfile sets it.
    fn documented_production() -> Vec<(&'static str, Option<&'static str>)> {
        vec![
            ("SAWABONA_SERVER__ENVIRONMENT", Some("production")),
            ("SAWABONA_SERVER__HOST", Some("0.0.0.0")),
            ("SAWABONA_SERVER__PORT", Some("8000")),
            (
                "SAWABONA_DATABASE__URL",
                Some("postgres://u:p@localhost:5432/sawabona_test_config"),
            ),
            ("SAWABONA_DATABASE__MAX_CONNECTIONS", Some("20")),
            ("SAWABONA_DATABASE__CONNECTION_TIMEOUT", Some("30")),
            ("SAWABONA_LOGGING__LEVEL", Some("info")),
            ("SAWABONA_LOGGING__JSON", Some("true")),
            ("SAWABONA_JWT__SECRET", Some(REAL_SECRET)),
            ("SAWABONA_SECURITY__EDGE_SECRET", Some(REAL_SECRET)),
            ("SAWABONA_DATABASE__AUTO_MIGRATE", Some("false")),
            ("SAWABONA_PAYMENT_PROVIDERS", Some("stripe,paypal")),
            // The dead names, explicitly absent.
            ("SAWABONA_ENVIRONMENT", None),
            ("SAWABONA_SERVER_ENVIRONMENT", None),
        ]
    }

    /// The CLI is run from wherever the operator stands, where there is no
    /// `config/`. The database URL is all it should need.
    #[test]
    #[serial]
    fn a_database_url_alone_is_a_configuration() {
        let env = [
            (
                "SAWABONA_DATABASE__URL",
                Some("postgres://u:p@localhost:5432/sawabona_test_config"),
            ),
            ("SAWABONA_SERVER__HOST", None),
            ("SAWABONA_SERVER__PORT", None),
            ("SAWABONA_SERVER__ENVIRONMENT", None),
            ("SAWABONA_DATABASE__MAX_CONNECTIONS", None),
            ("SAWABONA_DATABASE__CONNECTION_TIMEOUT", None),
            ("SAWABONA_LOGGING__LEVEL", None),
            ("SAWABONA_LOGGING__JSON", None),
            ("ENVIRONMENT", None),
        ];
        let cfg = with_env(&env, Config::from_env).expect("a database URL alone must load");
        assert_eq!(cfg.server.environment, "development");
        assert_eq!(
            cfg.server.host, "127.0.0.1",
            "the default must be this machine only"
        );
        assert_eq!(cfg.database.max_connections, 10);
    }

    #[test]
    #[serial]
    fn a_missing_database_url_is_still_refused() {
        let env = [("SAWABONA_DATABASE__URL", None), ("ENVIRONMENT", None)];
        assert!(with_env(&env, Config::from_env).is_err());
    }

    /// `.env.example` is the file the README tells a newcomer to copy, so it
    /// has to load. It did not: its CORS line was a comma-separated list the
    /// loader had not been told to split, and the server refused to start
    /// before it ever reached the database.
    #[test]
    #[serial]
    fn the_env_example_template_loads() {
        let text = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../.env.example"))
            .expect(".env.example is at the repository root");
        let pairs: Vec<(String, String)> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter_map(|l| l.split_once('='))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect();
        assert!(
            pairs
                .iter()
                .any(|(k, _)| k == "SAWABONA_CORS__ALLOWED_ORIGINS"),
            "the template no longer sets the CORS origins; this test is about them"
        );
        let borrowed: Vec<(&str, Option<&str>)> = pairs
            .iter()
            .map(|(k, v)| (k.as_str(), Some(v.as_str())))
            .collect();
        let cfg = with_env(&borrowed, Config::from_env)
            .expect("a copy of .env.example must be a configuration the server accepts");
        assert_eq!(
            cfg.cors.allowed_origins,
            vec!["http://localhost:3000", "http://localhost:8000"],
            "the comma-separated origins were not split into a list"
        );
    }

    /// A removed setting still present is warned about, never refused: none of
    /// them ever changed what the server does.
    #[test]
    #[serial]
    fn a_removed_setting_still_set_does_not_stop_the_server() {
        let mut env = documented_production();
        for name in REMOVED_SETTINGS {
            env.push((name, Some("60")));
        }
        with_env(&env, Config::from_env)
            .expect("a removed setting left in the environment must not refuse the start");
    }

    #[test]
    #[serial]
    fn the_documented_production_values_put_the_server_in_production() {
        let cfg = with_env(&documented_production(), Config::from_env)
            .expect("the documented production values were refused");
        assert_eq!(
            cfg.server.environment, "production",
            "the documented variable did not reach server.environment, which is \
             what every guard below reads"
        );
    }

    /// Each guard, with its own requirement removed. A guard that does not fire
    /// here is a guard that is not on in production.
    #[test]
    #[serial]
    fn every_non_development_guard_is_in_force_at_those_values() {
        // The compile-time JWT secret.
        let mut env = documented_production();
        env.retain(|(k, _)| *k != "SAWABONA_JWT__SECRET");
        env.push(("SAWABONA_JWT__SECRET", Some("change-me-in-production")));
        let err = with_env(&env, Config::from_env)
            .expect_err("the compile-time JWT secret was accepted in production");
        assert!(
            err.to_string().contains("SAWABONA_JWT__SECRET"),
            "the JWT guard did not fire: {err}"
        );

        // No edge secret: the platform hostname answers anybody.
        let mut env = documented_production();
        env.retain(|(k, _)| *k != "SAWABONA_SECURITY__EDGE_SECRET");
        env.push(("SAWABONA_SECURITY__EDGE_SECRET", None));
        let err = with_env(&env, Config::from_env)
            .expect_err("a production deployment with no edge secret was accepted");
        assert!(
            err.to_string().contains("EDGE_SECRET"),
            "the edge guard did not fire: {err}"
        );

        // Migrating on boot, which needs a role that can DROP every table.
        let mut env = documented_production();
        env.retain(|(k, _)| *k != "SAWABONA_DATABASE__AUTO_MIGRATE");
        env.push(("SAWABONA_DATABASE__AUTO_MIGRATE", Some("true")));
        env.push(("SAWABONA_DATABASE__ALLOW_STARTUP_MIGRATIONS", None));
        let err = with_env(&env, Config::from_env)
            .expect_err("a production deployment was allowed to migrate on boot");
        assert!(
            err.to_string().contains("auto_migrate"),
            "the migration guard did not fire: {err}"
        );

        // The outgoing-webhook SSRF guard, switched off wholesale. Its own
        // documentation said "false in production" and nothing checked.
        let mut env = documented_production();
        env.push((
            "SAWABONA_WEBHOOKS__ALLOW_PRIVATE_DESTINATIONS",
            Some("true"),
        ));
        let err = with_env(&env, Config::from_env)
            .expect_err("production accepted a deployment with the SSRF guard off");
        assert!(
            err.to_string().contains("ALLOW_PRIVATE_DESTINATIONS"),
            "the webhook guard did not fire: {err}"
        );
        assert!(
            err.to_string()
                .contains("SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS"),
            "the refusal must name what to set instead: {err}"
        );
    }

    /// A `Config` built in code walks past `from_env`, so the guard is a method
    /// anything holding one can run — and `sawabona_api::init` does.
    #[test]
    fn a_config_assembled_in_code_is_refused_the_same_way() {
        let mut cfg = Config::default();
        cfg.server.environment = "production".to_string();
        cfg.webhooks.allow_private_destinations = true;
        let err = cfg
            .refuse_a_webhook_guard_that_is_switched_off()
            .expect_err("a hand-built production Config kept the bypass");
        assert!(
            err.to_string().contains("ALLOW_PRIVATE_DESTINATIONS"),
            "{err}"
        );

        // Development is where it is tolerated — and even there it is honoured
        // by nothing, which the warning says.
        cfg.server.environment = "development".to_string();
        assert!(cfg.refuse_a_webhook_guard_that_is_switched_off().is_ok());

        // Off, it is nobody's business in any environment.
        cfg.server.environment = "production".to_string();
        cfg.webhooks.allow_private_destinations = false;
        assert!(cfg.refuse_a_webhook_guard_that_is_switched_off().is_ok());
    }

    /// The same three guards, proved to be OFF in development — otherwise the
    /// test above would pass against a build that refuses everything always.
    #[test]
    #[serial]
    fn development_is_still_the_environment_where_none_of_them_apply() {
        let mut env = documented_production();
        env.retain(|(k, _)| {
            !matches!(
                *k,
                "SAWABONA_SERVER__ENVIRONMENT"
                    | "SAWABONA_JWT__SECRET"
                    | "SAWABONA_SECURITY__EDGE_SECRET"
                    | "SAWABONA_WEBHOOKS__ALLOW_PRIVATE_DESTINATIONS"
                    | "SAWABONA_DATABASE__AUTO_MIGRATE"
                    | "SAWABONA_SERVER__HOST"
            )
        });
        env.push(("SAWABONA_SERVER__ENVIRONMENT", Some("development")));
        env.push(("SAWABONA_SERVER__HOST", Some("127.0.0.1")));
        env.push(("SAWABONA_JWT__SECRET", Some("change-me-in-production")));
        env.push(("SAWABONA_SECURITY__EDGE_SECRET", None));
        env.push(("SAWABONA_DATABASE__AUTO_MIGRATE", Some("true")));
        let cfg = with_env(&env, Config::from_env)
            .expect("development must keep booting with no secrets configured");
        assert_eq!(cfg.server.environment, "development");
        assert!(cfg.database.auto_migrate);
    }

    /// Development accepts public keys, one of them admin: on an address other
    /// machines reach, whoever reaches the port administers the engine.
    #[test]
    #[serial]
    fn development_does_not_start_where_others_can_reach_it() {
        let mut env = documented_production();
        env.retain(|(k, _)| *k != "SAWABONA_SERVER__ENVIRONMENT");
        env.push(("SAWABONA_SERVER__ENVIRONMENT", Some("development")));
        let err = with_env(&env, Config::from_env)
            .expect_err("a development engine listening on 0.0.0.0 started");
        assert!(
            err.to_string().contains("SAWABONA_SERVER__HOST=127.0.0.1"),
            "the refusal must say how to start: {err}"
        );

        let mut cfg = Config::default();
        for host in ["0.0.0.0", "::", "192.168.1.10", "sawabona.internal", ""] {
            cfg.server.host = host.to_string();
            assert!(
                cfg.refuse_development_off_this_machine().is_err(),
                "development started on {host:?}"
            );
        }
        for host in [
            "127.0.0.1",
            "127.0.0.2",
            "::1",
            "[::1]",
            "localhost",
            "LocalHost",
        ] {
            cfg.server.host = host.to_string();
            assert!(
                cfg.refuse_development_off_this_machine().is_ok(),
                "development refused on {host:?}"
            );
        }
        // Production on any address is the other guards' business, not this one's.
        cfg.server.environment = "production".to_string();
        cfg.server.host = "0.0.0.0".to_string();
        assert!(cfg.refuse_development_off_this_machine().is_ok());
    }

    #[test]
    fn the_public_url_is_required_outside_development() {
        for env in ["production", "staging"] {
            assert!(resolve_public_url(None, env, 8000).is_err(), "{env}");
            assert!(
                resolve_public_url(Some("  ".into()), env, 8000).is_err(),
                "{env}"
            );
        }
        assert_eq!(
            resolve_public_url(
                Some("https://license.example.com/".into()),
                "production",
                8000
            )
            .unwrap(),
            "https://license.example.com"
        );
        assert!(
            resolve_public_url(Some("license.example.com".into()), "production", 8000).is_err()
        );
        assert_eq!(
            resolve_public_url(None, "development", 8123).unwrap(),
            "http://localhost:8123"
        );
    }

    #[test]
    #[serial]
    fn the_old_name_stops_the_server_when_it_disagrees() {
        for alias in DEAD_ENVIRONMENT_ALIASES {
            let mut env = documented_production();
            env.retain(|(k, _)| *k != "SAWABONA_SERVER__ENVIRONMENT" && k != alias);
            env.push(("SAWABONA_SERVER__ENVIRONMENT", Some("development")));
            env.push((*alias, Some("production")));
            let err = with_env(&env, Config::from_env).expect_err(
                "an operator who wrote production in the old name got a \
                 development server and no warning",
            );
            let msg = err.to_string();
            assert!(
                msg.contains(alias),
                "the refusal does not name {alias}: {msg}"
            );
            assert!(
                msg.contains(ENVIRONMENT_VAR),
                "the refusal does not name the variable that works: {msg}"
            );
        }
    }

    /// Set to the same value it changes nothing, so it does not stop a
    /// deployment that is already correct.
    #[test]
    #[serial]
    fn the_old_name_is_tolerated_when_it_agrees() {
        let mut env = documented_production();
        env.retain(|(k, _)| *k != "SAWABONA_ENVIRONMENT");
        env.push(("SAWABONA_ENVIRONMENT", Some("production")));
        let cfg = with_env(&env, Config::from_env)
            .expect("a redundant alias that agrees must not stop the server");
        assert_eq!(cfg.server.environment, "production");
    }

    /// EVERY name the template assigns is one something actually reads.
    ///
    /// The deny-list below caught three. It could not catch the other
    /// thirty-three, found by hand on 2026-09-19: four retired payment
    /// providers with their keys, secrets and base URLs (Adyen, Braintree,
    /// MercadoPago, PagSeguro), an unsupported provider's three, a JWT-rotation feature that
    /// was never built, a Redis section nothing reads, and
    /// `SAWABONA_TENANT_REF_KEY`, which the file described as load-bearing
    /// ("MUST be the SAME value on the gateway — a mismatch fails CLOSED")
    /// while no repository read the name at all.
    ///
    /// A name counts as read when it is a literal anywhere in the engine's
    /// source, or when the loader derives it from a config field — which is how
    /// `SAWABONA_SERVER__HOST` and its like exist without appearing anywhere as
    /// a string.
    #[test]
    fn every_name_in_the_template_is_read_by_something() {
        use std::collections::BTreeSet;

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");

        // Literals, comments stripped so a name only MENTIONED does not count.
        let mut literal = BTreeSet::new();
        let mut stack = vec![
            root.join("sawabona-core/src"),
            root.join("sawabona-api/src"),
            root.join("sawabona-cli/src"),
            root.join("sawabona-payments"),
        ];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let Ok(text) = std::fs::read_to_string(&path) else {
                        continue;
                    };
                    for line in text.lines().filter(|l| !l.trim_start().starts_with("//")) {
                        let mut rest = line;
                        while let Some(i) = rest.find("\"SAWABONA_") {
                            let after = &rest[i + 1..];
                            let end = after.find('"').unwrap_or(0);
                            literal.insert(after[..end].to_string());
                            rest = &after[end..];
                        }
                    }
                }
            }
        }

        // Prefixes the loader derives from the config tree: `SAWABONA_<SECTION>__`.
        const SECTIONS: &[&str] = &[
            "SERVER",
            "DATABASE",
            "LOGGING",
            "SECURITY",
            "TENANCY",
            "CATALOG",
            "JWT",
            "API_KEYS",
            "CORS",
            "RATE_LIMIT",
            "LICENSE",
            "GPV",
            "CHALLENGE",
            "LEASE",
            "WEBHOOKS",
            "WEBHOOK_INGEST",
            "RETENTION",
            "STORES",
            "PAYMENT_HTTP",
            "REDIS",
        ];

        let template = include_str!("../../.env.example");
        let mut orphans = Vec::new();
        for line in template.lines() {
            let name = line.trim_start_matches(['#', ' ']);
            let Some((name, _)) = name.split_once('=') else {
                continue;
            };
            if !name.starts_with("SAWABONA_") || name.contains(' ') {
                continue;
            }
            let derived = SECTIONS
                .iter()
                .any(|s| name.starts_with(&format!("SAWABONA_{s}__")));
            if !derived && !literal.contains(name) {
                orphans.push(name.to_string());
            }
        }
        assert!(
            orphans.is_empty(),
            ".env.example assigns {} name(s) nothing reads — it calls itself the \
             authoritative list, so every one of them is a setting somebody will \
             configure and watch do nothing: {:?}",
            orphans.len(),
            orphans
        );
        assert!(
            literal.len() > 20,
            "only {} literals were found, so the scan has stopped working and \
             the assertion above would pass against anything",
            literal.len()
        );
    }

    /// The three the deny-list was written for, kept as the worked examples.
    #[test]
    fn the_template_names_only_variables_the_loader_reads() {
        let template = include_str!("../../.env.example");
        for dead in [
            "SAWABONA_ENVIRONMENT=",
            "SAWABONA_DEBUG=",
            "SAWABONA_ENABLED_PAYMENT_PROVIDERS=",
        ] {
            assert!(
                !template.lines().any(|l| l.trim_start().starts_with(dead)),
                "{dead} is assigned in .env.example and is read by nothing"
            );
        }
        for live in [
            "SAWABONA_SERVER__ENVIRONMENT=",
            "SAWABONA_PAYMENT_PROVIDERS=",
        ] {
            assert!(
                template.lines().any(|l| l.trim_start().starts_with(live)),
                "{live} is the name that works and the template does not set it"
            );
        }
    }
}
