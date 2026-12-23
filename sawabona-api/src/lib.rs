//! Sawabona API Server
//!
//! REST API server for the Sawabona licensing platform built with Actix-web.

pub mod catalog_cache;
pub mod error;
pub mod handlers;
pub mod middleware;
pub mod routes;
pub mod services;
pub mod state;

pub use error::ApiError;
pub use routes::create_router;
pub use services::TenantService;
pub use state::AppState;

use crate::services::payment_bootstrap::register_configured_providers;
use sawabona_core::challenge::{
    ChallengeEngine, ChallengeRepository, InMemoryChallengeStorage, RedisChallengeStorage,
};
use sawabona_core::prelude::*;
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

/// Warn for every provider that has stored credentials this binary cannot use.
///
/// Reads the configuration tables directly rather than through the factory:
/// the factory refuses an unregistered provider, which is the very condition
/// being reported.
async fn warn_about_configured_but_unregistered(db: &sqlx::PgPool, registered: &[&'static str]) {
    use sawabona_core::db::repositories::{
        get_flutterwave_config, get_mollie_config, get_paddle_config, get_pawapay_config,
        get_paypal_config, get_stripe_config,
    };

    let configured = [
        (
            "stripe",
            get_stripe_config(db)
                .await
                .ok()
                .flatten()
                .map(|c| c.enabled),
        ),
        (
            "flutterwave",
            get_flutterwave_config(db)
                .await
                .ok()
                .flatten()
                .map(|c| c.enabled),
        ),
        (
            "paypal",
            get_paypal_config(db)
                .await
                .ok()
                .flatten()
                .map(|c| c.enabled),
        ),
        (
            "paddle",
            get_paddle_config(db)
                .await
                .ok()
                .flatten()
                .map(|c| c.enabled),
        ),
        (
            "mollie",
            get_mollie_config(db)
                .await
                .ok()
                .flatten()
                .map(|c| c.enabled),
        ),
        (
            "pawapay",
            get_pawapay_config(db)
                .await
                .ok()
                .flatten()
                .map(|c| c.enabled),
        ),
    ];

    for (name, enabled) in configured {
        if enabled == Some(true) && !registered.contains(&name) {
            warn!(
                "Provider {name} is CONFIGURED AND ENABLED in the database but is \
                 not registered in this binary, so every checkout through it will \
                 fail. Add it to SAWABONA_PAYMENT_PROVIDERS, and build with \
                 `--features {name}` if it is not compiled in."
            );
        }
    }
}

/// Initialize the API server
pub async fn init(config: Config) -> Result<AppState> {
    info!("Initializing Sawabona API server");

    // The webhook destination policy, checked before anything else because it
    // costs nothing and because getting it wrong is silent.
    //
    // `init` takes a `Config` from wherever the caller built it, so the guard
    // runs HERE as well as in `from_env`: a Config assembled in code would
    // otherwise walk past the start-up refusal that a Config read from the
    // environment cannot. Development off loopback is refused the same way.
    config.refuse_a_webhook_guard_that_is_switched_off()?;
    config.refuse_development_off_this_machine()?;
    // Where vendors' payment providers are told to send webhooks. Refused here
    // rather than at the first payment setup, which would have had to guess.
    info!("Public URL: {}", config.public_url()?);

    // And which private destinations a delivery may reach.
    //
    // The variable this replaced, `SAWABONA_WEBHOOK_TRUSTED_SUFFIXES`, exempted
    // every host under a DNS suffix — on every port — from the SSRF guard. Left
    // set, the engine now refuses to start rather than run with an operator
    // believing that guard is in place. A malformed list refuses too: a delivery
    // that quietly stops working is a support ticket, and one that quietly
    // reaches a database is worse.
    match sawabona_core::webhooks::ssrf::private_destinations() {
        Ok(allowed) if allowed.is_empty() => {
            info!("Webhook deliveries: public destinations only");
        }
        Ok(allowed) => {
            info!(
                "Webhook deliveries may also reach {} private destination(s): {}",
                allowed.len(),
                allowed
                    .iter()
                    .map(|d| format!("{}:{}", d.host, d.port))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        Err(e) => {
            return Err(sawabona_core::Error::ConfigError(format!(
                "webhook destination policy: {e}"
            )));
        }
    }

    // Create database pool
    let db = sawabona_core::db::create_pool(&config.database).await?;

    // Run migrations.
    //
    // Migrating on boot forces the server to hold DDL rights for its whole
    // life, and a role that can create tables can also disable the audit
    // trigger that watches it. Turning this off lets the server connect as a
    // restricted role and leaves migrations to `sawabona db migrate`.
    if config.database.auto_migrate {
        sawabona_core::db::run_migrations(&db).await?;
    } else {
        info!(
            "auto-migrate is off: assuming the schema is already current. \
             Apply migrations with `sawabona db migrate` under the role \
             that owns the tables."
        );
        // And check the assumption. A deploy that ships a new column against a
        // schema nobody migrated goes green and then answers 500 to the first
        // request that reads it — which is a customer finding out, hours after
        // the deploy anybody would have called successful.
        //
        // **This REFUSES; it used to only complain.** The log line was written
        // and `init` carried on, so the process listened, `/health` answered
        // 200, the platform retired the previous image and the mismatch became
        // production — met on 2026-09-18 with eight tables and one column
        // absent. A start-up that cannot serve every route it publishes must
        // not become the running version, and the only moment that decision
        // can still be taken for free is here, before `AppState` exists and
        // while the previous container is still serving.
        // **An error here is a refusal too.** The probe used to answer
        // "present" for any object it could not read, so a permission-denied on
        // `information_schema`, or a connection that dropped mid-check, became
        // a clean bill of health. A start-up that cannot verify its schema has
        // not verified its schema.
        let missing = sawabona_core::db::migrations::report_missing_schema(&db)
            .await
            .map_err(|e| {
                sawabona_core::Error::ConfigError(format!(
                    "the database schema could not be verified: {e}. Refusing to \
                     serve — this check is what stands between a deploy and half \
                     the routes answering 500, and it cannot be skipped because \
                     it failed. Confirm the role named by SAWABONA_DATABASE__URL \
                     can read information_schema, then start again."
                ))
            })?;
        if !missing.is_empty() {
            // Every name in the log, where there is room for them. In the
            // refusal, the first twenty and a count: a database nobody has
            // migrated is missing all forty-odd, and forty names is a wall
            // rather than a message. Drift that matters is one or two.
            tracing::error!(
                "THE SCHEMA IS BEHIND THIS BUILD — missing: {}. Run \
                 `sawabona db migrate` under the role that owns the tables, \
                 with SAWABONA_DATABASE__URL pointed at this database.",
                missing.join(", ")
            );
            const SHOWN: usize = 20;
            let named = missing
                .iter()
                .take(SHOWN)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let rest = missing.len().saturating_sub(SHOWN);
            let listing = if rest == 0 {
                named
            } else {
                format!("{named}, and {rest} more (the full list is in the log)")
            };
            return Err(sawabona_core::Error::ConfigError(format!(
                "the database is behind this build: {listing} missing. Run \
                 `sawabona db migrate` under the role that owns the tables, with \
                 SAWABONA_DATABASE__URL pointed at this database, then start \
                 again. Refusing to serve: half the routes would answer 500 and \
                 the health check would not say so."
            )));
        }
    }

    // Initialize security components.
    //
    // **Built from the configuration, not hard-coded off.** This was
    // `IpWhitelist::new(false)` with a comment saying it could be enabled via
    // config, and nothing ever did: a disabled whitelist answers "yes" to every
    // address, so `SAWABONA_SECURITY__ENABLE_IP_WHITELIST=true` changed nothing
    // and reported nothing. The list comes from
    // `SAWABONA_SECURITY__ALLOWED_IPS`, and `Config::from_env` has already
    // refused to start if it is on and empty or holds something that is not an
    // address — so by here it is enforceable.
    let ip_whitelist = Arc::new({
        let mut wl = IpWhitelist::new(config.security.enable_ip_whitelist);
        for ip in &config.security.allowed_ips {
            let ip = ip.trim();
            if ip.is_empty() {
                continue;
            }
            wl.add_ip(ip).map_err(|e| {
                sawabona_core::Error::ConfigError(format!(
                    "SAWABONA_SECURITY__ALLOWED_IPS entry {ip:?} was refused: {e:?}"
                ))
            })?;
        }
        if config.security.enable_ip_whitelist {
            info!(
                allowed = config.security.allowed_ips.len(),
                "IP allowlist ENABLED for API-key requests"
            );
        }
        wl
    });

    // TOTP secret comes from configuration — never a source-known placeholder.
    // When 2FA is enabled, `Config::from_env` has already refused to start
    // without a real secret (see config::check_totp_config), so a configured
    // secret is present here. When 2FA is disabled the manager is never used;
    // we still build one from a fresh per-process random secret so no
    // guessable value is ever wired in.
    let totp_secret = config
        .security
        .totp_secret
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(TotpManager::generate_secret);
    let totp_manager = Arc::new(
        TotpManager::new(totp_secret, "sawabona".to_string(), "Sawabona".to_string()).map_err(
            |e| sawabona_core::Error::internal(format!("Failed to create TOTP manager: {}", e)),
        )?,
    );

    let security_monitor = Arc::new(Mutex::new(SecurityMonitor::new(5, 300))); // 5 failed attempts in 5 minutes

    // Create tenant service and provision the default tenant ONCE, at startup.
    // Provisioning is deliberately kept off the per-request path (the tenant
    // middleware only resolves + stamps) — see TenantService docs. A failure
    // here is surfaced at boot rather than silently retried on every request.
    let tenant_service = Arc::new(services::TenantService::new(
        config.tenancy.default_tenant.clone(),
    ));
    if let Err(e) = tenant_service.ensure_default_tenant().await {
        return Err(sawabona_core::Error::internal(format!(
            "Default tenant provisioning failed at startup: {e}"
        )));
    }
    info!("Default tenant provisioned at startup");

    // Extract JWT and API key config
    let jwt_secret = Arc::new(config.jwt.secret.clone());
    let api_keys = Arc::new(config.api_keys.keys.clone());
    let admin_keys = Arc::new(config.api_keys.admin_keys.clone());

    // Initialize challenge engine: load from YAML if config.challenge.config_path
    // is set, otherwise use the built-in production defaults.
    let challenge_config = match config.challenge.config_path.as_deref() {
        Some(path) => {
            info!("Loading challenge config from {}", path);
            sawabona_core::challenge::ChallengeConfig::from_yaml_file(path)?
        }
        None => sawabona_core::challenge::ChallengeConfig::production_default(),
    };
    let challenge_engine = Arc::new(ChallengeEngine::new(challenge_config).map_err(|e| {
        sawabona_core::Error::internal(format!("Failed to create challenge engine: {}", e))
    })?);
    // Where challenges live: in the Redis every copy shares when there is one
    // (`SAWABONA_REDIS__URL`), because a challenge issued by one copy of the
    // engine must be answerable on any other; in memory otherwise.
    let (challenge_storage, plan_pubsub): (
        Arc<dyn ChallengeRepository>,
        Option<Arc<sawabona_core::pubsub::PlanPubSub>>,
    ) = match &config.redis {
        None => {
            info!("Challenge storage: in-memory (one copy of the engine only; set SAWABONA_REDIS__URL to run several)");
            info!("Plan pub/sub: disabled (no Redis configured)");
            (Arc::new(InMemoryChallengeStorage::new()), None)
        }
        Some(redis) => {
            let url = &redis.url;
            let key_prefix = format!("{}:challenge", redis.key_prefix);
            info!(
                "Challenge storage: Redis at {} (prefix={})",
                sawabona_core::config::redact_url(url),
                key_prefix
            );
            let storage = Arc::new(RedisChallengeStorage::new(url, &key_prefix).await?);
            // Reuse the same Redis URL for plan_changed pub/sub.
            let pubsub = match sawabona_core::pubsub::PlanPubSub::new(url).await {
                Ok(p) => {
                    info!("Plan pub/sub: connected (channel prefix `plan_changed:`)");
                    Some(Arc::new(p))
                }
                Err(e) => {
                    warn!("Plan pub/sub init failed ({}); plan-change broadcasts disabled, gateways will rely on TTL fallback", e);
                    None
                }
            };
            (storage, pubsub)
        }
    };

    // Spawn the background cleanup task. No-op for Redis (TTL native);
    // mandatory for in-memory to bound growth — `cleanup_expired()` is
    // not called from the request path.
    spawn_challenge_cleanup_task(
        challenge_storage.clone(),
        config.challenge.cleanup_interval_secs,
    );

    // Spawn the floating-license reaper: auto-releases device seats whose plan
    // has a lease TTL and that have stopped heartbeating. No-op until a
    // floating plan exists; a `0` interval disables it. Pool clone is cheap
    // (Arc inside) and happens before `db` is moved into AppState.
    spawn_device_reaper_task(db.clone(), config.lease.reaper_interval_secs);

    // Spawn the outgoing-webhook dispatcher: drains the webhook_deliveries
    // outbox, POSTs signed payloads, retries with backoff. `0` interval
    // disables it (events still enqueue). No-op until an endpoint exists.
    spawn_webhook_dispatcher_task(db.clone(), &config);

    // Announce `license.expired` for subscription licences whose paid period
    // ran out unrenewed — the only signal a Mollie subscription's end ever
    // gets, and the backstop for a terminal event that never arrived. `0`
    // interval disables it.
    spawn_license_expiry_task(
        db.clone(),
        config.webhooks.license_expiry_interval_secs,
        config.webhooks.license_expiry_batch_size,
    );

    // Spawn the ingest hygiene purge: deletes dead-letter rows (encrypted raw
    // payment payloads — customer PII) past retention, and pending-key rows
    // whose one-time delivery window is over. `0` interval disables it.
    spawn_webhook_ingest_purge_task(
        db.clone(),
        config.webhook_ingest.purge_interval_secs,
        config.webhook_ingest.dead_letter_retention_days,
        config.webhook_ingest.ip_retention_days,
    );

    // Prune the two tables that grow with USE, and say so at start-up when
    // they are large and nothing prunes them.
    spawn_retention_task(db.clone(), config.retention.clone());

    // Every call to a payment provider waits a bounded time; set before any
    // provider is created, since they all share the one client.
    sawabona_core::services::payments::http::configure(
        config.payment_http.connect_timeout_secs,
        config.payment_http.request_timeout_secs,
    );

    // Register payment providers from SAWABONA_PAYMENT_PROVIDERS (default "stripe").
    // Provider-agnostic: any combination of providers compiled in via cargo
    // features can be enabled without recompiling.
    let registered_providers =
        register_configured_providers().map_err(sawabona_core::error::Error::ConfigError)?;

    // Seed DB config from env vars for every registered provider (symmetric
    // across all five — not Stripe-only). Each seed no-ops when its provider's
    // secret env var is unset or its config row already exists.
    seed_registered_provider_configs(&db, &registered_providers).await;

    // Say, at boot, which providers have credentials stored but no code to use
    // them.
    //
    // A provider is compiled in by a cargo feature AND listed in an env var.
    // Miss either and the database still holds a working key, the admin console
    // still shows the provider enabled, and the only place the gap appears is
    // "Provider not registered" at somebody's checkout. That is exactly how
    // Flutterwave was found configured and unbuildable on 2026-08-03 — the key
    // had been stored and verified, and the binary had never heard of it.
    warn_about_configured_but_unregistered(&db, &registered_providers).await;

    // Create app state
    let state = AppState {
        config: Arc::new(config),
        db: Arc::new(db),
        ip_whitelist,
        totp_manager,
        security_monitor,
        tenant_service,
        jwt_secret,
        api_keys,
        admin_keys,
        challenge_engine,
        challenge_storage,
        plan_pubsub,
        rate_limiter: Default::default(),
    };

    info!("Sawabona API server initialized successfully");
    services::metered_usage::spawn_recovery(state.clone());
    Ok(state)
}

/// Seed each registered provider's DB config from its environment variables.
/// Symmetric across all five providers: a registered provider whose secret env
/// var is set (and whose config row does not yet exist) is initialized; every
/// seed is best-effort and logged on failure so startup is never blocked.
async fn seed_registered_provider_configs(
    db: &sawabona_core::db::Database,
    registered: &[&'static str],
) {
    use sawabona_core::db::repositories::{
        seed_flutterwave_config_from_env, seed_mollie_config_from_env, seed_paddle_config_from_env,
        seed_pawapay_config_from_env, seed_paypal_config_from_env, seed_stripe_config_from_env,
    };

    for provider in registered {
        let result = match *provider {
            "stripe" => seed_stripe_config_from_env(db).await,
            "paddle" => seed_paddle_config_from_env(db).await,
            "flutterwave" => seed_flutterwave_config_from_env(db).await,
            "paypal" => seed_paypal_config_from_env(db).await,
            "mollie" => seed_mollie_config_from_env(db).await,
            "pawapay" => seed_pawapay_config_from_env(db).await,
            other => {
                warn!("No env-seed path for registered provider {:?}", other);
                continue;
            }
        };
        if let Err(e) = result {
            warn!("Failed to seed {} config from env: {}", provider, e);
        }
    }
}

/// Spawn a Tokio task that periodically purges expired challenges from
/// the configured storage backend. A `0` interval disables the task.
fn spawn_challenge_cleanup_task(storage: Arc<dyn ChallengeRepository>, interval_secs: u64) {
    if interval_secs == 0 {
        info!("Challenge cleanup task disabled (cleanup_interval_secs=0)");
        return;
    }
    info!(
        "Challenge cleanup task started (interval={}s)",
        interval_secs
    );
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        // Burn the immediate first tick so we don't run cleanup at t=0.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            match storage.cleanup_expired().await {
                Ok(0) => {}
                Ok(n) => info!("Challenge cleanup purged {} expired entries", n),
                Err(e) => warn!("Challenge cleanup failed: {}", e),
            }
        }
    });
}

/// Spawn the task that keeps `license_audit_log` and
/// `quota_consumption_events` from growing for ever, and report their size
/// once at start-up.
///
/// **Nothing is deleted unless a window is set.** Both default to zero, and
/// zero keeps everything: an audit trail is evidence, and the engine does not
/// get to decide how long somebody else has to keep theirs. What it does not
/// do any more is let them grow in silence — the start-up count says how large
/// they are and names the setting that would prune them.
fn spawn_retention_task(
    pool: sawabona_core::db::Database,
    config: sawabona_core::config::RetentionConfig,
) {
    use sawabona_core::db::repositories::{
        count_rows, purge_license_audit_log, purge_quota_consumption_events,
    };

    // The report runs even when the sweep is disabled — that is exactly the
    // case where somebody needs to hear the number.
    let report_pool = pool.clone();
    let warn_above = config.warn_above_rows;
    let audit_days = config.audit_log_days;
    let quota_days = config.quota_events_days;
    tokio::spawn(async move {
        for (table, days) in [
            ("license_audit_log", audit_days),
            ("quota_consumption_events", quota_days),
        ] {
            match count_rows(&report_pool, table).await {
                Ok(n) if n > warn_above && days <= 0 => warn!(
                    "{table} holds {n} rows and nothing prunes it — set \
                     SAWABONA_RETENTION__{} to the number of days you must keep",
                    if table == "license_audit_log" {
                        "AUDIT_LOG_DAYS"
                    } else {
                        "QUOTA_EVENTS_DAYS"
                    },
                ),
                Ok(n) => info!("{table}: {n} rows (retention {days}d, 0 = keep everything)"),
                Err(e) => tracing::debug!("Could not count {table}: {e}"),
            }
        }
    });

    if config.sweep_interval_secs == 0 {
        info!("Retention sweep disabled (sweep_interval_secs=0)");
        return;
    }
    if config.audit_log_days <= 0 && config.quota_events_days <= 0 {
        info!("Retention sweep idle: both windows are 0, so nothing is deleted");
        return;
    }
    info!(
        "Retention sweep started (interval={}s, audit={}d, quota={}d after the period ends)",
        config.sweep_interval_secs, config.audit_log_days, config.quota_events_days
    );
    tokio::spawn(async move {
        let mut ticker =
            tokio::time::interval(std::time::Duration::from_secs(config.sweep_interval_secs));
        // Burn the immediate first tick so a restart loop cannot turn into a
        // delete loop.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            // 0 = keep everything: the audit log is not even asked. (The
            // repository returns early too, and the database function
            // deletes nothing without a cutoff — three guards for one rule.)
            if config.audit_log_days > 0 {
                match purge_license_audit_log(
                    &pool,
                    config.audit_log_days,
                    config.batch_size,
                    config.max_rows_per_sweep,
                )
                .await
                {
                    Ok(0) => {}
                    Ok(n) => info!("Retention: {} audit row(s) deleted", n),
                    Err(e) => warn!("Retention sweep of the audit log failed: {}", e),
                }
            }
            match purge_quota_consumption_events(
                &pool,
                config.quota_events_days,
                config.batch_size,
                config.max_rows_per_sweep,
            )
            .await
            {
                Ok(0) => {}
                Ok(n) => info!("Retention: {} quota row(s) deleted", n),
                Err(e) => warn!("Retention sweep of the quota events failed: {}", e),
            }
        }
    });
}

/// Spawn a Tokio task that periodically purges (a) `failed_webhook_events`
/// dead-letter rows past their retention — they hold encrypted raw payment
/// payloads (customer PII) kept only for operator inspection — and (b)
/// `pending_license_keys` rows already surfaced or expired, whose encrypted
/// customer key plaintext has no remaining read path. A `0` interval disables
/// the task.
fn spawn_webhook_ingest_purge_task(
    pool: sawabona_core::db::Database,
    interval_secs: u64,
    retention_days: i64,
    ip_retention_days: i64,
) {
    use sawabona_core::db::repositories::{
        purge_expired_failed_webhook_events, redact_stale_ip_addresses, PendingLicenseKeyRepository,
    };
    if interval_secs == 0 {
        info!("Webhook ingest purge disabled (purge_interval_secs=0)");
        return;
    }
    info!(
        "Data hygiene sweep started (interval={}s, dead-letter retention={}d, \
         IP retention={}d)",
        interval_secs, retention_days, ip_retention_days
    );
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        // Burn the immediate first tick so we don't sweep at t=0.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            match purge_expired_failed_webhook_events(&pool, retention_days).await {
                Ok(0) => {}
                Ok(n) => info!("Ingest purge: {} expired dead-letter row(s) deleted", n),
                Err(e) => warn!("Ingest purge of dead letters failed: {}", e),
            }
            match PendingLicenseKeyRepository::purge_spent(&pool).await {
                Ok(0) => {}
                Ok(n) => info!("Ingest purge: {} spent pending-key row(s) deleted", n),
                Err(e) => warn!("Ingest purge of pending keys failed: {}", e),
            }
            if ip_retention_days > 0 {
                match redact_stale_ip_addresses(&pool, ip_retention_days).await {
                    Ok(0) => {}
                    Ok(n) => info!("Hygiene sweep: {} stale IP address(es) blanked", n),
                    Err(e) => warn!("Hygiene sweep of stale IP addresses failed: {}", e),
                }
            }
        }
    });
}

/// Spawn a Tokio task that periodically auto-releases stale floating-license
/// seats (devices that stopped heartbeating past their plan's lease TTL). A
/// `0` interval disables the task. Named-device plans (no lease TTL) are never
/// touched, so this is a no-op until a floating plan exists.
fn spawn_device_reaper_task(pool: sawabona_core::db::Database, interval_secs: u64) {
    use sawabona_core::db::repositories::DeviceRepository;
    if interval_secs == 0 {
        info!("Device lease reaper disabled (reaper_interval_secs=0)");
        return;
    }
    info!("Device lease reaper started (interval={}s)", interval_secs);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        // Burn the immediate first tick so we don't sweep at t=0.
        ticker.tick().await;
        loop {
            ticker.tick().await;
            match DeviceRepository::release_stale_floating_devices(&pool).await {
                Ok(released) if released.is_empty() => {}
                Ok(released) => info!(
                    "Lease reaper released {} stale device seat(s)",
                    released.len()
                ),
                Err(e) => warn!("Lease reaper failed: {}", e),
            }
        }
    });
}

/// Spawn the sweep that announces `license.expired`. A `0` interval disables
/// it. Idempotent: each (licence, `expires_at`) is announced once, whatever
/// the number of sweeps or replicas.
fn spawn_license_expiry_task(pool: sawabona_core::db::Database, interval_secs: u64, batch: i64) {
    use sawabona_core::webhooks::expiry::announce_expired_subscription_licenses;
    if interval_secs == 0 {
        info!("Licence expiry sweep disabled (license_expiry_interval_secs=0)");
        return;
    }
    info!(
        "Licence expiry sweep started (interval={}s, batch={})",
        interval_secs, batch
    );
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        ticker.tick().await; // burn the t=0 tick
        loop {
            ticker.tick().await;
            match announce_expired_subscription_licenses(&pool, chrono::Utc::now(), batch).await {
                Ok(0) => {}
                Ok(n) if n as i64 >= batch => info!(
                    "Licence expiry sweep announced {} expiry(ies); more remain for the next \
                     sweep",
                    n
                ),
                Ok(n) => info!("Licence expiry sweep announced {} expiry(ies)", n),
                Err(e) => warn!("Licence expiry sweep failed: {}", e),
            }
        }
    });
}

/// Spawn the outgoing-webhook delivery worker. A `0` interval disables it. The
/// dispatcher owns its HTTP client + the at-rest master key, built once.
fn spawn_webhook_dispatcher_task(
    pool: sawabona_core::db::Database,
    config: &sawabona_core::Config,
) {
    use sawabona_core::webhooks::{WebhookDispatchConfig, WebhookDispatcher};
    let interval_secs = config.webhooks.dispatcher_interval_secs;
    if interval_secs == 0 {
        info!("Webhook dispatcher disabled (dispatcher_interval_secs=0)");
        return;
    }
    let cfg = WebhookDispatchConfig {
        batch_size: config.webhooks.batch_size,
        max_attempts: config.webhooks.max_attempts,
        base_backoff_secs: config.webhooks.base_backoff_secs,
        backoff_cap_secs: config.webhooks.backoff_cap_secs,
        request_timeout_secs: config.webhooks.request_timeout_secs,
        max_concurrency: config.webhooks.max_concurrency,
        max_per_host: config.webhooks.max_per_host,
        claim_lease_secs: config.webhooks.claim_lease_secs,
    };
    let dispatcher = match WebhookDispatcher::new(pool, cfg) {
        Ok(d) => d,
        Err(e) => {
            warn!("Webhook dispatcher not started: {}", e);
            return;
        }
    };
    info!("Webhook dispatcher started (interval={}s)", interval_secs);
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
        ticker.tick().await; // burn the t=0 tick
        loop {
            ticker.tick().await;
            match dispatcher.run_once().await {
                Ok(0) => {}
                Ok(n) => info!("Webhook dispatcher attempted {} delivery(ies)", n),
                Err(e) => warn!("Webhook dispatcher sweep failed: {}", e),
            }
        }
    });
}

// Credential redaction for URL logging lives in `sawabona_core::config::redact_url`
// (scheme-agnostic, unit-tested there) and is reused here for the Redis URL and
// in `main.rs` for the database URL — one canonical redaction helper.
