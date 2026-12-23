//! Application state

use crate::services::TenantService;
use sawabona_core::challenge::{ChallengeEngine, ChallengeRepository};
use sawabona_core::db::Database;
use sawabona_core::prelude::*;
use sawabona_core::pubsub::PlanPubSub;
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use std::sync::{Arc, Mutex};

/// Application state shared across handlers
#[derive(Clone)]
pub struct AppState {
    /// Application configuration
    pub config: Arc<Config>,
    /// Database connection pool
    pub db: Arc<Database>,
    /// IP whitelist for IP-based access control
    pub ip_whitelist: Arc<IpWhitelist>,
    /// TOTP manager for two-factor authentication
    pub totp_manager: Arc<TotpManager>,
    /// Security monitor for attack detection and event logging
    pub security_monitor: Arc<Mutex<SecurityMonitor>>,
    /// Tenant service for tenant management
    pub tenant_service: Arc<TenantService>,
    /// JWT signing secret for token verification
    pub jwt_secret: Arc<String>,
    /// Configured API keys accepted by the auth middleware (all tiers).
    pub api_keys: Arc<Vec<String>>,
    /// Subset of `api_keys` that grant admin-tier access. Routes that
    /// gate on admin (currently: license transfer) check membership
    /// here and 403 otherwise.
    pub admin_keys: Arc<Vec<String>>,
    /// Challenge engine for generating geometric proof challenges
    pub challenge_engine: Arc<ChallengeEngine>,
    /// Challenge storage backend (in-memory or Redis), selected by config.
    pub challenge_storage: Arc<dyn ChallengeRepository>,
    /// Optional Redis publisher for `plan_changed:*` events (ADR-001
    /// step 2d).  `None` when challenge storage is in-memory — pub/sub
    /// is opt-in via Redis configuration.
    pub plan_pubsub: Option<Arc<PlanPubSub>>,
    /// The rate limiter, shared by every worker (see
    /// [`crate::middleware::rate_limit::SharedRateLimiter`]).
    pub rate_limiter: crate::middleware::rate_limit::SharedRateLimiter,
}

impl AppState {
    /// Get the database pool
    pub fn db(&self) -> &Database {
        &self.db
    }

    /// Get the configuration
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// Get the IP whitelist
    pub fn ip_whitelist(&self) -> &Arc<IpWhitelist> {
        &self.ip_whitelist
    }

    /// Get the TOTP manager
    pub fn totp_manager(&self) -> &Arc<TotpManager> {
        &self.totp_manager
    }

    /// Get the security monitor
    pub fn security_monitor(&self) -> &Arc<Mutex<SecurityMonitor>> {
        &self.security_monitor
    }

    /// Get the JWT secret
    pub fn jwt_secret(&self) -> &str {
        &self.jwt_secret
    }

    /// Get the configured API keys
    pub fn api_keys(&self) -> &[String] {
        &self.api_keys
    }

    /// Get the admin-tier API keys.
    pub fn admin_keys(&self) -> &[String] {
        &self.admin_keys
    }

    /// Is the given (already-authenticated) API key admin-tier?
    pub fn is_admin_key(&self, key: &str) -> bool {
        sawabona_core::security::KeyMatcher::global().any(key, self.admin_keys.iter())
    }

    /// Resolve the coarse role of an (already-authenticated) API key.
    /// Admin wins over read-only if a key is (mis)listed in both; any key not
    /// in a subset list is `Write` — fully back-compatible with the prior
    /// admin/non-admin model.
    pub fn role_for_key(&self, key: &str) -> crate::middleware::auth::KeyRole {
        crate::middleware::auth::resolve_key_role(
            key,
            &self.admin_keys,
            &self.config.api_keys.readonly_keys,
        )
    }

    /// The tenant an (already-authenticated) API key is bound to, or `None`
    /// when the key is unscoped — the trusted SaaS gateway, which legitimately
    /// multiplexes many tenants via `X-Tenant-Id`. A bound key may only act
    /// within its tenant; the tenant middleware refuses a divergent
    /// `X-Tenant-Id`, and tenant-owned handlers enforce per-resource ownership.
    pub fn tenant_for_key(&self, key: &str) -> Option<&str> {
        self.config.api_keys.tenant_for(key)
    }

    /// Every hashed entry a key's role, environment, products or tenant is
    /// looked up in. Verified once, with the key, on the auth middleware's
    /// slow path, so the lookups that follow are cache hits.
    pub fn key_entries_to_warm(&self) -> Vec<String> {
        let api = &self.config.api_keys;
        let product_keys = api.product_keys.iter().map(|e| {
            e.split_once(':')
                .map_or(e.as_str(), |(k, _)| k.trim())
                .to_string()
        });
        self.admin_keys
            .iter()
            .chain(&api.readonly_keys)
            .chain(&api.test_keys)
            .chain(&api.service_keys)
            .chain(api.key_tenants.keys())
            .cloned()
            .chain(product_keys)
            .filter(|e| e.starts_with('$'))
            .collect()
    }

    /// [`Self::tenant_for_key`] for a key that may not have been authenticated
    /// (see `ApiKeyConfig::try_tenant_for`).
    pub fn try_tenant_for_key(
        &self,
        key: &str,
    ) -> std::result::Result<Option<&str>, sawabona_core::security::KeyVerificationBusy> {
        self.config.api_keys.try_tenant_for(key)
    }

    /// The product slugs an (already-authenticated) API key is confined to;
    /// empty for an unconfined key. See `ApiKeyConfig::product_keys`.
    pub fn products_for_key(&self, key: &str) -> Vec<String> {
        self.config.api_keys.products_for(key)
    }

    /// Whether an (already-authenticated) API key belongs to a machine.
    ///
    /// Decides one thing: whether the TOTP second factor applies. See
    /// `ApiKeyConfig::is_service_key` — every product key counts, and anything
    /// else must be named in `api_keys.service_keys`.
    pub fn is_service_key(&self, key: &str) -> bool {
        self.config.api_keys.is_service_key(key)
    }

    /// Logical environment for an (already-authenticated) API key.
    ///
    /// Returns `"test"` when the key is listed in `api_keys.test_keys`,
    /// otherwise `"live"`. With no test keys configured, every key is live —
    /// fully back-compatible. Mirrors Stripe's `sk_test_` / `sk_live_` split.
    pub fn environment_for_key(&self, key: &str) -> &'static str {
        if self.config.api_keys.is_test_key(key) {
            "test"
        } else {
            "live"
        }
    }

    /// Get the challenge engine
    pub fn challenge_engine(&self) -> &ChallengeEngine {
        &self.challenge_engine
    }

    /// Get the challenge storage (backend-agnostic).
    pub fn challenge_storage(&self) -> &dyn ChallengeRepository {
        self.challenge_storage.as_ref()
    }

    /// Get the optional `plan_changed` publisher.
    pub fn plan_pubsub(&self) -> Option<&PlanPubSub> {
        self.plan_pubsub.as_deref()
    }
}

// Implement Debug for AppState
impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState")
            .field("config", &"<Config>")
            .field("db", &"<Database>")
            .field("ip_whitelist", &"<IpWhitelist>")
            .field("totp_manager", &"<TotpManager>")
            .field("security_monitor", &"<SecurityMonitor>")
            .field("tenant_service", &"<TenantService>")
            .field("challenge_engine", &"<ChallengeEngine>")
            .field("challenge_storage", &"<dyn ChallengeRepository>")
            .finish()
    }
}
