//! Tenant service for single-tenant support

use sawabona_core::models::Tenant;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Tenant service for managing single-tenant operations.
///
/// `provision_calls` counts how many times [`ensure_default_tenant`] has run.
/// Provisioning is an APPLICATION-STARTUP concern (called once from
/// `sawabona_api::init`), never a per-request one — the tenant middleware only
/// resolves + stamps the already-provisioned tenant. The counter makes that
/// invariant observable/testable (it must stay at 1 across many requests).
///
/// [`ensure_default_tenant`]: TenantService::ensure_default_tenant
#[derive(Debug, Clone)]
pub struct TenantService {
    provision_calls: Arc<AtomicUsize>,
    /// The configured default tenant id (`SAWABONA_TENANCY__DEFAULT_TENANT`).
    ///
    /// Held rather than hardcoded: the tenant middleware already resolved the
    /// configured value, and comparing against a literal `"deftnt"` here meant
    /// any operator who set that variable got a service that refused the very
    /// tenant the middleware had just stamped.
    default_tenant_id: String,
}

impl TenantService {
    /// Create a tenant service bound to the configured default tenant id.
    pub fn new(default_tenant_id: impl Into<String>) -> Self {
        TenantService {
            provision_calls: Arc::new(AtomicUsize::new(0)),
            default_tenant_id: default_tenant_id.into(),
        }
    }

    /// The default tenant id this service was configured with.
    pub fn default_tenant_id(&self) -> &str {
        &self.default_tenant_id
    }

    /// Number of times [`ensure_default_tenant`] has been invoked on this
    /// service (shared across clones). Expected to be exactly 1 after startup
    /// provisioning and to stay there regardless of request volume.
    ///
    /// [`ensure_default_tenant`]: TenantService::ensure_default_tenant
    pub fn provision_call_count(&self) -> usize {
        self.provision_calls.load(Ordering::Relaxed)
    }

    /// Get the default tenant
    pub fn get_default_tenant(&self) -> Tenant {
        Tenant::default_tenant_with_id(&self.default_tenant_id)
    }

    /// Get a tenant by ID
    pub fn get_tenant(&self, tenant_id: &str) -> Option<Tenant> {
        // In single-tenant mode, only the default tenant exists
        if tenant_id == self.default_tenant_id {
            Some(Tenant::default_tenant_with_id(&self.default_tenant_id))
        } else {
            None
        }
    }

    /// Ensure the default tenant exists.
    ///
    /// In single-tenant mode this is a no-op (the default tenant always exists),
    /// but it is a PROVISIONING call and belongs at application startup — NOT on
    /// the per-request hot path. Call it once from `sawabona_api::init`. The
    /// invocation is counted so tests can assert it never runs per request.
    pub async fn ensure_default_tenant(&self) -> Result<Tenant, String> {
        self.provision_calls.fetch_add(1, Ordering::Relaxed);
        Ok(Tenant::default_tenant_with_id(&self.default_tenant_id))
    }
}

impl Default for TenantService {
    /// Falls back to the COMPILED default id, the same one
    /// `TenancyConfig::default_tenant` uses when the environment sets nothing.
    /// Production builds the service from the loaded config; this exists for
    /// callers that have none.
    fn default() -> Self {
        Self::new(sawabona_core::config::TenancyConfig::default().default_tenant)
    }
}

#[cfg(test)]
mod configured_tenant_tests {
    use super::*;

    /// `SAWABONA_TENANCY__DEFAULT_TENANT` exists and the tenant middleware
    /// honours it, but this service compared against the literal `"deftnt"`.
    /// Setting the variable to anything else therefore produced a deployment
    /// where the middleware resolved one id and the service refused it —
    /// single-tenant mode broken for every operator who configured it.
    #[test]
    fn a_configured_default_tenant_is_the_one_resolved() {
        let service = TenantService::new("acme");
        assert_eq!(service.default_tenant_id(), "acme");
        assert_eq!(service.get_default_tenant().id, "acme");
        assert!(service.get_tenant("acme").is_some());
    }

    /// The literal must no longer be privileged: an operator who moved off it
    /// has no tenant called `deftnt`.
    #[test]
    fn the_compiled_placeholder_is_refused_once_another_is_configured() {
        assert!(TenantService::new("acme").get_tenant("deftnt").is_none());
    }

    #[test]
    fn an_unknown_tenant_is_still_refused() {
        assert!(TenantService::new("acme")
            .get_tenant("someone-else")
            .is_none());
    }

    /// Nothing configured keeps the previous behaviour, so an existing
    /// deployment is unchanged until it sets the variable.
    #[test]
    fn the_default_impl_matches_the_compiled_config() {
        let service = TenantService::default();
        let compiled = sawabona_core::config::TenancyConfig::default().default_tenant;
        assert_eq!(service.default_tenant_id(), compiled);
        assert!(service.get_tenant(&compiled).is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tenant_service_creation() {
        let service = TenantService::new("deftnt");
        assert_eq!(service.get_default_tenant().id, "deftnt");
    }

    #[test]
    fn test_get_default_tenant() {
        let service = TenantService::new("deftnt");
        let tenant = service.get_default_tenant();
        assert_eq!(tenant.id, "deftnt");
        assert!(tenant.is_default);
    }

    #[test]
    fn test_get_tenant_default() {
        let service = TenantService::new("deftnt");
        let tenant = service.get_tenant("deftnt");
        assert!(tenant.is_some());
        assert_eq!(tenant.unwrap().id, "deftnt");
    }

    #[test]
    fn test_get_tenant_non_default() {
        let service = TenantService::new("deftnt");
        let tenant = service.get_tenant("other");
        assert!(tenant.is_none());
    }
}
