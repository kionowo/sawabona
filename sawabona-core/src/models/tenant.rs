//! Tenant domain model for single-tenant support

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Tenant entity representing a single tenant in the system
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Tenant {
    /// Unique tenant identifier
    pub id: String,
    /// Tenant name
    pub name: String,
    /// Whether this is the default tenant
    pub is_default: bool,
    /// Created timestamp
    pub created_at: DateTime<Utc>,
    /// Last updated timestamp
    pub updated_at: DateTime<Utc>,
}

impl Tenant {
    /// Create a new tenant
    pub fn new(id: String, name: String) -> Self {
        let now = Utc::now();
        Tenant {
            id,
            name,
            is_default: false,
            created_at: now,
            updated_at: now,
        }
    }

    /// Create the default tenant with the CONFIGURED id.
    ///
    /// `TenancyConfig::default_tenant` is settable via
    /// `SAWABONA_TENANCY__DEFAULT_TENANT`, and the tenant middleware honours it
    /// — but this constructor and `TenantService::get_tenant` hardcoded
    /// `"deftnt"`, so setting that variable to anything else produced a
    /// deployment where the middleware resolved one id and the service refused
    /// it: single-tenant mode broke for every operator who configured it
    /// (2026-08-05).
    pub fn default_tenant_with_id(id: impl Into<String>) -> Self {
        let now = Utc::now();
        Tenant {
            id: id.into(),
            name: "Default Tenant".to_string(),
            is_default: true,
            created_at: now,
            updated_at: now,
        }
    }

    /// Mark this tenant as default
    pub fn mark_as_default(&mut self) {
        self.is_default = true;
        self.updated_at = Utc::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tenant_creation() {
        let tenant = Tenant::new("test-tenant".to_string(), "Test Tenant".to_string());
        assert_eq!(tenant.id, "test-tenant");
        assert_eq!(tenant.name, "Test Tenant");
        assert!(!tenant.is_default);
    }

    #[test]
    fn test_default_tenant() {
        let tenant = Tenant::default_tenant_with_id("deftnt");
        assert_eq!(tenant.id, "deftnt");
        assert_eq!(tenant.name, "Default Tenant");
        assert!(tenant.is_default);
    }

    #[test]
    fn test_mark_as_default() {
        let mut tenant = Tenant::new("test".to_string(), "Test".to_string());
        assert!(!tenant.is_default);
        tenant.mark_as_default();
        assert!(tenant.is_default);
    }
}
