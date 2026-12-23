//! Validation log domain model

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Validation log entity for tracking license validation attempts
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct ValidationLog {
    /// Unique log identifier
    pub id: Uuid,
    /// Tenant ID (the placeholder from `DEFAULT_TENANT_ID` when unattributed)
    pub tenant_id: String,
    /// License ID that was validated
    pub license_id: Uuid,
    /// Whether validation succeeded
    pub is_valid: bool,
    /// Validation timestamp
    pub validated_at: DateTime<Utc>,
    /// IP address of validation request
    pub ip_address: Option<String>,
    /// User agent of validation request
    pub user_agent: Option<String>,
    /// Error message if validation failed
    pub error_message: Option<String>,
}

impl ValidationLog {
    /// Create a new validation log
    pub fn new(
        license_id: Uuid,
        is_valid: bool,
        ip_address: Option<String>,
        user_agent: Option<String>,
        error_message: Option<String>,
    ) -> Self {
        Self::with_tenant(
            crate::config::default_tenant_id(),
            license_id,
            is_valid,
            ip_address,
            user_agent,
            error_message,
        )
    }

    /// Create a new validation log with explicit tenant_id
    pub fn with_tenant(
        tenant_id: String,
        license_id: Uuid,
        is_valid: bool,
        ip_address: Option<String>,
        user_agent: Option<String>,
        error_message: Option<String>,
    ) -> Self {
        ValidationLog {
            id: Uuid::new_v4(),
            tenant_id,
            license_id,
            is_valid,
            validated_at: Utc::now(),
            ip_address,
            user_agent,
            error_message,
        }
    }
}
