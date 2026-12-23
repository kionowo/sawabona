//! Device domain model

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Device entity representing a licensed device/installation
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct Device {
    /// Unique device identifier
    pub id: Uuid,
    /// Tenant ID (the placeholder from `DEFAULT_TENANT_ID` when unattributed)
    pub tenant_id: String,
    /// License ID this device is associated with
    pub license_id: Uuid,
    /// Device name/identifier
    pub name: String,
    /// Device fingerprint (hardware identifier)
    pub fingerprint: String,
    /// Device type (desktop, mobile, server, etc.)
    pub device_type: String,
    /// Operating system
    pub os: Option<String>,
    /// OS version
    pub os_version: Option<String>,
    /// IP address
    pub ip_address: Option<String>,
    /// Whether the device is active
    pub is_active: bool,
    /// Last seen timestamp
    pub last_seen_at: DateTime<Utc>,
    /// Created timestamp
    pub created_at: DateTime<Utc>,
    /// Last updated timestamp
    pub updated_at: DateTime<Utc>,
}

impl Device {
    /// Create a new device
    pub fn new(license_id: Uuid, name: String, fingerprint: String, device_type: String) -> Self {
        Self::with_tenant(
            crate::config::default_tenant_id(),
            license_id,
            name,
            fingerprint,
            device_type,
        )
    }

    /// Create a new device with explicit tenant_id
    pub fn with_tenant(
        tenant_id: String,
        license_id: Uuid,
        name: String,
        fingerprint: String,
        device_type: String,
    ) -> Self {
        let now = Utc::now();
        Device {
            id: Uuid::new_v4(),
            tenant_id,
            license_id,
            name,
            fingerprint,
            device_type,
            os: None,
            os_version: None,
            ip_address: None,
            is_active: true,
            last_seen_at: now,
            created_at: now,
            updated_at: now,
        }
    }

    /// Set the operating system information
    pub fn with_os(mut self, os: String, version: String) -> Self {
        self.os = Some(os);
        self.os_version = Some(version);
        self
    }

    /// Set the IP address
    pub fn with_ip_address(mut self, ip: String) -> Self {
        self.ip_address = Some(ip);
        self
    }

    /// Update the last seen timestamp
    pub fn update_last_seen(&mut self) {
        self.last_seen_at = Utc::now();
        self.updated_at = Utc::now();
    }

    /// Deactivate the device
    pub fn deactivate(&mut self) {
        self.is_active = false;
        self.updated_at = Utc::now();
    }

    /// Activate the device
    pub fn activate(&mut self) {
        self.is_active = true;
        self.updated_at = Utc::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_device_creation() {
        let license_id = Uuid::new_v4();
        let device = Device::new(
            license_id,
            "MacBook Pro".to_string(),
            "abc123def456".to_string(),
            "desktop".to_string(),
        );

        assert_eq!(device.name, "MacBook Pro");
        assert_eq!(device.fingerprint, "abc123def456");
        assert_eq!(device.device_type, "desktop");
        assert!(device.is_active);
    }

    #[test]
    fn test_device_with_os() {
        let license_id = Uuid::new_v4();
        let device = Device::new(
            license_id,
            "MacBook Pro".to_string(),
            "abc123def456".to_string(),
            "desktop".to_string(),
        )
        .with_os("macOS".to_string(), "14.0".to_string());

        assert_eq!(device.os, Some("macOS".to_string()));
        assert_eq!(device.os_version, Some("14.0".to_string()));
    }

    #[test]
    fn test_device_deactivate() {
        let license_id = Uuid::new_v4();
        let mut device = Device::new(
            license_id,
            "MacBook Pro".to_string(),
            "abc123def456".to_string(),
            "desktop".to_string(),
        );

        device.deactivate();
        assert!(!device.is_active);
    }
}
