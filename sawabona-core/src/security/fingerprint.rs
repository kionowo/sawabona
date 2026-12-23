//! Device Fingerprinting
//!
//! Generates and validates device fingerprints for security and fraud detection.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Device fingerprint errors
#[derive(Error, Debug)]
pub enum FingerprintError {
    #[error("Fingerprint generation failed: {0}")]
    GenerationFailed(String),
    #[error("Invalid fingerprint format")]
    InvalidFormat,
}

pub type FingerprintResult<T> = Result<T, FingerprintError>;

/// Device fingerprint data
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceFingerprint {
    /// Unique fingerprint hash
    pub hash: String,
    /// User agent
    pub user_agent: String,
    /// IP address
    pub ip_address: String,
    /// Device OS
    pub os: String,
    /// Browser/Client type
    pub client: String,
    /// Timestamp of generation
    pub timestamp: i64,
}

impl DeviceFingerprint {
    /// Create a new device fingerprint
    pub fn new(
        user_agent: String,
        ip_address: String,
        os: String,
        client: String,
    ) -> FingerprintResult<Self> {
        let timestamp = chrono::Utc::now().timestamp();
        let hash = compute_fingerprint_hash(&user_agent, &ip_address, &os, &client)?;

        Ok(Self {
            hash,
            user_agent,
            ip_address,
            os,
            client,
            timestamp,
        })
    }

    /// Verify if a fingerprint matches this one
    pub fn verify(&self, other: &DeviceFingerprint) -> bool {
        self.hash == other.hash
            && self.user_agent == other.user_agent
            && self.ip_address == other.ip_address
            && self.os == other.os
            && self.client == other.client
    }

    /// Check if fingerprint is stale (older than threshold)
    pub fn is_stale(&self, threshold_seconds: i64) -> bool {
        let now = chrono::Utc::now().timestamp();
        (now - self.timestamp) > threshold_seconds
    }
}

/// Generate a device fingerprint
pub fn generate_fingerprint(
    user_agent: &str,
    ip_address: &str,
    os: &str,
    client: &str,
) -> FingerprintResult<DeviceFingerprint> {
    DeviceFingerprint::new(
        user_agent.to_string(),
        ip_address.to_string(),
        os.to_string(),
        client.to_string(),
    )
}

/// Compute fingerprint hash
fn compute_fingerprint_hash(
    user_agent: &str,
    ip_address: &str,
    os: &str,
    client: &str,
) -> FingerprintResult<String> {
    let combined = format!("{}|{}|{}|{}", user_agent, ip_address, os, client);
    let mut hasher = Sha256::new();
    hasher.update(combined.as_bytes());
    let result = hasher.finalize();
    Ok(hex::encode(result))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_fingerprint() {
        let fp = generate_fingerprint("Mozilla/5.0", "192.168.1.1", "Linux", "Chrome")
            .expect("Fingerprint generation failed");

        assert_eq!(fp.user_agent, "Mozilla/5.0");
        assert_eq!(fp.ip_address, "192.168.1.1");
        assert_eq!(fp.os, "Linux");
        assert_eq!(fp.client, "Chrome");
        assert!(!fp.hash.is_empty());
    }

    #[test]
    fn test_fingerprint_verification() {
        let fp1 = generate_fingerprint("Mozilla/5.0", "192.168.1.1", "Linux", "Chrome")
            .expect("Fingerprint generation failed");

        let fp2 = generate_fingerprint("Mozilla/5.0", "192.168.1.1", "Linux", "Chrome")
            .expect("Fingerprint generation failed");

        assert!(fp1.verify(&fp2));
    }

    #[test]
    fn test_fingerprint_mismatch() {
        let fp1 = generate_fingerprint("Mozilla/5.0", "192.168.1.1", "Linux", "Chrome")
            .expect("Fingerprint generation failed");

        let fp2 = generate_fingerprint("Mozilla/5.0", "192.168.1.2", "Linux", "Chrome")
            .expect("Fingerprint generation failed");

        assert!(!fp1.verify(&fp2));
    }

    #[test]
    fn test_fingerprint_staleness() {
        let fp = generate_fingerprint("Mozilla/5.0", "192.168.1.1", "Linux", "Chrome")
            .expect("Fingerprint generation failed");

        assert!(!fp.is_stale(3600)); // Not stale within 1 hour
    }
}
