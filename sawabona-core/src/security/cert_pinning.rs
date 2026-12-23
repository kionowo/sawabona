//! Certificate Pinning
//!
//! Implements certificate pinning for client SDK to prevent MITM attacks.

use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use x509_parser::prelude::*;

/// Certificate pinning errors
#[derive(Error, Debug)]
pub enum CertPinningError {
    #[error("Certificate not pinned")]
    CertificateNotPinned,
    #[error("Invalid certificate")]
    InvalidCertificate,
    #[error("Pin mismatch")]
    PinMismatch,
}

pub type CertPinningResult<T> = Result<T, CertPinningError>;

/// Certificate pin
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertificatePin {
    /// Domain name
    pub domain: String,
    /// Public key hash (SHA256)
    pub pin_hash: String,
    /// Backup pins for key rotation
    pub backup_pins: Vec<String>,
    /// Expiration timestamp
    pub expires_at: i64,
}

impl CertificatePin {
    /// Create a new certificate pin
    pub fn new(domain: String, pin_hash: String) -> Self {
        let expires_at = chrono::Utc::now().timestamp() + (365 * 24 * 3600); // 1 year

        Self {
            domain,
            pin_hash,
            backup_pins: Vec::new(),
            expires_at,
        }
    }

    /// Add a backup pin
    pub fn add_backup_pin(&mut self, pin_hash: String) {
        if !self.backup_pins.contains(&pin_hash) {
            self.backup_pins.push(pin_hash);
        }
    }

    /// Check if pin is expired
    pub fn is_expired(&self) -> bool {
        let now = chrono::Utc::now().timestamp();
        now > self.expires_at
    }

    /// Check if pin is valid
    pub fn is_valid(&self) -> bool {
        !self.is_expired()
    }
}

/// Certificate Pinner
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificatePinner {
    /// Pinned certificates
    pins: Vec<CertificatePin>,
    /// Enforce pinning
    enforce: bool,
}

impl CertificatePinner {
    /// Create a new certificate pinner
    pub fn new(enforce: bool) -> Self {
        Self {
            pins: Vec::new(),
            enforce,
        }
    }

    /// Add a certificate pin
    pub fn add_pin(&mut self, pin: CertificatePin) -> CertPinningResult<()> {
        if pin.is_expired() {
            return Err(CertPinningError::InvalidCertificate);
        }

        // Remove old pin for same domain
        self.pins.retain(|p| p.domain != pin.domain);
        self.pins.push(pin);

        Ok(())
    }

    /// Verify certificate for domain
    ///
    /// Parses the certificate, extracts the SPKI, computes its hash, and compares
    /// against stored pins. Returns true if the certificate matches the primary or
    /// backup pins, false otherwise.
    pub fn verify_certificate(&self, domain: &str, cert_data: &[u8]) -> CertPinningResult<bool> {
        if !self.enforce {
            return Ok(true);
        }

        let pin = self
            .pins
            .iter()
            .find(|p| p.domain == domain)
            .ok_or(CertPinningError::CertificateNotPinned)?;

        if pin.is_expired() {
            return Err(CertPinningError::InvalidCertificate);
        }

        let cert_hash = compute_cert_hash(cert_data);

        // Check primary pin
        if cert_hash == pin.pin_hash {
            return Ok(true);
        }

        // Check backup pins
        if pin.backup_pins.contains(&cert_hash) {
            return Ok(true);
        }

        Err(CertPinningError::PinMismatch)
    }

    /// Get pin for domain
    pub fn get_pin(&self, domain: &str) -> Option<CertificatePin> {
        self.pins.iter().find(|p| p.domain == domain).cloned()
    }

    /// Remove pin for domain
    pub fn remove_pin(&mut self, domain: &str) -> CertPinningResult<()> {
        if let Some(pos) = self.pins.iter().position(|p| p.domain == domain) {
            self.pins.remove(pos);
            Ok(())
        } else {
            Err(CertPinningError::CertificateNotPinned)
        }
    }

    /// Enable pinning enforcement
    pub fn enable(&mut self) {
        self.enforce = true;
    }

    /// Disable pinning enforcement
    pub fn disable(&mut self) {
        self.enforce = false;
    }

    /// Check if pinning is enforced
    pub fn is_enforced(&self) -> bool {
        self.enforce
    }
}

/// Compute certificate hash from SPKI (Subject Public Key Info)
///
/// Parses the certificate (DER or PEM format), extracts the SPKI, and returns
/// the SHA256 hash of the SPKI in hex format. This is the standard approach for
/// certificate pinning as it pins the public key rather than the entire certificate.
fn compute_cert_hash(cert_data: &[u8]) -> String {
    // Try to parse as DER first
    if let Ok((_, cert)) = X509Certificate::from_der(cert_data) {
        // Extract SPKI (Subject Public Key Info)
        let spki_bytes = cert.public_key().raw;
        let mut hasher = Sha256::new();
        hasher.update(spki_bytes);
        return hex::encode(hasher.finalize());
    }

    // If DER parsing fails, try PEM format
    if let Ok(cert_der) = extract_der_from_pem(cert_data) {
        if let Ok((_, cert)) = X509Certificate::from_der(&cert_der) {
            let spki_bytes = cert.public_key().raw;
            let mut hasher = Sha256::new();
            hasher.update(spki_bytes);
            return hex::encode(hasher.finalize());
        }
    }

    // Fallback: hash the raw bytes if parsing fails
    // This maintains backward compatibility but is less secure
    let mut hasher = Sha256::new();
    hasher.update(cert_data);
    hex::encode(hasher.finalize())
}

/// Extract DER from PEM format
fn extract_der_from_pem(pem_data: &[u8]) -> Result<Vec<u8>, String> {
    let pem_str = std::str::from_utf8(pem_data).map_err(|_| "Invalid UTF-8 in PEM".to_string())?;

    let lines: Vec<&str> = pem_str.lines().collect();
    let mut der_data = String::new();
    let mut in_cert = false;

    for line in lines {
        if line.contains("-----BEGIN CERTIFICATE-----") {
            in_cert = true;
            continue;
        }
        if line.contains("-----END CERTIFICATE-----") {
            break;
        }
        if in_cert && !line.is_empty() {
            der_data.push_str(line);
        }
    }

    if der_data.is_empty() {
        return Err("No certificate data found in PEM".to_string());
    }

    general_purpose::STANDARD
        .decode(&der_data)
        .map_err(|_| "Failed to decode base64 PEM data".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_pin() {
        let pin = CertificatePin::new("example.com".to_string(), "abc123".to_string());

        assert_eq!(pin.domain, "example.com");
        assert_eq!(pin.pin_hash, "abc123");
        assert!(pin.is_valid());
    }

    #[test]
    fn test_add_backup_pin() {
        let mut pin = CertificatePin::new("example.com".to_string(), "abc123".to_string());

        pin.add_backup_pin("def456".to_string());
        assert_eq!(pin.backup_pins.len(), 1);
    }

    #[test]
    fn test_certificate_pinner() {
        let mut pinner = CertificatePinner::new(true);
        let pin = CertificatePin::new("example.com".to_string(), "abc123".to_string());

        assert!(pinner.add_pin(pin).is_ok());
        assert!(pinner.is_enforced());
    }

    #[test]
    fn test_verify_certificate() {
        let mut pinner = CertificatePinner::new(true);
        let cert_data = b"certificate data";
        let cert_hash = compute_cert_hash(cert_data);

        let pin = CertificatePin::new("example.com".to_string(), cert_hash);

        pinner.add_pin(pin).unwrap();
        assert!(pinner.verify_certificate("example.com", cert_data).unwrap());
    }

    #[test]
    fn test_pin_mismatch() {
        let mut pinner = CertificatePinner::new(true);
        let pin = CertificatePin::new("example.com".to_string(), "abc123".to_string());

        pinner.add_pin(pin).unwrap();
        let result = pinner.verify_certificate("example.com", b"different cert");
        assert!(result.is_err());
    }
}
