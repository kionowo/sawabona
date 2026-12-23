//! Security module
//!
//! Provides security features including device fingerprinting, 2FA, IP whitelisting,
//! certificate pinning, security monitoring, and API key management.

pub mod api_keys;
pub mod cert_pinning;
pub mod fingerprint;
pub mod ip_whitelist;
pub mod monitoring;
pub mod totp;

pub use api_keys::{
    rejoin_hash_fragments, ApiKeyError, ApiKeyManager, ApiKeyResult, Busy as KeyVerificationBusy,
    KeyMatcher, StoredKeyForm, ARGON2ID_PREFIX,
};
pub use cert_pinning::{CertPinningError, CertPinningResult, CertificatePin, CertificatePinner};
pub use fingerprint::{
    generate_fingerprint, DeviceFingerprint, FingerprintError, FingerprintResult,
};
pub use ip_whitelist::{IpWhitelist, IpWhitelistError, IpWhitelistResult};
pub use monitoring::{
    AttackDetector, MonitoringError, MonitoringResult, SecurityEvent, SecurityEventType,
    SecurityMonitor,
};
pub use totp::{TotpError, TotpManager, TotpResult};
