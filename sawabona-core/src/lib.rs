//! Sawabona Core Library
//!
//! Core domain models, database layer, error handling, configuration, and logging
//! for the Sawabona licensing and monetization platform.

pub mod config;
pub mod db;
pub mod error;
pub mod key_generation;
pub mod logging;
pub mod models;
pub mod secret_env;
// Geometry, target sets and the proof protocol live in the `sawabona-proof`
// kernel crate (no DB/server deps, so it also compiles to wasm/PyO3 for the
// SDKs). Re-exported here so existing `sawabona_core::{geometry,targets,proof}`
// paths keep resolving unchanged across the workspace.
pub use sawabona_proof::{geometry, proof, targets};
pub mod catalog;
pub mod challenge;
pub mod crypto;
pub mod pubsub;
pub mod security;
pub mod services;
pub mod tls;
pub mod webhooks;

pub use config::Config;
pub use error::{Error, Result};
pub use logging::init_logging;

/// Re-export commonly used types
pub mod prelude {
    pub use crate::challenge::{
        Challenge, ChallengeConfig, ChallengeEngine, ChallengeParameters, ChallengeStorage,
        OperationConfig,
    };
    pub use crate::config::Config;
    pub use crate::crypto::{
        decrypt, derive_key, derive_key_with_salt, encrypt, Cipher, EncryptionError,
        EncryptionResult, KeyDerivation,
    };
    pub use crate::error::{Error, Result};
    pub use crate::models::{Device, License, Plan, Product};
    pub use crate::proof::{
        build_tile, compute_gpv, compute_proof, extract_invariants, verify_proof, GeoProofTile,
        GeometricProofVector,
    };
    pub use crate::security::{
        generate_fingerprint, AttackDetector, CertPinningError, CertPinningResult, CertificatePin,
        CertificatePinner, DeviceFingerprint, FingerprintError, FingerprintResult, IpWhitelist,
        IpWhitelistError, IpWhitelistResult, MonitoringError, MonitoringResult, SecurityEvent,
        SecurityEventType, SecurityMonitor, TotpError, TotpManager, TotpResult,
    };
    pub use crate::services::{
        LicenseService, MultiVersionValidator, ValidationMode, ValidationResult,
    };
    pub use crate::targets::{
        ComplexityLevel, TargetSetConfig, TargetSetLoader, TargetSetMetadata, TargetSetRegistry,
        TargetSetsConfig, TileBuilder,
    };
}
