//! Cryptographic primitives for the geometric-proof protocol.
//!
//! WASM-safe, dependency-light: SHA-256, HMAC-SHA256, HKDF and constant-time
//! comparison. These are the only crypto operations the proof protocol needs.
//! Heavier, server-side concerns (field-level Fernet/AES-GCM encryption) live in
//! `sawabona-core::crypto`, not in this kernel.

pub mod kdf;
pub mod primitives;

pub use kdf::{derive_key, derive_key_with_salt, KeyDerivation};
pub use primitives::{
    compute_code_fingerprint, constant_time_compare, hmac_sha256, random_bytes, sha256_hash,
    sha256_hex,
};
