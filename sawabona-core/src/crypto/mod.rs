//! Cryptographic operations module
//!
//! Provides encryption, key derivation, and other cryptographic utilities
//! for the Sawabona platform.

pub mod encryption;

// Crypto primitives (SHA/HMAC/HKDF/constant-time) live in the `sawabona-proof`
// kernel so every SDK shares one implementation. Re-export the modules and
// their items here so existing `sawabona_core::crypto::{primitives,kdf,
// derive_key,…}` paths keep resolving unchanged. Field-level encryption
// (Fernet/AES-GCM) stays in this crate — the kernel deliberately omits it.
pub use sawabona_proof::crypto::{kdf, primitives};

pub use encryption::{
    decode_encrypted_secret, decrypt, decrypt_at_rest, encode_encrypted_secret, encrypt,
    encrypt_at_rest, load_encryption_key, Cipher, EncryptionError, EncryptionResult, Keyring,
};
pub use sawabona_proof::crypto::{
    compute_code_fingerprint, constant_time_compare, hmac_sha256, random_bytes, sha256_hash,
    sha256_hex,
};
pub use sawabona_proof::crypto::{derive_key, derive_key_with_salt, KeyDerivation};
