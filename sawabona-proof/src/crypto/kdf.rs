//! HKDF Key Derivation Function
//!
//! Implements HMAC-based Key Derivation Function (HKDF) for deriving cryptographic keys
//! from input key material (IKM).

use hkdf::Hkdf;
use sha2::Sha256;
use thiserror::Error;

/// Key derivation errors
#[derive(Error, Debug)]
pub enum KdfError {
    #[error("Key derivation failed: {0}")]
    DerivationFailed(String),
    #[error("Invalid key length")]
    InvalidKeyLength,
    #[error("Invalid salt length")]
    InvalidSaltLength,
}

pub type KdfResult<T> = Result<T, KdfError>;

/// Key derivation parameters
#[derive(Debug, Clone)]
pub struct KeyDerivation {
    /// Input key material
    pub ikm: Vec<u8>,
    /// Salt (optional, can be empty)
    pub salt: Vec<u8>,
    /// Info/context string
    pub info: Vec<u8>,
}

impl KeyDerivation {
    /// Create new key derivation parameters
    pub fn new(ikm: Vec<u8>, salt: Vec<u8>, info: Vec<u8>) -> Self {
        Self { ikm, salt, info }
    }

    /// Derive a key of specified length
    pub fn derive(&self, length: usize) -> KdfResult<Vec<u8>> {
        if length == 0 || length > 255 * 32 {
            return Err(KdfError::InvalidKeyLength);
        }

        let hkdf = Hkdf::<Sha256>::new(
            if self.salt.is_empty() {
                None
            } else {
                Some(&self.salt)
            },
            &self.ikm,
        );

        let mut okm = vec![0u8; length];
        hkdf.expand(&self.info, &mut okm)
            .map_err(|e| KdfError::DerivationFailed(e.to_string()))?;

        Ok(okm)
    }
}

/// Derive a key using HKDF-SHA256
pub fn derive_key(ikm: &[u8], info: &[u8], length: usize) -> KdfResult<Vec<u8>> {
    derive_key_with_salt(ikm, &[], info, length)
}

/// Derive a key using HKDF-SHA256 with salt
pub fn derive_key_with_salt(
    ikm: &[u8],
    salt: &[u8],
    info: &[u8],
    length: usize,
) -> KdfResult<Vec<u8>> {
    if length == 0 || length > 255 * 32 {
        return Err(KdfError::InvalidKeyLength);
    }

    let hkdf = Hkdf::<Sha256>::new(if salt.is_empty() { None } else { Some(salt) }, ikm);

    let mut okm = vec![0u8; length];
    hkdf.expand(info, &mut okm)
        .map_err(|e| KdfError::DerivationFailed(e.to_string()))?;

    Ok(okm)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_derive_key_without_salt() {
        let ikm = b"input key material";
        let info = b"application info";
        let length = 32;

        let key = derive_key(ikm, info, length).expect("Key derivation failed");
        assert_eq!(key.len(), length);
    }

    #[test]
    fn test_derive_key_with_salt() {
        let ikm = b"input key material";
        let salt = b"random salt";
        let info = b"application info";
        let length = 32;

        let key = derive_key_with_salt(ikm, salt, info, length).expect("Key derivation failed");
        assert_eq!(key.len(), length);
    }

    #[test]
    fn test_derive_different_lengths() {
        let ikm = b"input key material";
        let info = b"application info";

        for length in [16, 32, 64, 128] {
            let key = derive_key(ikm, info, length).expect("Key derivation failed");
            assert_eq!(key.len(), length);
        }
    }

    #[test]
    fn test_deterministic_derivation() {
        let ikm = b"input key material";
        let salt = b"salt";
        let info = b"info";
        let length = 32;

        let key1 = derive_key_with_salt(ikm, salt, info, length).expect("Key derivation failed");
        let key2 = derive_key_with_salt(ikm, salt, info, length).expect("Key derivation failed");

        assert_eq!(key1, key2);
    }

    #[test]
    fn test_invalid_length() {
        let ikm = b"input key material";
        let info = b"application info";

        let result = derive_key(ikm, info, 0);
        assert!(result.is_err());

        let result = derive_key(ikm, info, 255 * 32 + 1);
        assert!(result.is_err());
    }
}
