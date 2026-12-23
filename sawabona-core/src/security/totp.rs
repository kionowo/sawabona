//! Two-Factor Authentication (TOTP)
//!
//! Implements Time-based One-Time Password (TOTP) for 2FA support.

use base32::{decode, Alphabet};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// TOTP errors
#[derive(Error, Debug)]
pub enum TotpError {
    #[error("TOTP verification failed")]
    VerificationFailed,
    #[error("Invalid secret")]
    InvalidSecret,
    #[error("Invalid code")]
    InvalidCode,
}

pub type TotpResult<T> = Result<T, TotpError>;

/// TOTP Manager for 2FA
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TotpManager {
    /// Base32-encoded secret
    pub secret: String,
    /// Account name
    pub account: String,
    /// Issuer name
    pub issuer: String,
}

impl TotpManager {
    /// Generate a fresh random Base32 (RFC 4648) secret suitable for TOTP.
    ///
    /// 20 random bytes (160 bits) — the recommended HMAC-SHA1 key size. Used to
    /// seed an ephemeral, never-source-known manager when TOTP is disabled; a
    /// deployment that enables TOTP supplies its own secret via configuration
    /// instead of relying on this.
    pub fn generate_secret() -> String {
        use rand::RngCore;
        let mut bytes = [0u8; 20];
        rand::thread_rng().fill_bytes(&mut bytes);
        base32::encode(Alphabet::RFC4648 { padding: true }, &bytes)
    }

    /// Create a new TOTP manager
    pub fn new(secret: String, account: String, issuer: String) -> TotpResult<Self> {
        if secret.is_empty() {
            return Err(TotpError::InvalidSecret);
        }

        Ok(Self {
            secret,
            account,
            issuer,
        })
    }

    /// Generate current TOTP code.
    ///
    /// **Through the same function `verify_code` uses.** This called
    /// `totp_lite::totp`, which produced EIGHT digits, while verification
    /// computed six with `totp_at_time` — so a code this engine generated never
    /// verified against this engine. It went unnoticed because nothing enforced
    /// TOTP: the checks lived on the licence-token branch of the auth
    /// middleware, where no management credential ever met them.
    ///
    /// One implementation, so the two can no longer disagree.
    pub fn generate_code(&self) -> TotpResult<String> {
        let secret_bytes = base32_decode(&self.secret).map_err(|_| TotpError::InvalidSecret)?;

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| TotpError::VerificationFailed)?
            .as_secs();
        Ok(format!("{:06}", totp_at_time(&secret_bytes, now)))
    }

    /// Verify a TOTP code
    pub fn verify_code(&self, code: &str) -> TotpResult<bool> {
        // Code should be numeric and non-empty
        if code.is_empty() || !code.chars().all(|c| c.is_numeric()) {
            return Err(TotpError::InvalidCode);
        }

        let secret_bytes = base32_decode(&self.secret).map_err(|_| TotpError::InvalidSecret)?;

        // Allow for time drift (±1 time window)
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| TotpError::VerificationFailed)?
            .as_secs();

        for offset in [-30i64, 0, 30] {
            let time = (now as i64 + offset) as u64;
            let code_at_time = totp_at_time(&secret_bytes, time);
            let code_str = format!("{:06}", code_at_time);
            if code_str == code {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Get provisioning URI for QR code
    pub fn get_provisioning_uri(&self) -> String {
        format!(
            "otpauth://totp/{}:{}?secret={}&issuer={}",
            self.issuer, self.account, self.secret, self.issuer
        )
    }
}

/// Base32 decode helper using RFC4648 alphabet with padding support
fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let input = input.to_uppercase();
    decode(Alphabet::RFC4648 { padding: true }, &input)
        .ok_or_else(|| "Invalid base32 encoding".to_string())
}

/// TOTP at specific time
fn totp_at_time(secret: &[u8], time_secs: u64) -> u32 {
    use std::convert::TryInto;

    let time_window = time_secs / 30;
    // SAFETY: HMAC accepts keys of any size, new_from_slice cannot fail
    let mut hmac = Hmac::<sha1::Sha1>::new_from_slice(secret).unwrap();
    hmac.update(&time_window.to_be_bytes());
    let result = hmac.finalize();
    let bytes = result.into_bytes();

    let offset = (bytes[bytes.len() - 1] & 0x0f) as usize;
    // SAFETY: offset is masked to 0x0f (max 15), SHA1 output is 20 bytes, so [15..19] is always valid
    let code = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap()) & 0x7fffffff;

    code % 1_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The code this manager produces is the code this manager accepts.
    ///
    /// It was not: generation produced eight digits and verification six, so
    /// the second factor refused every correct answer. Nothing caught it
    /// because nothing enforced TOTP — the checks sat on the branch that
    /// authenticates licence tokens, which never carry a code.
    #[test]
    fn a_generated_code_verifies() {
        let manager = TotpManager::new(
            "MZXW6YTBOI7WMZ3TORQXG5DFOJSA".to_string(),
            "user@example.com".to_string(),
            "Sawabona".to_string(),
        )
        .expect("manager");
        let code = manager.generate_code().expect("code");
        assert_eq!(code.len(), 6, "a TOTP code is six digits, not {code:?}");
        assert!(
            manager.verify_code(&code).expect("verify"),
            "the manager refused the code it had just produced"
        );
    }

    /// And a different secret's code does not.
    #[test]
    fn another_secrets_code_does_not_verify() {
        let ours = TotpManager::new(
            "MZXW6YTBOI7WMZ3TORQXG5DFOJSA".to_string(),
            "user@example.com".to_string(),
            "Sawabona".to_string(),
        )
        .expect("manager");
        let theirs = TotpManager::new(
            "NB2W45DFOIZA24DQOJXXIZLSEBSA".to_string(),
            "user@example.com".to_string(),
            "Sawabona".to_string(),
        )
        .expect("manager");
        let code = theirs.generate_code().expect("code");
        assert!(
            !ours.verify_code(&code).unwrap_or(false),
            "a code minted from another secret was accepted"
        );
    }

    #[test]
    fn test_totp_manager_creation() {
        let manager = TotpManager::new(
            "JBSWY3DPEBLW64TMMQ======".to_string(),
            "user@example.com".to_string(),
            "MyApp".to_string(),
        );
        assert!(manager.is_ok());
    }

    #[test]
    fn test_invalid_secret() {
        let manager = TotpManager::new(
            "".to_string(),
            "user@example.com".to_string(),
            "MyApp".to_string(),
        );
        assert!(manager.is_err());
    }

    #[test]
    fn test_provisioning_uri() {
        let manager = TotpManager::new(
            "JBSWY3DPEBLW64TMMQ======".to_string(),
            "user@example.com".to_string(),
            "MyApp".to_string(),
        )
        .unwrap();

        let uri = manager.get_provisioning_uri();
        assert!(uri.contains("otpauth://totp/"));
        assert!(uri.contains("user@example.com"));
        assert!(uri.contains("MyApp"));
    }

    #[test]
    fn test_padded_secret_decoding() {
        // Test with padded secret (standard otpauth URI format)
        // This secret decodes to 10 bytes, which is valid for TOTP
        let manager = TotpManager::new(
            "JBSWY3DPEBLW64TMMQ======".to_string(),
            "user@example.com".to_string(),
            "MyApp".to_string(),
        )
        .unwrap();

        // Should be able to generate code with padded secret
        let code = manager.generate_code();
        assert!(code.is_ok());
        let code_str = code.unwrap();
        // Code should be numeric
        assert!(code_str.chars().all(|c| c.is_numeric()));
        // Code should be non-empty
        assert!(!code_str.is_empty());
    }

    #[test]
    fn test_unpadded_secret_decoding() {
        // Test with unpadded secret
        let manager = TotpManager::new(
            "JBSWY3DPEBLW64TMMQ".to_string(),
            "user@example.com".to_string(),
            "MyApp".to_string(),
        )
        .unwrap();

        // Should also work with unpadded secret
        let code = manager.generate_code();
        assert!(code.is_ok());
        let code_str = code.unwrap();
        assert!(code_str.chars().all(|c| c.is_numeric()));
        assert!(!code_str.is_empty());
    }

    #[test]
    fn test_generate_secret_is_random_and_usable() {
        let a = TotpManager::generate_secret();
        let b = TotpManager::generate_secret();
        assert_ne!(a, b, "generated secrets must not be constant");
        assert!(!a.is_empty());
        // A generated secret must build a working manager (valid Base32).
        let manager = TotpManager::new(a, "acct".into(), "issuer".into())
            .expect("generated secret should be valid Base32");
        assert!(manager.generate_code().is_ok());
    }

    #[test]
    fn test_verify_code_with_padded_secret() {
        let manager = TotpManager::new(
            "JBSWY3DPEBLW64TMMQ======".to_string(),
            "user@example.com".to_string(),
            "MyApp".to_string(),
        )
        .unwrap();

        // Generate a code and verify it can be verified (may or may not match due to time drift)
        let code = manager.generate_code().unwrap();
        let result = manager.verify_code(&code);
        // Should not error, just return true or false
        assert!(result.is_ok());
    }
}
