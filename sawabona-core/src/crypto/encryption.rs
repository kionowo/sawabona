//! AES-GCM encryption at rest
//!
//! Provides encryption and decryption using AES-256-GCM for data at rest.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use rand::Rng;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Encryption errors
#[derive(Error, Debug)]
pub enum EncryptionError {
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),
    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),
    #[error("Invalid key size")]
    InvalidKeySize,
    #[error("Invalid nonce size")]
    InvalidNonceSize,
}

pub type EncryptionResult<T> = Result<T, EncryptionError>;

/// Load the 32-byte AES-256 encryption key from the canonical environment
/// variable `SAWABONA_ENCRYPTION_KEY`.
///
/// Accepts standard / URL-safe / URL-safe-no-pad base64. Returns an error
/// when the variable is unset, undecodable, or not exactly 32 bytes long.
/// This is the single source of truth for both the API write-path and the
/// core factory read-path.
pub fn load_encryption_key() -> EncryptionResult<[u8; 32]> {
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
        Engine,
    };

    let key_str = crate::secret_env::var("SAWABONA_ENCRYPTION_KEY").map_err(|_| {
        EncryptionError::EncryptionFailed(
            "SAWABONA_ENCRYPTION_KEY environment variable not set".to_string(),
        )
    })?;

    let key_bytes = STANDARD
        .decode(&key_str)
        .or_else(|_| URL_SAFE.decode(&key_str))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&key_str))
        .map_err(|e| {
            EncryptionError::EncryptionFailed(format!("Failed to decode encryption key: {}", e))
        })?;

    if key_bytes.len() != 32 {
        return Err(EncryptionError::InvalidKeySize);
    }

    let mut key = [0u8; 32];
    key.copy_from_slice(&key_bytes);
    Ok(key)
}

/// Default key version stamped on / assumed for a ciphertext.
///
/// Ciphertexts written before key versioning existed have no `key_version`
/// field; serde fills this default so they decrypt under version 1 — the
/// behaviour single-key deployments have always had.
fn default_key_version() -> u32 {
    1
}

/// Encrypted data container
///
/// The ciphertext field contains both the encrypted data and the 16-byte authentication tag
/// appended at the end. The aes-gcm crate automatically includes the tag in the ciphertext,
/// so no separate tag field is needed.
///
/// `key_version` records which master-key version produced this ciphertext, so
/// a keyring can pick the right key to decrypt it after a rotation. Absent in
/// pre-versioning ciphertexts (defaults to 1).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Cipher {
    /// Master-key version that produced this ciphertext (default 1).
    #[serde(default = "default_key_version")]
    pub key_version: u32,
    /// Nonce (IV) - 12 bytes for GCM
    pub nonce: Vec<u8>,
    /// Encrypted ciphertext with authentication tag appended (last 16 bytes)
    pub ciphertext: Vec<u8>,
}

/// Encrypt data using AES-256-GCM
pub fn encrypt(key: &[u8; 32], plaintext: &[u8], aad: Option<&[u8]>) -> EncryptionResult<Cipher> {
    if key.len() != 32 {
        return Err(EncryptionError::InvalidKeySize);
    }

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| EncryptionError::InvalidKeySize)?;

    // Generate random 12-byte nonce
    let mut rng = rand::thread_rng();
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let payload = match aad {
        Some(aad_data) => Payload {
            msg: plaintext,
            aad: aad_data,
        },
        None => Payload {
            msg: plaintext,
            aad: b"",
        },
    };

    let ciphertext = cipher
        .encrypt(nonce, payload)
        .map_err(|e| EncryptionError::EncryptionFailed(e.to_string()))?;

    Ok(Cipher {
        // Low-level primitive: caller-supplied raw key, so we can't know its
        // version. Stamps v1; the keyring layer (`encrypt_at_rest`) overrides
        // this with the actual current version.
        key_version: 1,
        nonce: nonce_bytes.to_vec(),
        ciphertext,
    })
}

/// Decrypt data using AES-256-GCM
pub fn decrypt(key: &[u8; 32], cipher: &Cipher, aad: Option<&[u8]>) -> EncryptionResult<Vec<u8>> {
    if key.len() != 32 {
        return Err(EncryptionError::InvalidKeySize);
    }

    if cipher.nonce.len() != 12 {
        return Err(EncryptionError::InvalidNonceSize);
    }

    let cipher_obj = Aes256Gcm::new_from_slice(key).map_err(|_| EncryptionError::InvalidKeySize)?;

    let nonce = Nonce::from_slice(&cipher.nonce);

    let payload = match aad {
        Some(aad_data) => Payload {
            msg: &cipher.ciphertext,
            aad: aad_data,
        },
        None => Payload {
            msg: &cipher.ciphertext,
            aad: b"",
        },
    };

    cipher_obj
        .decrypt(nonce, payload)
        .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))
}

/// Encode a Cipher (nonce + ciphertext+tag) as the on-disk text payload:
/// base64(serde_json(Cipher)). This is the canonical persistence format
/// expected by `PaymentProviderFactory::load_provider_config()`.
pub fn encode_encrypted_secret(cipher: &Cipher) -> EncryptionResult<String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let json = serde_json::to_vec(cipher)
        .map_err(|e| EncryptionError::EncryptionFailed(format!("serialize cipher: {}", e)))?;
    Ok(STANDARD.encode(json))
}

/// Decode the on-disk text payload back into a Cipher. Inverse of
/// `encode_encrypted_secret`.
pub fn decode_encrypted_secret(s: &str) -> EncryptionResult<Cipher> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let bytes = STANDARD
        .decode(s)
        .map_err(|e| EncryptionError::DecryptionFailed(format!("base64 decode: {}", e)))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| EncryptionError::DecryptionFailed(format!("parse cipher: {}", e)))
}

/// A versioned set of master keys for encrypt-at-rest with rotation support.
///
/// Strategy: **key versioning, no forced re-encrypt**. New writes use the
/// `current` key and stamp its version onto the ciphertext; reads pick the key
/// matching the ciphertext's `key_version`, so data written under an older key
/// stays decryptable indefinitely. To rotate, the operator promotes a new
/// current key and keeps the old one(s) in the keyring until a re-encrypt pass
/// (or natural rewrite) retires them.
pub struct Keyring {
    current_version: u32,
    /// All known versions → key, including the current one.
    keys: std::collections::HashMap<u32, [u8; 32]>,
}

impl Keyring {
    /// Build the keyring from the environment.
    ///
    /// - Current key: `SAWABONA_ENCRYPTION_KEY`,
    ///   at version `SAWABONA_ENCRYPTION_KEY_VERSION` (default 1).
    /// - Previous keys (optional): `SAWABONA_ENCRYPTION_KEYS`, a comma-separated
    ///   list of `version:base64key` entries, e.g. `1:AAA...,2:BBB...`. These are
    ///   decrypt-only (the current key is what new writes use).
    ///
    /// A deployment that sets only `SAWABONA_ENCRYPTION_KEY` gets a single-key
    /// keyring at version 1 — identical behaviour to the pre-rotation engine.
    pub fn from_env() -> EncryptionResult<Self> {
        let mut keys = std::collections::HashMap::new();

        // Optional previous keys (decrypt-only).
        if let Ok(list) = crate::secret_env::var("SAWABONA_ENCRYPTION_KEYS") {
            for entry in list.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let (ver, b64) = entry.split_once(':').ok_or_else(|| {
                    EncryptionError::EncryptionFailed(format!(
                        "SAWABONA_ENCRYPTION_KEYS entry {:?} must be <version>:<base64key>",
                        entry
                    ))
                })?;
                let version: u32 = ver.trim().parse().map_err(|_| {
                    EncryptionError::EncryptionFailed(format!(
                        "SAWABONA_ENCRYPTION_KEYS: invalid version in {:?}",
                        entry
                    ))
                })?;
                keys.insert(version, decode_key_b64(b64.trim())?);
            }
        }

        // Current key (also the highest-trust key for new writes).
        let current_version: u32 = crate::secret_env::var("SAWABONA_ENCRYPTION_KEY_VERSION")
            .ok()
            .map(|v| v.trim().parse())
            .transpose()
            .map_err(|_| {
                EncryptionError::EncryptionFailed(
                    "SAWABONA_ENCRYPTION_KEY_VERSION must be a non-negative integer".to_string(),
                )
            })?
            .unwrap_or(1);
        keys.insert(current_version, load_encryption_key()?);

        Ok(Self {
            current_version,
            keys,
        })
    }

    /// The current key + its version (for new writes).
    pub fn current(&self) -> (u32, &[u8; 32]) {
        (self.current_version, &self.keys[&self.current_version])
    }

    /// The key for a given ciphertext version, or an error if that version is
    /// not in the keyring (operator must add it to `SAWABONA_ENCRYPTION_KEYS`).
    pub fn key_for(&self, version: u32) -> EncryptionResult<&[u8; 32]> {
        self.keys.get(&version).ok_or_else(|| {
            EncryptionError::DecryptionFailed(format!(
                "No key for version {} in the keyring; set SAWABONA_ENCRYPTION_KEYS to include it",
                version
            ))
        })
    }
}

impl Keyring {
    /// Build a keyring from keys directly, without the environment: `entries`
    /// maps versions to keys and must contain `current_version`. For a caller
    /// that holds its keys already, and for tests that must not race on
    /// global environment variables.
    pub fn from_keys(current_version: u32, entries: &[(u32, [u8; 32])]) -> EncryptionResult<Self> {
        let keys: std::collections::HashMap<u32, [u8; 32]> = entries.iter().copied().collect();
        if !keys.contains_key(&current_version) {
            return Err(EncryptionError::EncryptionFailed(format!(
                "the keyring has no key for its current version {current_version}"
            )));
        }
        Ok(Self {
            current_version,
            keys,
        })
    }

    /// Encrypt with the current key and record its version on the ciphertext.
    pub fn seal(&self, plaintext: &[u8], aad: Option<&[u8]>) -> EncryptionResult<Cipher> {
        let (version, key) = self.current();
        let mut cipher = encrypt(key, plaintext, aad)?;
        cipher.key_version = version;
        Ok(cipher)
    }

    /// Decrypt with the key of the version the ciphertext records.
    ///
    /// **One exception, for ciphertexts the raw [`encrypt`] wrote.** It stamps
    /// version 1 whatever key it was given, and pending licence keys and
    /// outgoing webhook secrets were written that way — with whichever key was
    /// current at the time. So a version-1 ciphertext that does not open under
    /// key 1 (or with no key 1) is tried under every other configured key,
    /// newest first. Trying only the current one lost every row written under
    /// an intermediate key as soon as a second rotation happened. AES-GCM
    /// checks a tag: a wrong key fails, it never returns the wrong plaintext.
    ///
    /// A ciphertext that records any other version is opened with that
    /// version's key only.
    pub fn open(&self, cipher: &Cipher, aad: Option<&[u8]>) -> EncryptionResult<Vec<u8>> {
        self.open_reporting(cipher, aad)
            .map(|(plaintext, _)| plaintext)
    }

    /// [`Self::open`], also saying whether the ciphertext was a mislabelled
    /// legacy one — opened by a key other than the one its version names. A
    /// caller that can rewrite it with [`Self::seal`] should, so the fallback
    /// stops being needed.
    pub fn open_reporting(
        &self,
        cipher: &Cipher,
        aad: Option<&[u8]>,
    ) -> EncryptionResult<(Vec<u8>, bool)> {
        let recorded = self
            .key_for(cipher.key_version)
            .and_then(|key| decrypt(key, cipher, aad));
        let failure = match recorded {
            Ok(plaintext) => return Ok((plaintext, false)),
            Err(e) if cipher.key_version == 1 => e,
            Err(e) => return Err(e),
        };
        let already_tried = self.keys.get(&1).copied();
        let mut versions: Vec<u32> = self.keys.keys().copied().collect();
        versions.sort_unstable_by(|a, b| b.cmp(a));
        for version in versions {
            let key = &self.keys[&version];
            if Some(*key) == already_tried {
                continue;
            }
            if let Ok(plaintext) = decrypt(key, cipher, aad) {
                return Ok((plaintext, true));
            }
        }
        Err(failure)
    }
}

fn decode_key_b64(s: &str) -> EncryptionResult<[u8; 32]> {
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
        Engine,
    };
    let bytes = STANDARD
        .decode(s)
        .or_else(|_| URL_SAFE.decode(s))
        .or_else(|_| URL_SAFE_NO_PAD.decode(s))
        .map_err(|e| EncryptionError::EncryptionFailed(format!("decode keyring key: {}", e)))?;
    if bytes.len() != 32 {
        return Err(EncryptionError::InvalidKeySize);
    }
    let mut k = [0u8; 32];
    k.copy_from_slice(&bytes);
    Ok(k)
}

/// Encrypt for at-rest storage using the keyring's current key, stamping its
/// version onto the ciphertext. This is the write-path entry point — prefer it
/// over the raw `encrypt` so rotation metadata is recorded.
pub fn encrypt_at_rest(plaintext: &[u8], aad: Option<&[u8]>) -> EncryptionResult<Cipher> {
    let keyring = Keyring::from_env()?;
    let (version, key) = keyring.current();
    let mut cipher = encrypt(key, plaintext, aad)?;
    cipher.key_version = version;
    Ok(cipher)
}

/// Decrypt an at-rest ciphertext, selecting the key by its stamped
/// `key_version` from the keyring. Inverse of [`encrypt_at_rest`]; this is the
/// read-path entry point so ciphertexts written under a rotated-out key still
/// decrypt as long as that key remains in `SAWABONA_ENCRYPTION_KEYS`.
pub fn decrypt_at_rest(cipher: &Cipher, aad: Option<&[u8]>) -> EncryptionResult<Vec<u8>> {
    let keyring = Keyring::from_env()?;
    let key = keyring.key_for(cipher.key_version)?;
    decrypt(key, cipher, aad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let key = [42u8; 32];
        let plaintext = b"Hello, World!";

        let cipher = encrypt(&key, plaintext, None).expect("Encryption failed");
        let decrypted = decrypt(&key, &cipher, None).expect("Decryption failed");

        assert_eq!(plaintext, decrypted.as_slice());
    }

    #[test]
    fn test_encrypt_decrypt_with_aad() {
        let key = [42u8; 32];
        let plaintext = b"Secret message";
        let aad = b"additional authenticated data";

        let cipher = encrypt(&key, plaintext, Some(aad)).expect("Encryption failed");
        let decrypted = decrypt(&key, &cipher, Some(aad)).expect("Decryption failed");

        assert_eq!(plaintext, decrypted.as_slice());
    }

    #[test]
    fn test_persistence_round_trip() {
        // Simulates the write-path (api handler `update_provider`) and the
        // read-path (factory `load_provider_config`) sharing the same
        // serialization contract: encrypt -> encode -> decode -> decrypt.
        let key = [7u8; 32];
        let plaintext = b"sk_test_stripe_secret_value";

        // Write side
        let cipher = encrypt(&key, plaintext, None).expect("encrypt");
        let stored: String = encode_encrypted_secret(&cipher).expect("encode");

        // Stored value must be the base64(serde_json(Cipher)) format,
        // NOT raw ciphertext: it must carry nonce metadata.
        let parsed: Cipher = decode_encrypted_secret(&stored).expect("decode");
        assert_eq!(parsed.nonce.len(), 12, "nonce must be persisted");
        assert!(!parsed.ciphertext.is_empty());

        // Read side
        let recovered = decrypt(&key, &parsed, None).expect("decrypt");
        assert_eq!(recovered.as_slice(), plaintext);
    }

    #[test]
    fn test_decrypt_with_wrong_aad_fails() {
        let key = [42u8; 32];
        let plaintext = b"Secret message";
        let aad = b"correct aad";
        let wrong_aad = b"wrong aad";

        let cipher = encrypt(&key, plaintext, Some(aad)).expect("Encryption failed");
        let result = decrypt(&key, &cipher, Some(wrong_aad));

        assert!(result.is_err());
    }

    // --- key versioning / keyring (rotation socle) ---

    #[test]
    fn test_legacy_cipher_without_version_defaults_to_v1() {
        // A ciphertext written before key versioning has no `key_version` field.
        // serde must default it to 1 so existing data keeps decrypting.
        let legacy = r#"{"nonce":[0,1,2,3,4,5,6,7,8,9,10,11],"ciphertext":[1,2,3]}"#;
        let b64 = {
            use base64::{engine::general_purpose::STANDARD, Engine};
            STANDARD.encode(legacy.as_bytes())
        };
        let cipher = decode_encrypted_secret(&b64).expect("decode legacy");
        assert_eq!(
            cipher.key_version, 1,
            "legacy ciphertext must default to v1"
        );
    }

    #[test]
    fn test_version_is_persisted_round_trip() {
        let key = [9u8; 32];
        let mut cipher = encrypt(&key, b"payload", None).expect("encrypt");
        cipher.key_version = 7;
        let stored = encode_encrypted_secret(&cipher).expect("encode");
        let parsed = decode_encrypted_secret(&stored).expect("decode");
        assert_eq!(
            parsed.key_version, 7,
            "key_version must survive the round trip"
        );
        assert_eq!(decrypt(&key, &parsed, None).expect("decrypt"), b"payload");
    }

    #[test]
    fn test_keyring_rotation_decrypts_old_and_new() {
        // Rotation scenario WITHOUT touching global env: v1 is the rotated-out
        // (decrypt-only) key, v2 is current. Old ciphertexts (v1) must still
        // decrypt; new writes use v2.
        let key_v1 = [11u8; 32];
        let key_v2 = [22u8; 32];
        let kr = Keyring::from_keys(2, &[(1, key_v1), (2, key_v2)]).unwrap();

        // Current key is v2.
        let (cur_ver, cur_key) = kr.current();
        assert_eq!(cur_ver, 2);
        assert_eq!(cur_key, &key_v2);

        // Old ciphertext stamped v1 → keyring selects key_v1.
        let mut old = encrypt(&key_v1, b"old-secret", None).unwrap();
        old.key_version = 1;
        let got = decrypt(kr.key_for(old.key_version).unwrap(), &old, None).unwrap();
        assert_eq!(got, b"old-secret");

        // New ciphertext stamped v2 → keyring selects key_v2.
        let mut new = encrypt(&key_v2, b"new-secret", None).unwrap();
        new.key_version = 2;
        let got = decrypt(kr.key_for(new.key_version).unwrap(), &new, None).unwrap();
        assert_eq!(got, b"new-secret");

        // A version not in the keyring is a clear error, not a silent wrong-key.
        assert!(kr.key_for(3).is_err());
    }

    #[test]
    fn a_rotated_keyring_opens_old_and_new_ciphertexts() {
        let (k1, k2) = ([11u8; 32], [22u8; 32]);
        let before = Keyring::from_keys(1, &[(1, k1)]).unwrap();
        let after = Keyring::from_keys(2, &[(1, k1), (2, k2)]).unwrap();
        let aad = b"row-id";

        let old = before.seal(b"old", Some(aad)).unwrap();
        let new = after.seal(b"new", Some(aad)).unwrap();

        assert_eq!(new.key_version, 2);
        assert_eq!(after.open(&old, Some(aad)).unwrap(), b"old");
        assert_eq!(after.open(&new, Some(aad)).unwrap(), b"new");
    }

    #[test]
    fn a_raw_ciphertext_stamped_1_under_the_current_key_still_opens() {
        let (k1, k2) = ([11u8; 32], [22u8; 32]);
        let keyring = Keyring::from_keys(2, &[(1, k1), (2, k2)]).unwrap();
        // What the raw `encrypt` wrote after a rotation: the current key, labelled 1.
        let mislabelled = encrypt(&k2, b"written-after-rotation", Some(b"id")).unwrap();
        assert_eq!(mislabelled.key_version, 1);

        assert_eq!(
            keyring.open(&mislabelled, Some(b"id")).unwrap(),
            b"written-after-rotation"
        );
        let without_k1 = Keyring::from_keys(2, &[(2, k2)]).unwrap();
        assert_eq!(
            without_k1.open(&mislabelled, Some(b"id")).unwrap(),
            b"written-after-rotation"
        );
    }

    #[test]
    fn a_missing_version_or_a_wrong_aad_is_refused() {
        let (k1, k2) = ([11u8; 32], [22u8; 32]);
        let written = Keyring::from_keys(2, &[(2, k2)])
            .unwrap()
            .seal(b"x", Some(b"a"))
            .unwrap();
        let only_k1 = Keyring::from_keys(1, &[(1, k1)]).unwrap();

        assert!(
            only_k1.open(&written, Some(b"a")).is_err(),
            "version 2 is not in this keyring"
        );
        let keyring = Keyring::from_keys(2, &[(1, k1), (2, k2)]).unwrap();
        assert!(
            keyring.open(&written, Some(b"b")).is_err(),
            "bound to another row"
        );
        assert!(
            Keyring::from_keys(3, &[(1, k1)]).is_err(),
            "no key for the current version"
        );
    }

    #[test]
    fn a_raw_ciphertext_from_an_intermediate_key_opens_after_a_second_rotation() {
        let (k1, k2, k3) = ([11u8; 32], [22u8; 32], [33u8; 32]);
        let keyring = Keyring::from_keys(3, &[(1, k1), (2, k2), (3, k3)]).unwrap();
        // Written by the raw path while key 2 was current: key 2, labelled 1.
        let mislabelled = encrypt(&k2, b"written-under-key-2", Some(b"id")).unwrap();
        assert_eq!(mislabelled.key_version, 1);

        let (plaintext, recovered) = keyring.open_reporting(&mislabelled, Some(b"id")).unwrap();

        assert_eq!(plaintext, b"written-under-key-2");
        assert!(recovered, "reported, so the caller can rewrite it");
        let resealed = keyring.seal(&plaintext, Some(b"id")).unwrap();
        assert!(!keyring.open_reporting(&resealed, Some(b"id")).unwrap().1);
    }

    #[test]
    fn an_explicitly_versioned_ciphertext_opens_under_its_own_key_only() {
        let (k1, k2, k3) = ([11u8; 32], [22u8; 32], [33u8; 32]);
        let keyring = Keyring::from_keys(3, &[(1, k1), (2, k2), (3, k3)]).unwrap();
        let mut says_3_made_by_2 = encrypt(&k2, b"x", Some(b"id")).unwrap();
        says_3_made_by_2.key_version = 3;

        assert!(keyring.open(&says_3_made_by_2, Some(b"id")).is_err());
    }
}
