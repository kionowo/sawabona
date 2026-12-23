//! Signed catalog snapshot — building, signing, verifying.
//!
//! The on-the-wire format is deliberately small and stable:
//!
//! ```json
//! {
//!   "schema_version": 1,
//!   "product_slug": "acme-pro",
//!   "plans": [
//!     {"slug": "acme_pro_harmony", "tier": "harmony",
//!      "metadata": {...}, "is_active": true, "price_monthly": 9999, ...},
//!     ...
//!   ],
//!   "signed_at": "2026-05-07T14:30:00Z",
//!   "signature": "base64-encoded-ed25519-signature"
//! }
//! ```
//!
//! The signature covers a canonical JSON serialisation of the payload
//! *without* the ``signature`` field — see [`sign_snapshot`] /
//! [`verify_snapshot`] for the exact bytes hashed.

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey, SECRET_KEY_LENGTH};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use thiserror::Error;
use uuid::Uuid;

/// Canonical schema version of the *signed payload format itself*
/// (NOT the per-product plan metadata schema_version, which is
/// gateway-defined and lives inside ``PlanEntry::metadata``).
///
/// Bumping this version is a breaking change to every consumer's
/// signature-verification path.  Don't bump lightly.
pub const SIGNED_PAYLOAD_SCHEMA_VERSION: u32 = 1;

/// One plan row inside a snapshot — the public-facing projection of
/// :type:`crate::models::Plan` minus internal/audit columns.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PlanEntry {
    pub id: Uuid,
    pub product_id: Uuid,
    pub slug: String,
    pub tier: String,
    pub name: String,
    pub description: Option<String>,
    pub price_monthly: i64,
    pub price_annual: Option<i64>,
    pub max_devices: Option<i32>,
    pub max_api_calls: Option<i64>,
    pub is_active: bool,
    pub metadata: JsonValue,
}

/// Inner payload — these are the fields that get signed.  Serialised
/// once and the bytes are embedded verbatim into the signed envelope
/// (see [`SignedSnapshot::payload_b64`]) so cross-language verifiers
/// don't have to reproduce a canonical JSON encoding byte-for-byte.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CatalogSnapshot {
    pub schema_version: u32,
    pub product_slug: String,
    pub plans: Vec<PlanEntry>,
    pub signed_at: DateTime<Utc>,
}

/// Outer envelope returned by the snapshot endpoint.
///
/// The envelope is a JWS-flavoured detached payload: ``payload_b64``
/// is the base64-encoded UTF-8 JSON of the inner [`CatalogSnapshot`]
/// (the bytes that were signed), and ``signature`` is the base64
/// Ed25519 signature over those bytes.  Consumers verify by:
///
///   1. base64-decoding ``payload_b64`` → raw bytes
///   2. verifying ``signature`` over those bytes
///   3. JSON-parsing the bytes into a [`CatalogSnapshot`] for use
///
/// No cross-language canonical-JSON gymnastics required.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedSnapshot {
    /// Base64-encoded UTF-8 JSON of the [`CatalogSnapshot`] payload.
    pub payload_b64: String,
    /// Base64-encoded Ed25519 signature over the bytes that
    /// ``payload_b64`` decodes to.
    pub signature: String,
    /// Convenience field — the schema_version of the *inner* payload
    /// surfaced on the envelope so a consumer can refuse to verify
    /// before bothering with base64 + signature work when a remote
    /// upgrade is incompatible with the local code path.
    pub schema_version: u32,
}

/// Errors raised by snapshot construction / signing / verification.
#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("invalid Ed25519 signing key: {0}")]
    InvalidSigningKey(String),
    #[error("signing key must be exactly {expected} bytes, got {got}")]
    SigningKeyWrongLength { expected: usize, got: usize },
    #[error("invalid base64 encoding: {0}")]
    InvalidBase64(String),
    #[error("invalid Ed25519 public key: {0}")]
    InvalidPublicKey(String),
    #[error("invalid signature bytes: {0}")]
    InvalidSignatureBytes(String),
    #[error("signature verification failed: {0}")]
    VerificationFailed(String),
    #[error("canonical JSON serialization failed: {0}")]
    SerializationFailed(String),
    #[error("schema_version mismatch: got {got}, expected {expected}")]
    SchemaVersionMismatch { got: u32, expected: u32 },
}

/// Build an unsigned snapshot payload from raw plans (typically the
/// result of ``PlanRepository::get_by_product``).
///
/// ``signed_at`` is set to "now" — callers that need determinism
/// (tests) should override it on the returned struct before signing.
pub fn build_snapshot(product_slug: impl Into<String>, plans: Vec<PlanEntry>) -> CatalogSnapshot {
    CatalogSnapshot {
        schema_version: SIGNED_PAYLOAD_SCHEMA_VERSION,
        product_slug: product_slug.into(),
        plans,
        signed_at: Utc::now(),
    }
}

/// Sign arbitrary payload bytes with the catalog Ed25519 key.
///
/// Returns ``(payload_b64, signature_b64)`` so callers can wrap the
/// pair in their own envelope (e.g. the offline license-token endpoint
/// in ``handlers/licenses.rs``).  The catalog and offline-token
/// envelopes share the wire shape ``{schema_version, payload_b64,
/// signature}`` so consumers verify both with the same helper.
pub fn sign_payload_bytes(
    payload_bytes: &[u8],
    signing_key_seed: &[u8; SECRET_KEY_LENGTH],
) -> (String, String) {
    let key = SigningKey::from_bytes(signing_key_seed);
    let sig: Signature = key.sign(payload_bytes);
    (B64.encode(payload_bytes), B64.encode(sig.to_bytes()))
}

/// Sign a snapshot payload and return the [`SignedSnapshot`] envelope.
///
/// The envelope's ``payload_b64`` carries the *exact* JSON bytes that
/// were signed — consumers verify against those bytes directly, no
/// cross-language re-serialisation step.
///
/// ``signing_key_seed`` is a 32-byte Ed25519 seed (the secret half).
/// Use [`signing_key_from_b64`] to convert from a base64 config value.
pub fn sign_snapshot(
    snapshot: &CatalogSnapshot,
    signing_key_seed: &[u8; SECRET_KEY_LENGTH],
) -> Result<SignedSnapshot, SnapshotError> {
    let payload = serde_json::to_vec(snapshot)
        .map_err(|e| SnapshotError::SerializationFailed(e.to_string()))?;

    let key = SigningKey::from_bytes(signing_key_seed);
    let sig: Signature = key.sign(&payload);

    Ok(SignedSnapshot {
        schema_version: snapshot.schema_version,
        payload_b64: B64.encode(&payload),
        signature: B64.encode(sig.to_bytes()),
    })
}

/// Verify an envelope's signature and return the parsed inner payload.
///
/// Returns ``Ok(payload)`` when the signature is well-formed and
/// matches ``public_key`` over the bytes ``payload_b64`` decodes to;
/// otherwise a [`SnapshotError`] describing the failure.
pub fn verify_snapshot(
    envelope: &SignedSnapshot,
    public_key_bytes: &[u8],
) -> Result<CatalogSnapshot, SnapshotError> {
    if envelope.schema_version != SIGNED_PAYLOAD_SCHEMA_VERSION {
        return Err(SnapshotError::SchemaVersionMismatch {
            got: envelope.schema_version,
            expected: SIGNED_PAYLOAD_SCHEMA_VERSION,
        });
    }

    let pk_arr: [u8; 32] = public_key_bytes.try_into().map_err(|_| {
        SnapshotError::InvalidPublicKey(format!(
            "expected 32 bytes, got {}",
            public_key_bytes.len()
        ))
    })?;
    let vk = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| SnapshotError::InvalidPublicKey(e.to_string()))?;

    let sig_bytes = B64
        .decode(envelope.signature.as_bytes())
        .map_err(|e| SnapshotError::InvalidBase64(e.to_string()))?;
    let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
        SnapshotError::InvalidSignatureBytes(format!("expected 64 bytes, got {}", sig_bytes.len()))
    })?;
    let sig = Signature::from_bytes(&sig_arr);

    let payload_bytes = B64
        .decode(envelope.payload_b64.as_bytes())
        .map_err(|e| SnapshotError::InvalidBase64(e.to_string()))?;

    vk.verify(&payload_bytes, &sig)
        .map_err(|e| SnapshotError::VerificationFailed(e.to_string()))?;

    let payload: CatalogSnapshot = serde_json::from_slice(&payload_bytes)
        .map_err(|e| SnapshotError::SerializationFailed(e.to_string()))?;

    if payload.schema_version != envelope.schema_version {
        return Err(SnapshotError::SchemaVersionMismatch {
            got: payload.schema_version,
            expected: envelope.schema_version,
        });
    }

    Ok(payload)
}

/// Decode a base64 Ed25519 signing key seed (32 bytes secret half).
pub fn signing_key_from_b64(b64_seed: &str) -> Result<[u8; SECRET_KEY_LENGTH], SnapshotError> {
    let bytes = B64
        .decode(b64_seed.as_bytes())
        .map_err(|e| SnapshotError::InvalidBase64(e.to_string()))?;
    if bytes.len() != SECRET_KEY_LENGTH {
        return Err(SnapshotError::SigningKeyWrongLength {
            expected: SECRET_KEY_LENGTH,
            got: bytes.len(),
        });
    }
    let mut seed = [0u8; SECRET_KEY_LENGTH];
    seed.copy_from_slice(&bytes);
    Ok(seed)
}

/// Derive the matching base64 public key from a signing seed — handy
/// for ops/admin tooling that needs to expose the pubkey.
pub fn public_key_b64_from_seed(seed: &[u8; SECRET_KEY_LENGTH]) -> String {
    let key = SigningKey::from_bytes(seed);
    B64.encode(key.verifying_key().to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn dummy_plans() -> Vec<PlanEntry> {
        vec![PlanEntry {
            id: Uuid::nil(),
            product_id: Uuid::nil(),
            slug: "starter".to_string(),
            tier: "starter".to_string(),
            name: "Starter".to_string(),
            description: Some("entry".to_string()),
            price_monthly: 999,
            price_annual: None,
            max_devices: Some(3),
            max_api_calls: Some(1000),
            is_active: true,
            metadata: json!({"foo": "bar"}),
        }]
    }

    fn deterministic_seed() -> [u8; SECRET_KEY_LENGTH] {
        let mut seed = [0u8; SECRET_KEY_LENGTH];
        for (i, slot) in seed.iter_mut().enumerate() {
            *slot = (i as u8).wrapping_mul(7);
        }
        seed
    }

    #[test]
    fn sign_then_verify_roundtrip() {
        let seed = deterministic_seed();
        let snap = build_snapshot("widget", dummy_plans());
        let signed = sign_snapshot(&snap, &seed).expect("sign");
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let recovered = verify_snapshot(&signed, &pk).expect("verify");
        assert_eq!(recovered, snap);
    }

    #[test]
    fn tampering_with_payload_b64_breaks_signature() {
        let seed = deterministic_seed();
        let snap = build_snapshot("widget", dummy_plans());
        let mut signed = sign_snapshot(&snap, &seed).expect("sign");
        // Re-encode a tampered payload (different price) under the
        // same envelope ; signature no longer matches.
        let mut tampered = snap.clone();
        tampered.plans[0].price_monthly = 1;
        let bad = serde_json::to_vec(&tampered).expect("serde");
        signed.payload_b64 = B64.encode(&bad);
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let err = verify_snapshot(&signed, &pk).expect_err("must fail");
        assert!(matches!(err, SnapshotError::VerificationFailed(_)));
    }

    #[test]
    fn wrong_pubkey_fails_verification() {
        let seed_a = deterministic_seed();
        let mut seed_b = deterministic_seed();
        seed_b[0] ^= 1;
        let snap = build_snapshot("widget", dummy_plans());
        let signed = sign_snapshot(&snap, &seed_a).expect("sign");
        let pk_b = SigningKey::from_bytes(&seed_b).verifying_key().to_bytes();
        let err = verify_snapshot(&signed, &pk_b).expect_err("must fail");
        assert!(matches!(err, SnapshotError::VerificationFailed(_)));
    }

    #[test]
    fn envelope_schema_version_mismatch_is_caught() {
        let seed = deterministic_seed();
        let snap = build_snapshot("widget", dummy_plans());
        let mut signed = sign_snapshot(&snap, &seed).expect("sign");
        // Forge an envelope claiming a future schema_version — verify
        // must reject before even attempting the signature check.
        signed.schema_version = SIGNED_PAYLOAD_SCHEMA_VERSION + 1;
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let err = verify_snapshot(&signed, &pk).expect_err("must fail");
        assert!(matches!(err, SnapshotError::SchemaVersionMismatch { .. }));
    }

    #[test]
    fn inner_payload_schema_version_mismatch_is_caught() {
        // Adversary swaps payload_b64 with bytes encoding a different
        // schema_version, but keeps the envelope schema_version aligned
        // with what they signed.  The post-verification consistency
        // check refuses this.
        let seed_a = deterministic_seed();
        let bad_inner = CatalogSnapshot {
            schema_version: SIGNED_PAYLOAD_SCHEMA_VERSION + 1,
            product_slug: "widget".to_string(),
            plans: dummy_plans(),
            signed_at: Utc::now(),
        };
        let bytes = serde_json::to_vec(&bad_inner).unwrap();
        let key = SigningKey::from_bytes(&seed_a);
        let sig: Signature = key.sign(&bytes);
        let envelope = SignedSnapshot {
            payload_b64: B64.encode(&bytes),
            signature: B64.encode(sig.to_bytes()),
            schema_version: SIGNED_PAYLOAD_SCHEMA_VERSION,
        };
        let pk = key.verifying_key().to_bytes();
        let err = verify_snapshot(&envelope, &pk).expect_err("must fail");
        assert!(matches!(err, SnapshotError::SchemaVersionMismatch { .. }));
    }

    #[test]
    fn signing_key_b64_roundtrip() {
        let seed = deterministic_seed();
        let b64 = B64.encode(seed);
        let decoded = signing_key_from_b64(&b64).expect("decode");
        assert_eq!(decoded, seed);
    }

    #[test]
    fn public_key_b64_derivation() {
        let seed = deterministic_seed();
        let pk = public_key_b64_from_seed(&seed);
        let decoded = B64.decode(pk.as_bytes()).expect("base64");
        assert_eq!(decoded.len(), 32);
    }

    /// The SDKs' offline-token verifiers are checked against
    /// `docs/security/offline_token_kat.json`. This keeps that file the
    /// engine's: each envelope in it must be exactly what `sign_payload_bytes`
    /// signs over its payload, with the seed the file names. The two envelopes
    /// altered after signing, to be refused for it, are the exceptions.
    #[test]
    fn offline_token_kat_is_what_the_engine_signs() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../docs/security/offline_token_kat.json"
        );
        let kat: JsonValue =
            serde_json::from_str(&std::fs::read_to_string(path).expect("read the KAT"))
                .expect("KAT is JSON");
        let seed: [u8; SECRET_KEY_LENGTH] = std::array::from_fn(|i| ((i * 7 + 11) % 256) as u8);
        assert_eq!(
            kat["pubkey_b64"].as_str(),
            Some(public_key_b64_from_seed(&seed).as_str())
        );

        let mut signed = 0;
        for group in ["accepted", "refused"] {
            for case in kat[group].as_array().expect("cases") {
                let envelope = &case["envelope"];
                let (Some(payload_b64), Some(signature)) = (
                    envelope["payload_b64"].as_str(),
                    envelope["signature"].as_str(),
                ) else {
                    continue;
                };
                if case["name"] == "tampered_payload" || case["name"] == "non_canonical_base64" {
                    continue;
                }
                let bytes = B64.decode(payload_b64).expect("payload base64");
                let (_, expected) = sign_payload_bytes(&bytes, &seed);
                assert_eq!(
                    signature, expected,
                    "{} is not what the engine signs",
                    case["name"]
                );
                signed += 1;
            }
        }
        assert!(signed >= 10, "the KAT holds almost no signed envelope");
    }
}
