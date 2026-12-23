//! Signed entitlement envelope — client-verifiable license entitlements.
//!
//! Generalises the catalog-snapshot / offline-license-token Ed25519
//! mechanism into the single artifact returned online by
//! ``POST /api/v1/licenses/validate`` and cached offline by SDK clients.
//! See ``docs/security/ENTITLEMENT-SIGNING-ED25519.md`` (RFC) for the
//! threat model and rationale.
//!
//! ## Why this exists
//!
//! The validation response also carries an HS256 JWT (``token``), which is
//! *symmetric*: only the server (and gateways sharing the secret) can verify
//! it. An end-user SDK client has no secret and must never ship one, so it
//! cannot cryptographically verify the JWT at all — online it trusts the
//! server over TLS, and the offline cache is sealed only with a
//! locally-reconstructable HMAC. The signed entitlement closes both gaps:
//! it is verifiable by anyone holding the **public** key, so the SDK can
//! check it itself, online and on cache load.
//!
//! ## Wire format
//!
//! Same small, stable envelope family as the catalog snapshot
//! (``{schema_version, payload_b64, signature}``) plus a ``kid`` for key
//! rotation. Every SDK verifies it with the same detached-payload pattern:
//!
//!   1. base64-decode ``payload_b64`` → raw bytes
//!   2. select the pinned public key matching the envelope ``kid``
//!   3. verify ``signature`` over those bytes with that key
//!   4. JSON-parse the bytes into [`EntitlementClaims`] for use
//!   5. confirm the *signed* ``kid``/``schema_version`` match the envelope
//!
//! There is deliberately **no ``alg`` field**: the algorithm is fixed
//! Ed25519 by construction, which removes the JWT algorithm-confusion
//! attack surface (a public-key holder coercing an ``HS256`` verify, or
//! ``alg: none``).

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::catalog::snapshot::{sign_payload_bytes, SnapshotError};
use crate::models::Entitlements;

/// How far an entitlement's `nbf` sits before its `iat`.
///
/// A verifier refuses an envelope whose `nbf` is still in its future, and a
/// customer's clock is never exactly the engine's. `nbf: iat` refused every
/// validation on a machine one second behind the production engine
/// (2026-10-03): the envelope was born one second "in the future" and the SDK
/// rejected it as not yet valid. Five minutes is the customary tolerance for a
/// signed token; `exp` is unchanged, so the window does not grow forward.
pub const CLOCK_SKEW_SECS: i64 = 300;

/// Schema version of the signed *entitlement* payload format itself.
///
/// Bumping this is a breaking change to every SDK's verification path —
/// don't bump lightly. Mirrored on the envelope so a verifier can refuse
/// an incompatible remote upgrade before doing base64 + signature work.
pub const ENTITLEMENT_SCHEMA_VERSION: u32 = 1;

/// Stable discriminator embedded in the signed payload so a verifier can't
/// be tricked into accepting a differently-purposed envelope (catalog
/// snapshot, offline token) as an entitlement.
pub const ENTITLEMENT_TOKEN_TYPE: &str = "entitlement_v1";

/// Default key id advertised when the operator hasn't pinned one. SDKs
/// pin an array of `{kid -> public key}` so rotation is: ship a new kid
/// in clients → wait for adoption → switch the signer's kid.
pub const DEFAULT_SIGNING_KEY_ID: &str = "ed25519-catalog-1";

/// Domain separator for [`license_key_digest`].
///
/// A separator, and not a bare `sha256(key)`, so the value an SDK compares is
/// not the same string as the `key_hash` column the engine stores: the digest
/// travels inside an artifact the licence holder keeps on disk, and it must not
/// double as the stored credential hash.
pub const LICENSE_KEY_BINDING_DOMAIN: &str = "sawabona-entitlement-key-binding:v1:";

/// The digest that binds a signed entitlement to the licence key presented.
///
/// **Why this exists.** Every other identity claim in the envelope names
/// something the holder can also read off somebody else's envelope. The
/// `license_id` an SDK compared a cached envelope against came out of the cache
/// file beside it, and that file is written locally — so an envelope lifted from
/// another licence's cache, copied together with the `license_id` line, verified
/// perfectly and was served. This digest cannot be copied usefully: it is
/// derived from the key the client is configured with, so a transplanted
/// envelope names a key the client does not hold.
///
/// Every SDK computes the same string: lowercase hex SHA-256 over
/// [`LICENSE_KEY_BINDING_DOMAIN`] concatenated with the licence key.
pub fn license_key_digest(license_key: &str) -> String {
    crate::crypto::sha256_hex(format!("{LICENSE_KEY_BINDING_DOMAIN}{license_key}").as_bytes())
}

/// The signed claims. Serialised once; the exact bytes are embedded
/// verbatim into the envelope's ``payload_b64`` so cross-language verifiers
/// never have to reproduce a canonical JSON encoding byte-for-byte.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct EntitlementClaims {
    /// Envelope/payload schema version (NOT an algorithm selector).
    pub schema_version: u32,
    /// Fixed discriminator: [`ENTITLEMENT_TOKEN_TYPE`].
    pub token_type: String,
    /// Key id used to sign — mirrored on the envelope for key selection,
    /// but the authoritative copy is here inside the signed bytes.
    pub kid: String,
    /// The license this entitlement asserts.
    pub license_id: String,
    /// Tenant scope.
    pub tenant_id: String,
    /// Product slug the license belongs to.
    pub product_slug: String,
    /// The plan's SLUG — its product-specific identity (`acme_harmony`, ...).
    /// NOT the tier: read [`Self::tier`] for the level. Every product's plan at
    /// a given rank shares one tier, so the level alone cannot identify a plan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    /// The plan's commercial LEVEL (`tier0`..`tier3`), read from the plan row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// Human-facing plan name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_name: Option<String>,
    /// The feature flags the plan grants — what an SDK's `has_feature`
    /// checks. Same list as `entitlements.features` and the JWT `features`.
    pub features: Vec<String>,
    /// Canonical feature flags + projected limits.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entitlements: Option<Entitlements>,
    /// Binds the artifact to one machine (anti-copy). The challenge's
    /// bound device hash when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_hash: Option<String>,
    /// Binds an online response to the proof exchange that produced it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_nonce: Option<String>,
    /// Binds the artifact to the licence KEY presented, not merely to the
    /// licence row's id. See [`license_key_digest`]. `None` only on envelopes
    /// signed before the field existed; SDKs refuse such an envelope offline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license_key_digest: Option<String>,
    /// The product demands the geometric second factor from the holder's own
    /// device. Signed so that a gateway admitting a key on a lookup reads the
    /// policy from the engine and not from an unsigned body. Absent means
    /// `false`, which is what every validation envelope says: a validation
    /// already carried the proof.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_gpv: bool,
    /// Unique id (anti-replay correlation).
    pub jti: String,
    /// Issued-at (unix seconds).
    pub iat: i64,
    /// Not-before (unix seconds).
    pub nbf: i64,
    /// Expiry (unix seconds) — short, forces periodic re-validation so
    /// revocation propagates within `exp` + the offline grace window.
    pub exp: i64,
}

/// Outer envelope returned alongside the validation response and cached
/// offline. Same shape family as [`crate::catalog::SignedSnapshot`], with
/// ``kid`` added so a client with several pinned keys selects the right one.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignedEntitlement {
    /// Schema version of the inner payload, surfaced for early rejection.
    pub schema_version: u32,
    /// Key id — selects which pinned public key verifies this envelope.
    pub kid: String,
    /// Base64-encoded UTF-8 JSON of the [`EntitlementClaims`] payload.
    pub payload_b64: String,
    /// Base64 Ed25519 signature over the bytes ``payload_b64`` decodes to.
    pub signature: String,
}

/// Build the claims for a validation entitlement.
///
/// ``issued_at`` is taken as an argument (not `Utc::now()`) so callers can
/// keep the entitlement's `iat`/`exp` in lockstep with the JWT they issue
/// in the same request, and so tests stay deterministic.
///
/// ``not_after`` bounds ``exp``: the entitlement expires at the earlier of
/// ``issued_at + ttl_hours`` and ``not_after``. Pass the licence's own
/// ``expires_at``, so a licence ending in an hour is never granted a day.
#[allow(clippy::too_many_arguments)]
pub fn build_entitlement_claims(
    kid: impl Into<String>,
    license_id: impl Into<String>,
    tenant_id: impl Into<String>,
    product_slug: impl Into<String>,
    plan: Option<String>,
    tier: Option<String>,
    plan_name: Option<String>,
    features: Vec<String>,
    entitlements: Option<Entitlements>,
    device_hash: Option<String>,
    challenge_nonce: Option<String>,
    license_key_digest: Option<String>,
    jti: impl Into<String>,
    issued_at: DateTime<Utc>,
    ttl_hours: i64,
    not_after: Option<DateTime<Utc>>,
) -> EntitlementClaims {
    let iat = issued_at.timestamp();
    let window_end = issued_at + Duration::hours(ttl_hours);
    let expires = match not_after {
        Some(bound) if bound < window_end => bound,
        _ => window_end,
    };
    EntitlementClaims {
        schema_version: ENTITLEMENT_SCHEMA_VERSION,
        token_type: ENTITLEMENT_TOKEN_TYPE.to_string(),
        kid: kid.into(),
        license_id: license_id.into(),
        tenant_id: tenant_id.into(),
        product_slug: product_slug.into(),
        plan,
        tier,
        plan_name,
        features,
        entitlements,
        device_hash,
        challenge_nonce,
        license_key_digest,
        require_gpv: false,
        jti: jti.into(),
        iat,
        nbf: iat - CLOCK_SKEW_SECS,
        exp: expires.timestamp(),
    }
}

/// Sign entitlement claims and return the [`SignedEntitlement`] envelope.
///
/// The envelope's ``payload_b64`` carries the exact JSON bytes that were
/// signed — verifiers check those bytes directly, no re-serialisation.
/// Reuses [`sign_payload_bytes`] so there is one canonicaliser in the
/// codebase, not two (catalog snapshot, offline token and entitlement all
/// share it).
pub fn sign_entitlement(
    claims: &EntitlementClaims,
    signing_key_seed: &[u8; ed25519_dalek::SECRET_KEY_LENGTH],
) -> Result<SignedEntitlement, SnapshotError> {
    let payload_bytes = serde_json::to_vec(claims)
        .map_err(|e| SnapshotError::SerializationFailed(e.to_string()))?;
    let (payload_b64, signature) = sign_payload_bytes(&payload_bytes, signing_key_seed);
    Ok(SignedEntitlement {
        schema_version: claims.schema_version,
        kid: claims.kid.clone(),
        payload_b64,
        signature,
    })
}

/// Verify a signed-entitlement envelope against a public key and return the
/// parsed claims.
///
/// This is the reference verifier — every SDK mirrors this exact sequence.
/// A failure at *any* step is an authoritative denial; callers MUST NOT
/// fall back to an unsigned body or a cached value on error.
///
/// Note: this proves **authenticity, not currency** — `nbf`/`exp` and
/// `device_hash` enforcement are the caller's responsibility (see
/// [`EntitlementClaims::check_temporal`]); a signed-but-revoked entitlement
/// is still validly signed until it expires.
pub fn verify_entitlement(
    envelope: &SignedEntitlement,
    public_key_bytes: &[u8],
) -> Result<EntitlementClaims, SnapshotError> {
    // Cheap envelope-level reject before any crypto work.
    if envelope.schema_version != ENTITLEMENT_SCHEMA_VERSION {
        return Err(SnapshotError::SchemaVersionMismatch {
            got: envelope.schema_version,
            expected: ENTITLEMENT_SCHEMA_VERSION,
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

    let claims: EntitlementClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| SnapshotError::SerializationFailed(e.to_string()))?;

    // The signed copies are authoritative; reject if an adversary swapped
    // the envelope's routing fields away from what was actually signed.
    if claims.schema_version != envelope.schema_version {
        return Err(SnapshotError::SchemaVersionMismatch {
            got: claims.schema_version,
            expected: envelope.schema_version,
        });
    }
    if claims.kid != envelope.kid {
        return Err(SnapshotError::VerificationFailed(
            "kid mismatch between envelope and signed payload".to_string(),
        ));
    }
    if claims.token_type != ENTITLEMENT_TOKEN_TYPE {
        return Err(SnapshotError::VerificationFailed(format!(
            "unexpected token_type: {}",
            claims.token_type
        )));
    }

    Ok(claims)
}

impl EntitlementClaims {
    /// Enforce temporal validity at `now` (unix seconds). Returns an error
    /// when the entitlement is not yet valid (`nbf`) or has expired (`exp`).
    /// SDKs MUST reject an expired entitlement even within an offline grace
    /// window — the grace window replays a cached token, and `exp` is what
    /// bounds that replay.
    pub fn check_temporal(&self, now: i64) -> Result<(), SnapshotError> {
        if now < self.nbf {
            return Err(SnapshotError::VerificationFailed(format!(
                "entitlement not yet valid (nbf={}, now={})",
                self.nbf, now
            )));
        }
        if now >= self.exp {
            return Err(SnapshotError::VerificationFailed(format!(
                "entitlement expired (exp={}, now={})",
                self.exp, now
            )));
        }
        Ok(())
    }
}

// ───────────────────────── Package entitlement ───────────────────────────────
//
// A short-lived, proof-backed grant that authorizes access to a licensed
// *package* (e.g. a private PyPI distribution). Distinct purpose from the
// validation [`SignedEntitlement`] above — a package repository worker (or the
// SaaS `lookup_package_access`) mints one ONLY after a completed
// challenge/proof exchange and validates it before serving a download. Shares
// the same Ed25519 signer + envelope shape ([`SignedEntitlement`]) so there is
// one canonicaliser; the distinct `token_type` discriminator prevents a
// validation entitlement from being replayed as a package grant (and vice
// versa).

/// Stable discriminator for a package entitlement, so a verifier can't be
/// tricked into accepting a validation entitlement / catalog snapshot / offline
/// token as a package grant.
pub const PACKAGE_ENTITLEMENT_TOKEN_TYPE: &str = "package_entitlement_v1";

/// Default lifetime of a minted package entitlement, in seconds. Short by
/// design: the grant is re-minted per proof exchange, so revocation propagates
/// within `exp`. Overridable by the caller.
pub const PACKAGE_ENTITLEMENT_DEFAULT_TTL_SECS: i64 = 600;

/// The signed claims of a package entitlement. Serialised once; the exact bytes
/// are embedded verbatim into the envelope's `payload_b64`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PackageEntitlementClaims {
    /// Envelope/payload schema version (NOT an algorithm selector).
    pub schema_version: u32,
    /// Fixed discriminator: [`PACKAGE_ENTITLEMENT_TOKEN_TYPE`].
    pub token_type: String,
    /// Key id used to sign — mirrored on the envelope for key selection.
    pub kid: String,
    /// The license this entitlement is backed by.
    pub license_id: String,
    /// SHA-256 hex of the license key — the license fingerprint the verifier
    /// can cross-check without ever holding the plaintext.
    pub license_key_hash: String,
    /// Tenant scope.
    pub tenant_id: String,
    /// Product slug the license belongs to.
    pub product_slug: String,
    /// Package scope: `Some(name)` restricts the grant to one package;
    /// `None` = product-wide (any package the product ships).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package_scope: Option<String>,
    /// Binds the grant to the single-use proof exchange that produced it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge_nonce: Option<String>,
    /// Unique id (anti-replay correlation).
    pub jti: String,
    /// Issued-at (unix seconds).
    pub iat: i64,
    /// Not-before (unix seconds).
    pub nbf: i64,
    /// Expiry (unix seconds) — short; see [`PACKAGE_ENTITLEMENT_DEFAULT_TTL_SECS`].
    pub exp: i64,
}

/// Build the claims for a package entitlement. `issued_at` is an argument (not
/// `Utc::now()`) so tests stay deterministic and callers can align it with the
/// proof exchange.
#[allow(clippy::too_many_arguments)]
pub fn build_package_entitlement_claims(
    kid: impl Into<String>,
    license_id: impl Into<String>,
    license_key_hash: impl Into<String>,
    tenant_id: impl Into<String>,
    product_slug: impl Into<String>,
    package_scope: Option<String>,
    challenge_nonce: Option<String>,
    jti: impl Into<String>,
    issued_at: DateTime<Utc>,
    ttl_secs: i64,
) -> PackageEntitlementClaims {
    let iat = issued_at.timestamp();
    PackageEntitlementClaims {
        schema_version: ENTITLEMENT_SCHEMA_VERSION,
        token_type: PACKAGE_ENTITLEMENT_TOKEN_TYPE.to_string(),
        kid: kid.into(),
        license_id: license_id.into(),
        license_key_hash: license_key_hash.into(),
        tenant_id: tenant_id.into(),
        product_slug: product_slug.into(),
        package_scope,
        challenge_nonce,
        jti: jti.into(),
        iat,
        nbf: iat - CLOCK_SKEW_SECS,
        exp: (issued_at + Duration::seconds(ttl_secs)).timestamp(),
    }
}

/// Sign package-entitlement claims into a [`SignedEntitlement`] envelope,
/// reusing the shared [`sign_payload_bytes`] canonicaliser.
pub fn sign_package_entitlement(
    claims: &PackageEntitlementClaims,
    signing_key_seed: &[u8; ed25519_dalek::SECRET_KEY_LENGTH],
) -> Result<SignedEntitlement, SnapshotError> {
    let payload_bytes = serde_json::to_vec(claims)
        .map_err(|e| SnapshotError::SerializationFailed(e.to_string()))?;
    let (payload_b64, signature) = sign_payload_bytes(&payload_bytes, signing_key_seed);
    Ok(SignedEntitlement {
        schema_version: claims.schema_version,
        kid: claims.kid.clone(),
        payload_b64,
        signature,
    })
}

/// Verify a package-entitlement envelope against a public key and return the
/// parsed claims. Mirrors [`verify_entitlement`] but additionally pins the
/// `token_type` to [`PACKAGE_ENTITLEMENT_TOKEN_TYPE`], so a validation
/// entitlement (or any other envelope) cannot be replayed as a package grant.
///
/// Proves authenticity, not currency — the caller enforces `nbf`/`exp` via
/// [`PackageEntitlementClaims::check_temporal`].
pub fn verify_package_entitlement(
    envelope: &SignedEntitlement,
    public_key_bytes: &[u8],
) -> Result<PackageEntitlementClaims, SnapshotError> {
    if envelope.schema_version != ENTITLEMENT_SCHEMA_VERSION {
        return Err(SnapshotError::SchemaVersionMismatch {
            got: envelope.schema_version,
            expected: ENTITLEMENT_SCHEMA_VERSION,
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

    let claims: PackageEntitlementClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| SnapshotError::SerializationFailed(e.to_string()))?;

    if claims.schema_version != envelope.schema_version {
        return Err(SnapshotError::SchemaVersionMismatch {
            got: claims.schema_version,
            expected: envelope.schema_version,
        });
    }
    if claims.kid != envelope.kid {
        return Err(SnapshotError::VerificationFailed(
            "kid mismatch between envelope and signed payload".to_string(),
        ));
    }
    if claims.token_type != PACKAGE_ENTITLEMENT_TOKEN_TYPE {
        return Err(SnapshotError::VerificationFailed(format!(
            "unexpected token_type: {}",
            claims.token_type
        )));
    }

    Ok(claims)
}

impl PackageEntitlementClaims {
    /// Enforce temporal validity at `now` (unix seconds). Same contract as
    /// [`EntitlementClaims::check_temporal`].
    pub fn check_temporal(&self, now: i64) -> Result<(), SnapshotError> {
        if now < self.nbf {
            return Err(SnapshotError::VerificationFailed(format!(
                "package entitlement not yet valid (nbf={}, now={})",
                self.nbf, now
            )));
        }
        if now >= self.exp {
            return Err(SnapshotError::VerificationFailed(format!(
                "package entitlement expired (exp={}, now={})",
                self.exp, now
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::snapshot::{public_key_b64_from_seed, signing_key_from_b64};
    use ed25519_dalek::{Signer, SigningKey};

    fn deterministic_seed() -> [u8; ed25519_dalek::SECRET_KEY_LENGTH] {
        let mut seed = [0u8; ed25519_dalek::SECRET_KEY_LENGTH];
        for (i, slot) in seed.iter_mut().enumerate() {
            *slot = (i as u8).wrapping_mul(13).wrapping_add(3);
        }
        seed
    }

    fn sample_claims() -> EntitlementClaims {
        let issued = DateTime::parse_from_rfc3339("2026-06-12T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        build_entitlement_claims(
            DEFAULT_SIGNING_KEY_ID,
            "11111111-1111-1111-1111-111111111111",
            "tenant-abc",
            "widget",
            Some("widget_harmony".to_string()),
            Some("tier2".to_string()),
            Some("Harmony".to_string()),
            vec!["harmony".to_string()],
            None,
            Some("device-hash-xyz".to_string()),
            Some("challenge-123".to_string()),
            Some(license_key_digest("SAWA-TEST-KEY")),
            "jti-0001",
            issued,
            48,
            None,
        )
    }

    #[test]
    fn the_gpv_policy_is_signed_only_when_it_demands_a_proof() {
        let mut claims = sample_claims();
        let plain = serde_json::to_value(&claims).unwrap();
        assert!(
            plain.get("require_gpv").is_none(),
            "false is left out: {plain}"
        );

        claims.require_gpv = true;
        let signed = sign_entitlement(&claims, &deterministic_seed()).unwrap();
        let payload = B64.decode(&signed.payload_b64).unwrap();
        let back: EntitlementClaims = serde_json::from_slice(&payload).unwrap();
        assert!(back.require_gpv);
    }

    #[test]
    fn an_entitlement_never_outlives_the_licence() {
        let issued = DateTime::parse_from_rfc3339("2026-06-12T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let build = |not_after| {
            build_entitlement_claims(
                DEFAULT_SIGNING_KEY_ID,
                "11111111-1111-1111-1111-111111111111",
                "tenant-abc",
                "widget",
                None,
                None,
                None,
                vec![],
                None,
                None,
                None,
                None,
                "jti-0002",
                issued,
                24,
                not_after,
            )
        };
        // A licence ending in ten minutes: the entitlement ends with it.
        let soon = issued + Duration::minutes(10);
        let claims = build(Some(soon));
        assert_eq!(claims.exp, soon.timestamp());
        assert_eq!(claims.nbf, claims.iat - CLOCK_SKEW_SECS, "nbf unchanged");
        // A licence ending next year: the usual day.
        let claims = build(Some(issued + Duration::days(365)));
        assert_eq!(claims.exp, claims.iat + 24 * 3600);
        // No bound: the usual day.
        assert_eq!(build(None).exp, claims.iat + 24 * 3600);
    }

    #[test]
    fn a_client_clock_behind_the_engine_still_accepts_a_fresh_entitlement() {
        // Production, 2026-10-03: a machine one second behind the engine
        // refused every validation as "not yet valid".
        let claims = sample_claims();
        claims
            .check_temporal(claims.iat - 1)
            .expect("one second behind");
        claims
            .check_temporal(claims.iat - 240)
            .expect("four minutes behind");
        assert!(claims
            .check_temporal(claims.iat - CLOCK_SKEW_SECS - 1)
            .is_err());
        assert_eq!(claims.exp, claims.iat + 48 * 3600, "exp does not move");
    }

    #[test]
    fn sign_then_verify_roundtrip() {
        let seed = deterministic_seed();
        let claims = sample_claims();
        let envelope = sign_entitlement(&claims, &seed).expect("sign");
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let recovered = verify_entitlement(&envelope, &pk).expect("verify");
        assert_eq!(recovered, claims);
        assert_eq!(envelope.kid, DEFAULT_SIGNING_KEY_ID);
    }

    #[test]
    fn tampering_with_payload_breaks_signature() {
        let seed = deterministic_seed();
        let claims = sample_claims();
        let mut envelope = sign_entitlement(&claims, &seed).expect("sign");
        // Forge an elevated plan under the same envelope.
        let mut tampered = claims.clone();
        tampered.plan = Some("sovereignty".to_string());
        tampered.features = vec!["sovereignty".to_string()];
        envelope.payload_b64 = B64.encode(serde_json::to_vec(&tampered).unwrap());
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let err = verify_entitlement(&envelope, &pk).expect_err("must fail");
        assert!(matches!(err, SnapshotError::VerificationFailed(_)));
    }

    #[test]
    fn wrong_pubkey_fails_verification() {
        let seed_a = deterministic_seed();
        let mut seed_b = deterministic_seed();
        seed_b[0] ^= 0xFF;
        let envelope = sign_entitlement(&sample_claims(), &seed_a).expect("sign");
        let pk_b = SigningKey::from_bytes(&seed_b).verifying_key().to_bytes();
        let err = verify_entitlement(&envelope, &pk_b).expect_err("must fail");
        assert!(matches!(err, SnapshotError::VerificationFailed(_)));
    }

    #[test]
    fn envelope_kid_swap_is_rejected() {
        // Adversary keeps a valid signature but relabels the envelope kid to
        // point a victim at a different pinned key. The signed kid wins.
        let seed = deterministic_seed();
        let mut envelope = sign_entitlement(&sample_claims(), &seed).expect("sign");
        envelope.kid = "ed25519-attacker".to_string();
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let err = verify_entitlement(&envelope, &pk).expect_err("must fail");
        // Signature is over the original kid bytes, so verify fails first.
        assert!(matches!(err, SnapshotError::VerificationFailed(_)));
    }

    #[test]
    fn inner_kid_swap_with_resign_is_rejected() {
        // Adversary owns key B, re-signs claims whose *inner* kid still
        // claims key A's id, hoping a victim pins A and selects it by the
        // (honest) inner kid. Envelope kid is B; the inner/envelope kid
        // consistency check refuses it even though the B-signature verifies.
        let seed_b = {
            let mut s = deterministic_seed();
            s[1] ^= 0xAA;
            s
        };
        let mut claims = sample_claims();
        claims.kid = "ed25519-catalog-1".to_string(); // pretends to be A
        let bytes = serde_json::to_vec(&claims).unwrap();
        let key_b = SigningKey::from_bytes(&seed_b);
        let sig = key_b.sign(&bytes);
        let envelope = SignedEntitlement {
            schema_version: ENTITLEMENT_SCHEMA_VERSION,
            kid: "ed25519-catalog-B".to_string(),
            payload_b64: B64.encode(&bytes),
            signature: B64.encode(sig.to_bytes()),
        };
        let pk_b = key_b.verifying_key().to_bytes();
        let err = verify_entitlement(&envelope, &pk_b).expect_err("must fail");
        assert!(matches!(err, SnapshotError::VerificationFailed(_)));
    }

    #[test]
    fn schema_version_mismatch_is_caught() {
        let seed = deterministic_seed();
        let mut envelope = sign_entitlement(&sample_claims(), &seed).expect("sign");
        envelope.schema_version = ENTITLEMENT_SCHEMA_VERSION + 1;
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let err = verify_entitlement(&envelope, &pk).expect_err("must fail");
        assert!(matches!(err, SnapshotError::SchemaVersionMismatch { .. }));
    }

    #[test]
    fn temporal_window_enforced() {
        let claims = sample_claims(); // iat=2026-06-12T10:00Z, exp=+48h
        let nbf = claims.nbf;
        let exp = claims.exp;
        assert!(claims.check_temporal(nbf).is_ok());
        assert!(claims.check_temporal(nbf + 3600).is_ok());
        assert!(claims.check_temporal(nbf - 1).is_err()); // not yet valid
        assert!(claims.check_temporal(exp).is_err()); // expired (>=)
        assert!(claims.check_temporal(exp + 1).is_err());
    }

    fn sample_package_claims() -> PackageEntitlementClaims {
        let issued = DateTime::parse_from_rfc3339("2026-06-12T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        build_package_entitlement_claims(
            DEFAULT_SIGNING_KEY_ID,
            "22222222-2222-2222-2222-222222222222",
            "abc123hash",
            "tenant-abc",
            "widget",
            Some("widget-core".to_string()),
            Some("chal-xyz".to_string()),
            "pkg-jti-1",
            issued,
            PACKAGE_ENTITLEMENT_DEFAULT_TTL_SECS,
        )
    }

    #[test]
    fn package_sign_then_verify_roundtrip() {
        let seed = deterministic_seed();
        let claims = sample_package_claims();
        // Short-lived by construction.
        assert_eq!(
            claims.exp - claims.iat,
            PACKAGE_ENTITLEMENT_DEFAULT_TTL_SECS
        );
        let envelope = sign_package_entitlement(&claims, &seed).expect("sign");
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let recovered = verify_package_entitlement(&envelope, &pk).expect("verify");
        assert_eq!(recovered, claims);
    }

    #[test]
    fn package_verify_rejects_a_validation_entitlement() {
        // A validation entitlement (token_type=entitlement_v1) must NOT verify
        // as a package grant even though it's signed by the same key. It's
        // rejected either at payload deserialization (its shape lacks the
        // package fields) or by the token_type guard — either way, not Ok.
        let seed = deterministic_seed();
        let envelope = sign_entitlement(&sample_claims(), &seed).expect("sign");
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        assert!(verify_package_entitlement(&envelope, &pk).is_err());
    }

    #[test]
    fn package_verify_rejects_wrong_token_type() {
        // Directly exercise the token_type discriminator: a well-formed package
        // payload whose token_type was swapped must be rejected.
        let seed = deterministic_seed();
        let mut claims = sample_package_claims();
        claims.token_type = ENTITLEMENT_TOKEN_TYPE.to_string(); // wrong discriminator
        let envelope = sign_package_entitlement(&claims, &seed).expect("sign");
        let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let err = verify_package_entitlement(&envelope, &pk).expect_err("must reject");
        assert!(matches!(err, SnapshotError::VerificationFailed(_)));
    }

    #[test]
    fn package_temporal_window_enforced() {
        let claims = sample_package_claims();
        assert!(claims.check_temporal(claims.nbf).is_ok());
        assert!(claims.check_temporal(claims.nbf - 1).is_err());
        assert!(claims.check_temporal(claims.exp).is_err());
    }

    #[test]
    fn public_key_pins_match_the_signer() {
        // The base64 pubkey an SDK would pin, derived from the seed, verifies.
        let seed = deterministic_seed();
        let b64_seed = B64.encode(seed);
        let decoded_seed = signing_key_from_b64(&b64_seed).expect("seed");
        let pk_b64 = public_key_b64_from_seed(&decoded_seed);
        let pk = B64.decode(pk_b64.as_bytes()).expect("pk b64");
        let envelope = sign_entitlement(&sample_claims(), &decoded_seed).expect("sign");
        verify_entitlement(&envelope, &pk).expect("verify with pinned pubkey");
    }
}
