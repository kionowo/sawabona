//! Whose key signs an ISV's entitlements.
//!
//! Every signed entitlement this engine emits is signed under one key — ours.
//! An ISV's SDK therefore pins our public key, and the identity behind the
//! evidence their customers verify is the platform's, not theirs. For most
//! that is fine. For one selling into a regulated market it is the objection:
//! *if you sign for me, you can sign as me.*
//!
//! A tenant that registers a key here has its entitlements signed under that
//! key, with that key's `kid` in the envelope — so their SDK pins **their**
//! public key, and every envelope says out loud which key made it.
//!
//! **What this gives, said plainly.** The signing identity becomes theirs, and
//! survives them leaving: entitlements already issued stay verifiable under a
//! key they control, and they can rotate without us. It does **not** put the
//! private key out of our reach — we hold it to sign with it. A customer who
//! needs us never to see it needs the key to stay in their own KMS and the
//! signing to happen there, which is a different piece of work and a different
//! promise. Saying so here is cheaper than a customer discovering it.
//!
//! **The engine stores and applies it; it does not decide who may have it.**
//! Whether a plan includes customer-held keys is commercial policy and belongs
//! to the gateway in front — a self-hosted engine has no gateway and no such
//! condition. The same division as `branding_repository`.
//!
//! A deployment where no tenant has registered a key behaves exactly as it did
//! before this table existed.

use crate::catalog::{public_key_b64_from_seed, signing_key_from_b64};
use crate::crypto::encryption::{decrypt_at_rest, encrypt_at_rest, Cipher};
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};

/// What a tenant's own key is, once resolved.
#[derive(Clone, Serialize, Deserialize)]
pub struct TenantSigningKey {
    /// Goes into the envelope, so a verifier can tell which key to pin. It is
    /// the ISV's to choose: a `kid` they already use elsewhere costs them one
    /// less thing to reconcile.
    pub kid: String,
    /// The Ed25519 secret seed. Never logged, never returned by any route.
    pub seed: [u8; 32],
    /// Base64 of the public key, for the ISV to pin and to compare against
    /// what they generated. Held so a read does not have to derive it.
    pub public_key_b64: String,
}

impl std::fmt::Debug for TenantSigningKey {
    /// The seed is deliberately absent. A struct that prints a signing key
    /// ends up in a log the day something goes wrong, which is the day the
    /// log is shared.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TenantSigningKey")
            .field("kid", &self.kid)
            .field("public_key_b64", &self.public_key_b64)
            .finish_non_exhaustive()
    }
}

/// The key this tenant signs under, or `None` where they have registered none.
///
/// **A row that will not decrypt is an error, never a `None`.** Falling back
/// to the platform key there would sign an ISV's entitlements under our
/// identity without anybody being told — the precise thing a customer
/// registers a key to prevent. Absent is normal; unreadable is not.
pub async fn get_tenant_signing_key<'e, E>(
    executor: E,
    tenant: &str,
) -> Result<Option<TenantSigningKey>>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row = sqlx::query(
        "SELECT kid, secret_cipher, public_key_b64 \
         FROM tenant_signing_keys WHERE tenant_id = $1",
    )
    .bind(tenant)
    .fetch_optional(executor)
    .await?;

    let Some(row) = row else {
        return Ok(None);
    };

    let kid: String = row.try_get("kid")?;
    let public_key_b64: String = row.try_get("public_key_b64")?;
    let cipher: serde_json::Value = row.try_get("secret_cipher")?;
    let cipher: Cipher = serde_json::from_value(cipher).map_err(|e| {
        Error::InternalError(format!(
            "tenant {tenant} has a signing key this build cannot read: {e}"
        ))
    })?;

    // The tenant id is the associated data, so a row lifted from one tenant to
    // another does not decrypt. A key is bound to whose it is.
    let seed_bytes = decrypt_at_rest(&cipher, Some(tenant.as_bytes())).map_err(|e| {
        Error::InternalError(format!(
            "tenant {tenant} has a signing key that will not decrypt: {e}"
        ))
    })?;

    let seed: [u8; 32] = seed_bytes.as_slice().try_into().map_err(|_| {
        Error::InternalError(format!(
            "tenant {tenant} has a stored signing key of {} bytes, not 32",
            seed_bytes.len()
        ))
    })?;

    Ok(Some(TenantSigningKey {
        kid,
        seed,
        public_key_b64,
    }))
}

/// Register or replace this tenant's key. Returns the public key to pin.
///
/// `seed_b64` is base64 of the 32-byte Ed25519 secret seed, as the ISV
/// generated it. The public key is derived here rather than accepted, so a
/// mismatched pair cannot be stored: an ISV pinning a public key that does not
/// belong to the secret we sign with would see every verification fail, with
/// nothing to point at.
/// A fresh Ed25519 secret seed, for the ISV who would rather not make one.
///
/// The second of the two doors. An ISV with an HSM sends a seed it generated
/// there; one without gets this, and neither pays more for the other — the
/// difference between them is assurance, not cost, and charging for assurance
/// inside one feature reads as a ransom.
///
/// Base64 so it can be handed back once and pasted into a vault.
pub fn generate_seed_b64() -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rand::RngCore;

    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    STANDARD.encode(seed)
}

/// What a registration must be before anything is stored.
///
/// Pure, so the rules that matter are testable without a database — and so a
/// caller that wants to check a key before offering to save it can.
pub fn validate_registration(seed_b64: &str, kid: &str) -> Result<([u8; 32], String)> {
    if kid.trim().is_empty() || kid.chars().count() > 64 {
        return Err(Error::ValidationError(
            "a key id must be between 1 and 64 characters".to_string(),
        ));
    }
    let seed = signing_key_from_b64(seed_b64)
        .map_err(|e| Error::ValidationError(format!("not an Ed25519 secret seed: {e}")))?;
    Ok((seed, public_key_b64_from_seed(&seed)))
}

pub async fn set_tenant_signing_key(
    pool: &PgPool,
    tenant: &str,
    seed_b64: &str,
    kid: &str,
    create_only: bool,
) -> Result<String> {
    let (seed, public_key_b64) = validate_registration(seed_b64, kid)?;

    let cipher = encrypt_at_rest(&seed, Some(tenant.as_bytes()))
        .map_err(|e| Error::InternalError(format!("could not seal the signing key: {e}")))?;
    let cipher = serde_json::to_value(&cipher)
        .map_err(|e| Error::InternalError(format!("could not store the signing key: {e}")))?;

    let result = sqlx::query(
        "INSERT INTO tenant_signing_keys (tenant_id, kid, secret_cipher, public_key_b64) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (tenant_id) DO UPDATE SET \
           kid = EXCLUDED.kid, \
           secret_cipher = EXCLUDED.secret_cipher, \
           public_key_b64 = EXCLUDED.public_key_b64, \
           updated_at = NOW() WHERE NOT $5",
    )
    .bind(tenant)
    .bind(kid)
    .bind(cipher)
    .bind(&public_key_b64)
    .bind(create_only)
    .execute(pool)
    .await?;

    if result.rows_affected() == 0 {
        return Err(Error::Conflict(
            "a signing key is already registered".into(),
        ));
    }

    Ok(public_key_b64)
}

/// Stop signing for this tenant under their own key.
///
/// Entitlements already issued stay verifiable — they carry the `kid` and the
/// ISV keeps the public key. What changes is what the next one is signed with.
pub async fn clear_tenant_signing_key(pool: &PgPool, tenant: &str) -> Result<bool> {
    let done = sqlx::query("DELETE FROM tenant_signing_keys WHERE tenant_id = $1")
        .bind(tenant)
        .execute(pool)
        .await?;
    Ok(done.rows_affected() > 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    fn seed_b64(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    #[test]
    fn a_registration_yields_the_public_key_of_the_secret_given() {
        // Derived, never accepted: an ISV pinning a public key that does not
        // belong to the secret we sign with would see every verification fail
        // with nothing to point at.
        let (seed, public) = validate_registration(&seed_b64(7), "acme-2026").expect("valid");
        assert_eq!(seed, [7u8; 32]);
        assert_eq!(public, public_key_b64_from_seed(&[7u8; 32]));
    }

    #[test]
    fn a_generated_seed_is_one_the_other_door_would_have_accepted() {
        // The two doors must produce the same kind of thing, or the ISV who
        // asks us to generate one gets a key the upload path would refuse.
        let generated = generate_seed_b64();
        let (seed, public) = validate_registration(&generated, "acme").expect("valid");
        assert_eq!(public, public_key_b64_from_seed(&seed));
    }

    #[test]
    fn two_generated_seeds_are_not_the_same_seed() {
        assert_ne!(generate_seed_b64(), generate_seed_b64());
    }

    #[test]
    fn a_key_id_must_be_something_and_not_everything() {
        assert!(validate_registration(&seed_b64(1), "").is_err());
        assert!(validate_registration(&seed_b64(1), "   ").is_err());
        assert!(validate_registration(&seed_b64(1), &"k".repeat(65)).is_err());
        assert!(validate_registration(&seed_b64(1), &"k".repeat(64)).is_ok());
    }

    #[test]
    fn something_that_is_not_a_seed_is_refused_before_anything_is_stored() {
        for bad in ["", "not base64!!", &STANDARD.encode([0u8; 16])] {
            assert!(
                validate_registration(bad, "acme").is_err(),
                "accepted {bad:?} as an Ed25519 seed"
            );
        }
    }

    /// The seed is sealed with the tenant id as associated data. A row lifted
    /// from one tenant to another must not decrypt: a key is bound to whose it
    /// is, and a copied row is the cheapest attack on a shared database.
    #[test]
    fn a_key_sealed_for_one_tenant_does_not_open_for_another() {
        // The explicit-key primitive the at-rest helpers wrap, so the rule is
        // tested without needing the deployment's master key in the test env.
        let master = [0x5Au8; 32];
        let sealed =
            crate::crypto::encryption::encrypt(&master, &[9u8; 32], Some(b"acme")).expect("seal");
        assert!(crate::crypto::encryption::decrypt(&master, &sealed, Some(b"acme")).is_ok());
        assert!(
            crate::crypto::encryption::decrypt(&master, &sealed, Some(b"globex")).is_err(),
            "a key sealed for acme opened for globex"
        );
    }

    /// A signing key that reached a log is a signing key that has left the
    /// building. The seed must not be printable by accident.
    #[test]
    fn the_debug_output_does_not_carry_the_seed() {
        let key = TenantSigningKey {
            kid: "acme-2026".into(),
            seed: [0xAB; 32],
            public_key_b64: "cHVibGlj".into(),
        };
        let shown = format!("{key:?}");
        assert!(shown.contains("acme-2026"));
        assert!(!shown.contains("171") && !shown.to_lowercase().contains("ab, ab"));
    }
}
