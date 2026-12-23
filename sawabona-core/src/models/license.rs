//! License domain model

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// License status enumeration
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, sqlx::Type)]
#[sqlx(type_name = "TEXT", rename_all = "lowercase")]
pub enum LicenseStatus {
    #[serde(rename = "active")]
    Active,
    #[serde(rename = "expired")]
    Expired,
    #[serde(rename = "suspended")]
    Suspended,
    #[serde(rename = "revoked")]
    Revoked,
    /// A minted-but-not-yet-acknowledged license (e.g. a rotation
    /// REPLACEMENT the SaaS layer has surfaced as "pending"). It is NOT
    /// active/validatable: `is_active()` returns false, so the core
    /// `validate` path rejects it until an explicit
    /// `POST /licenses/{id}/activate` transitions it to `Active`. Stored as
    /// the text `"pending_activation"` (the enum's `rename_all = "lowercase"`
    /// would otherwise collapse it to `"pendingactivation"`).
    #[serde(rename = "pending_activation")]
    #[sqlx(rename = "pending_activation")]
    PendingActivation,
}

impl std::fmt::Display for LicenseStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LicenseStatus::Active => write!(f, "active"),
            LicenseStatus::Expired => write!(f, "expired"),
            LicenseStatus::Suspended => write!(f, "suspended"),
            LicenseStatus::Revoked => write!(f, "revoked"),
            LicenseStatus::PendingActivation => write!(f, "pending_activation"),
        }
    }
}

/// License entity representing a software license.
///
/// **Plaintext keys are NEVER stored on the issuer side.** Each row
/// holds only the SHA-256 hex hash of the key in ``key_hash``. The
/// plaintext is returned to the caller exactly once at generation
/// time (via the API handler's response) and never re-fetchable
/// from the DB. Lost-key recovery requires re-issuance, mirroring
/// the GitHub fine-grained PAT and AWS access-key patterns.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct License {
    /// Unique license identifier
    pub id: Uuid,
    /// SHA-256 hex hash of the plaintext license key (lowercase, 64 chars)
    pub key_hash: String,
    /// Tenant ID (the placeholder from `DEFAULT_TENANT_ID` when unattributed)
    pub tenant_id: String,
    /// Product ID
    pub product_id: Uuid,
    /// Plan ID
    pub plan_id: Uuid,
    /// License status
    pub status: LicenseStatus,
    /// Issue date
    pub issued_at: DateTime<Utc>,
    /// Expiration date
    pub expires_at: DateTime<Utc>,
    /// Maximum number of activations
    pub max_activations: i32,
    /// Current number of activations
    pub current_activations: i32,
    /// Logical environment: `"live"` (production) or `"test"` (sandbox). Set at
    /// creation from the calling API key's environment; the management plane
    /// (create/list) is scoped by it so test data never pollutes live. Defaults
    /// to `"live"` (back-compat for rows/keys predating environments).
    pub environment: String,
    /// Whether this license enforces a device-activation cap. `true` (default)
    /// = CLI/on-prem model: each device fingerprint consumes an activation slot
    /// (bounded by `max_activations`). `false` = SaaS/hosted model: validations
    /// never register a device nor consume an activation — usage is metered by
    /// the gateway's quotas instead, so a redeploying gateway cannot churn the
    /// customer's device slots.
    pub device_capped: bool,
    /// What of the product this licence covers, in the vendor's own words
    /// (`["healthcare"]`, `["finance", "aerospace"]`). Empty = the whole
    /// product, which is what every licence meant before the field existed.
    ///
    /// The engine gives the words no meaning: it checks their spelling, keeps
    /// them, and signs them into the offline token, where the vendor's software
    /// reads them. One plan can then be sold per sector without a plan per
    /// sector. Set at issue and carried by every copy (rotation, transfer);
    /// covering more is a second licence, since the vendor's software adds
    /// tokens up.
    pub scope: Vec<String>,
    /// Facts about this licence in the vendor's words, which the engine keeps
    /// and signs without reading: `{"application": "payroll"}`. Empty = none.
    /// The industry's free licence field (Keygen's `metadata`, FlexNet's
    /// `VENDOR_STRING`). Set at issue and carried by every copy.
    #[sqlx(json)]
    pub metadata: std::collections::BTreeMap<String, String>,
    /// How many of the unit the vendor sells were bought — committers, seats,
    /// projects. `None` = the plan sells no quantity. The engine counts
    /// nothing against it: the vendor's software reads it from the token.
    pub quantity: Option<i32>,
    /// Created timestamp
    pub created_at: DateTime<Utc>,
    /// Last updated timestamp
    pub updated_at: DateTime<Utc>,
}

/// A licence as a listing returns it: the row, plus the plan it grants by
/// name, read in the same query (`LEFT JOIN plans`) rather than one lookup per
/// row. Both plan fields are `None` when the plan row cannot be found.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LicenseListing {
    /// The licence row itself.
    #[sqlx(flatten)]
    pub license: License,
    /// The plan's slug (`acme_pro`).
    pub plan_slug: Option<String>,
    /// The plan's display name (`Pro`).
    pub plan_name: Option<String>,
}

impl License {
    /// Create a new license from a plaintext key.
    ///
    /// The plaintext is hashed and dropped — only the hash is stored
    /// on the resulting `License` instance. Callers that still need
    /// the plaintext (e.g. the API handler returning it to the
    /// customer once) must keep their own copy before calling this.
    pub fn new(
        plaintext_key: &str,
        product_id: Uuid,
        plan_id: Uuid,
        max_activations: i32,
        duration_days: i64,
    ) -> Self {
        Self::with_tenant(
            crate::config::default_tenant_id(),
            plaintext_key,
            product_id,
            plan_id,
            max_activations,
            duration_days,
        )
    }

    /// Create a new license with explicit tenant_id from a plaintext key.
    pub fn with_tenant(
        tenant_id: String,
        plaintext_key: &str,
        product_id: Uuid,
        plan_id: Uuid,
        max_activations: i32,
        duration_days: i64,
    ) -> Self {
        let now = Utc::now();
        let expires_at = now + Duration::days(duration_days);

        License {
            id: Uuid::new_v4(),
            key_hash: crate::crypto::primitives::sha256_hex(plaintext_key.as_bytes()),
            tenant_id,
            product_id,
            plan_id,
            status: LicenseStatus::Active,
            issued_at: now,
            expires_at,
            max_activations,
            current_activations: 0,
            environment: "live".to_string(),
            // Default to the device-capped (CLI/on-prem) model; SaaS licenses
            // are marked non-capped explicitly at creation.
            device_capped: true,
            scope: Vec::new(),
            metadata: Default::default(),
            quantity: None,
            created_at: now,
            updated_at: now,
        }
    }

    /// Hash a plaintext license key the same way a stored row does,
    /// so callers can perform a hash lookup without re-implementing
    /// the algorithm.
    pub fn hash_plaintext(plaintext_key: &str) -> String {
        crate::crypto::primitives::sha256_hex(plaintext_key.as_bytes())
    }

    /// What a licence token says about WHICH key it was minted for.
    ///
    /// A rotation replaces [`Self::key_hash`] and puts the old key on the
    /// revocation list, but a token minted before it carried nothing that
    /// changed: signature, licence id and expiry all still held, so for up to
    /// a day the old token kept consuming the quota and listing the devices
    /// of a licence whose key had been rotated precisely to stop that. The
    /// token now carries this fingerprint and the routes it may act on
    /// compare it with the licence's current one; see
    /// `enforce_license_credential` in the API crate.
    ///
    /// The first 16 hex characters of SHA-256 over the stored hash: enough to
    /// tell two keys apart, and neither the key nor its stored hash leaves the
    /// engine inside a token.
    pub fn credential_fingerprint(&self) -> String {
        Self::fingerprint_of_key_hash(&self.key_hash)
    }

    /// The fingerprint for a key hash — what [`Self::credential_fingerprint`]
    /// computes, for a caller holding the hash and not the row (a test minting
    /// a token for a key it was just given).
    pub fn fingerprint_of_key_hash(key_hash: &str) -> String {
        crate::crypto::primitives::sha256_hex(key_hash.as_bytes())[..16].to_string()
    }

    /// Check if the license is expired
    pub fn is_expired(&self) -> bool {
        Utc::now() > self.expires_at
    }

    /// Check if the license is active
    pub fn is_active(&self) -> bool {
        self.status == LicenseStatus::Active && !self.is_expired()
    }

    /// Check if the license can be activated
    pub fn can_activate(&self) -> bool {
        self.is_active() && self.current_activations < self.max_activations
    }

    /// Activate the license
    pub fn activate(&mut self) -> crate::Result<()> {
        if !self.can_activate() {
            return Err(crate::error::Error::validation(
                "Cannot activate license: not active or activation limit reached",
            ));
        }
        self.current_activations += 1;
        self.updated_at = Utc::now();
        Ok(())
    }

    /// Deactivate the license
    pub fn deactivate(&mut self) -> crate::Result<()> {
        if self.current_activations == 0 {
            return Err(crate::error::Error::validation(
                "Cannot deactivate license: no active activations",
            ));
        }
        self.current_activations -= 1;
        self.updated_at = Utc::now();
        Ok(())
    }

    /// Suspend the license
    pub fn suspend(&mut self) {
        self.status = LicenseStatus::Suspended;
        self.updated_at = Utc::now();
    }

    /// Revoke the license
    pub fn revoke(&mut self) {
        self.status = LicenseStatus::Revoked;
        self.updated_at = Utc::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_license_creation_hashes_plaintext() {
        let product_id = Uuid::new_v4();
        let plan_id = Uuid::new_v4();

        let license = License::new("LIC-123456", product_id, plan_id, 5, 365);

        // Plaintext is hashed; the hash matches the canonical helper
        assert_eq!(license.key_hash, License::hash_plaintext("LIC-123456"));
        // sha256 hex is 64 lowercase chars
        assert_eq!(license.key_hash.len(), 64);
        assert!(license.key_hash.chars().all(|c| c.is_ascii_hexdigit()));
        // Plaintext is NOT recoverable from the License instance
        assert_ne!(license.key_hash, "LIC-123456");
        assert_eq!(license.max_activations, 5);
        assert_eq!(license.current_activations, 0);
        assert!(license.is_active());
        // New licenses default to the live environment (back-compat); the
        // create handler overrides it from the calling key's environment.
        assert_eq!(license.environment, "live");
    }

    #[test]
    fn test_license_activation() {
        let product_id = Uuid::new_v4();
        let plan_id = Uuid::new_v4();

        let mut license = License::new("LIC-123456", product_id, plan_id, 5, 365);

        assert!(license.activate().is_ok());
        assert_eq!(license.current_activations, 1);
    }

    #[test]
    fn test_pending_activation_is_not_active() {
        let product_id = Uuid::new_v4();
        let plan_id = Uuid::new_v4();
        let mut license = License::new("LIC-pending", product_id, plan_id, 5, 365);

        // A freshly-created license is Active/validatable...
        assert!(license.is_active());

        // ...but a pending_activation license is NOT — the core validate path
        // must reject it until an explicit activation flips it to Active.
        license.status = LicenseStatus::PendingActivation;
        assert!(
            !license.is_active(),
            "pending_activation must not be active"
        );
        assert!(
            !license.can_activate(),
            "pending_activation must not be activatable"
        );

        // Text/serde round-trip: stored as the exact string "pending_activation".
        assert_eq!(license.status.to_string(), "pending_activation");
        assert_eq!(
            serde_json::to_value(license.status).unwrap(),
            serde_json::json!("pending_activation"),
        );

        // The explicit activation transition restores validatability.
        license.status = LicenseStatus::Active;
        assert!(license.is_active());
    }

    #[test]
    fn test_hash_plaintext_deterministic() {
        // Same plaintext always hashes to the same value (lookup must work)
        assert_eq!(
            License::hash_plaintext("LIC-abc"),
            License::hash_plaintext("LIC-abc"),
        );
        // Different plaintexts hash to different values (no collision)
        assert_ne!(
            License::hash_plaintext("LIC-abc"),
            License::hash_plaintext("LIC-def"),
        );
    }
}
