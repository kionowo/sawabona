//! License validation service with multi-version key support
//!
//! Provides comprehensive license validation including:
//! - Basic validation (status, expiration, product matching)
//! - Cryptographic validation with key rotation
//! - Revocation caching with Redis
//! - JWT token generation
//! - Device fingerprinting and binding

use crate::db::repositories::{
    key_config_for_tenant_in, LicenseRepository, ProductRepository, RevokedKeyRepository,
};
use crate::error::Result;
use crate::key_generation::{
    generate_license_key, is_valid_tenant_slug, looks_like_uuid, KeyEnvironment, LicenseKeyConfig,
    MAX_TENANT_SLUG_LEN,
};
use crate::models::{Device, License, LicenseStatus};
use chrono::{Duration, Utc};
use hex;
use hmac::{Hmac, KeyInit, Mac};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sqlx::{Pool, Postgres};
use std::collections::HashMap;
use uuid::Uuid;

/// Why a licence's PRODUCT authorises nothing, when it does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductIneligibility {
    /// `products.is_active = false` — an operator retired it, or offboarding
    /// switched it off because its publisher stopped paying.
    Deactivated,
    /// The row is gone from under live licences.
    Missing,
}

/// The product half of a licence's eligibility. `None` means the product still
/// authorises its licences.
///
/// **The billing kill-switch, in one place.** One flag withdraws a whole
/// product: when the publisher who owns it stops paying, offboarding sets
/// `products.is_active = false` and every licence of it must stop at its next
/// check, with no per-licence revocation to run or to half-finish. This lived
/// in `LicenseService::validate_simple` only, which no HTTP route calls — so
/// `/validate`, the package entitlement, the offline token and the package
/// lookup all kept answering for a product that had been switched off. Every
/// one of them asks this now.
///
/// Generic over the executor so a route that holds the licence row locked can
/// ask through that same transaction, after the lock, rather than from an
/// earlier snapshot.
pub async fn product_ineligibility<'e, E>(
    executor: E,
    product_id: Uuid,
) -> Result<Option<ProductIneligibility>>
where
    E: sqlx::Executor<'e, Database = Postgres>,
{
    let row: Option<(bool,)> = sqlx::query_as("SELECT is_active FROM products WHERE id = $1")
        .bind(product_id)
        .fetch_optional(executor)
        .await?;
    Ok(match row {
        None => Some(ProductIneligibility::Missing),
        Some((false,)) => Some(ProductIneligibility::Deactivated),
        Some((true,)) => None,
    })
}

type HmacSha256 = Hmac<Sha256>;

/// Validation mode for license checking
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValidationMode {
    /// Basic validation: status, expiration, product matching
    Simple,
    /// Enhanced validation: cryptographic validation + device binding
    Enhanced,
}

/// Result of license validation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    /// Whether the license is valid
    pub is_valid: bool,
    /// Validation message
    pub message: String,
    /// License ID if valid
    pub license_id: Option<Uuid>,
    /// JWT token if valid
    pub token: Option<String>,
}

/// The `token_type` value carried by license JWTs. Session/operator tokens
/// (DB-backed, opaque) never carry this, so the auth middleware can tell a
/// self-contained license JWT apart from a token that must be looked up as a
/// persisted session before it is trusted.
pub const LICENSE_TOKEN_TYPE: &str = "license";

fn default_license_token_type() -> String {
    LICENSE_TOKEN_TYPE.to_string()
}

/// JWT claims for license tokens
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseClaims {
    /// Discriminator identifying this as a self-contained license token
    /// (value [`LICENSE_TOKEN_TYPE`]). Defaults to `"license"` when absent so
    /// tokens minted before this claim existed still decode as license tokens.
    /// The auth middleware uses it to skip DB-backed session validation for
    /// license JWTs (which are never persisted as sessions).
    #[serde(default = "default_license_token_type")]
    pub token_type: String,
    /// License ID
    pub license_id: String,
    /// Product ID
    pub product_id: String,
    /// Device fingerprint (if device binding enabled)
    pub device_fingerprint: Option<String>,
    /// The plan's SLUG — its product-specific identity (`acme_harmony`,
    /// `globex_harmony`, ...). NOT the tier: read [`Self::tier`] for the level.
    ///
    /// Every product's plan at a given rank shares one tier (`acme_harmony`,
    /// `globex_harmony` and `initech_harmony` are all `tier2`), so the tier
    /// alone cannot identify a licence's plan. Consumers keyed by slug — the
    /// SaaS gateways' plan tables are — need this field, not the level.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    /// The plan's commercial LEVEL (`tier0`..`tier3`), read from the plan row.
    /// Authoritative — never inferred from the slug's spelling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// Feature list derived from the plan
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<String>,
    /// Canonical entitlements (features + projected limits) baked into the
    /// signed token so a product can gate offline without trusting an
    /// unsigned body. Absent on tokens issued before entitlements existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entitlements: Option<crate::models::Entitlements>,
    /// The licence key this token was minted for, as
    /// [`License::credential_fingerprint`](crate::models::License::credential_fingerprint).
    /// A rotation changes it, so a token minted before the rotation no
    /// longer matches the licence and is refused where it could act. Absent
    /// on tokens minted before the claim existed; those are refused there
    /// too (`license_token_stale`) — a token lasts a day at most, and the
    /// alternative is a day in which a rotated key still works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
    /// Issued at timestamp
    pub iat: i64,
    /// Expiration timestamp
    pub exp: i64,
}

/// Multi-version key validator for cryptographic validation
pub struct MultiVersionValidator {
    /// Map of key version to public key
    keys: HashMap<u32, String>,
    /// Current active key version
    #[allow(dead_code)]
    active_version: u32,
    /// Adoption metrics for key rotation
    adoption_metrics: HashMap<u32, AdoptionMetrics>,
}

/// Adoption metrics for tracking key rotation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdoptionMetrics {
    /// Key version
    pub version: u32,
    /// Number of validations using this key
    pub validation_count: u64,
    /// Number of adoptions
    pub adoption_count: u64,
    /// Last used timestamp
    pub last_used: i64,
}

/// License validation service
pub struct LicenseService {
    pool: Pool<Postgres>,
    #[allow(dead_code)]
    validator: MultiVersionValidator,
    jwt_secret: String,
}

impl MultiVersionValidator {
    /// Create a new multi-version validator
    pub fn new(active_version: u32) -> Self {
        Self {
            keys: HashMap::new(),
            active_version,
            adoption_metrics: HashMap::new(),
        }
    }

    /// Add a key version
    pub fn add_key(&mut self, version: u32, key: String) {
        self.keys.insert(version, key);
        self.adoption_metrics.insert(
            version,
            AdoptionMetrics {
                version,
                validation_count: 0,
                adoption_count: 0,
                last_used: Utc::now().timestamp(),
            },
        );
    }

    /// Validate a signature with any available key version
    pub fn validate_signature(&mut self, data: &[u8], signature: &str) -> Result<u32> {
        for version in self.keys.keys() {
            if let Ok(true) = self.verify_signature_with_version(*version, data, signature) {
                if let Some(metrics) = self.adoption_metrics.get_mut(version) {
                    metrics.validation_count += 1;
                    // Increment adoption_count when non-active version validates or active version first observed
                    if *version != self.active_version || metrics.adoption_count == 0 {
                        metrics.adoption_count += 1;
                    }
                    metrics.last_used = Utc::now().timestamp();
                }
                return Ok(*version);
            }
        }
        Err(crate::Error::LicenseInvalid(
            "Invalid signature for all key versions".to_string(),
        ))
    }

    /// Verify signature with specific key version using HMAC-SHA256
    fn verify_signature_with_version(
        &self,
        version: u32,
        data: &[u8],
        signature: &str,
    ) -> Result<bool> {
        // Get the key for this version
        let key = self.keys.get(&version).ok_or_else(|| {
            crate::Error::LicenseInvalid(format!("Key version {} not found", version))
        })?;

        // Compute HMAC-SHA256 of the data using the stored key
        let mut mac = HmacSha256::new_from_slice(key.as_bytes())
            .map_err(|_| crate::Error::LicenseInvalid("Invalid key format".to_string()))?;
        mac.update(data);

        // Convert signature from hex string to bytes
        let signature_bytes = hex::decode(signature)
            .map_err(|_| crate::Error::LicenseInvalid("Invalid signature format".to_string()))?;

        // Verify the signature
        mac.verify_slice(&signature_bytes)
            .map(|_| true)
            .map_err(|_| crate::Error::LicenseInvalid("Signature verification failed".to_string()))
    }

    /// Get adoption metrics for a key version
    pub fn get_metrics(&self, version: u32) -> Option<AdoptionMetrics> {
        self.adoption_metrics.get(&version).cloned()
    }
}

impl LicenseService {
    /// Create a new license service.
    ///
    /// It took an `Option<ConnectionManager>` for a Redis revocation cache
    /// that every caller passed as `None`, so the cache was never once
    /// consulted. Removed with the cache: a parameter nobody can use is a
    /// claim about the engine that is not true.
    pub fn new(pool: Pool<Postgres>) -> Self {
        Self {
            pool,
            validator: MultiVersionValidator::new(1),
            jwt_secret: "default-secret".to_string(),
        }
    }

    /// Create a new license service with custom JWT secret
    pub fn with_jwt_secret(mut self, jwt_secret: String) -> Self {
        self.jwt_secret = jwt_secret;
        self
    }

    /// Validate a license by key (production workflow)
    ///
    /// **No HTTP route calls this.** `/validate` answers through
    /// `validate_license_inner` in the API, which locks the licence row and
    /// re-reads its status; this is the library-level equivalent, for a
    /// consumer of the crate. It handles:
    /// 1. the tombstone table, for a key revoked or rotated away
    /// 2. key lookup by hash
    /// 3. status and expiry, via `validate_simple`
    pub async fn validate(&self, key: &str) -> ValidationResult {
        // A key that was permanently revoked or rotated away: its row is gone
        // or carries a different hash, so the tombstone table is the only
        // record that it ever existed and why it is refused.
        //
        // One read, always. This used to sit behind a bloom filter that was
        // never loaded in production, which meant the table was never read —
        // and a filter is only correct while something keeps it loaded,
        // refreshed and coherent across copies of the engine. Nothing did.
        if let Ok(true) = RevokedKeyRepository::is_revoked(&self.pool, key).await {
            return ValidationResult {
                is_valid: false,
                message: "License key has been permanently revoked".to_string(),
                license_id: None,
                token: None,
            };
        }

        // Lookup license by hashing the presented plaintext key.
        // Hash-only storage: the DB never holds the plaintext.
        match LicenseRepository::get_by_plaintext_key(&self.pool, key).await {
            Ok(Some(license)) => {
                // Validate the license using simple validation
                self.validate_simple(&license, None).await
            }
            Ok(None) => ValidationResult {
                is_valid: false,
                // Never echo the plaintext key (C4): a not-found message could be
                // logged/returned. Correlate via a one-way fingerprint of the
                // full key instead.
                message: format!(
                    "License key not found (fp:{})",
                    &License::hash_plaintext(key)[..12]
                ),
                license_id: None,
                token: None,
            },
            Err(e) => ValidationResult {
                is_valid: false,
                message: format!("Database error: {}", e),
                license_id: None,
                token: None,
            },
        }
    }

    /// Validate a license (simple mode)
    pub async fn validate_simple(
        &self,
        license: &License,
        expected_product_id: Option<Uuid>,
    ) -> ValidationResult {
        // Check product ID if provided
        if let Some(expected_id) = expected_product_id {
            if license.product_id != expected_id {
                return ValidationResult {
                    is_valid: false,
                    message: format!(
                        "Product ID mismatch: expected {}, got {}",
                        expected_id, license.product_id
                    ),
                    license_id: None,
                    token: None,
                };
            }
        }

        // Check status
        if license.status != LicenseStatus::Active {
            return ValidationResult {
                is_valid: false,
                message: format!("License status is {:?}", license.status),
                license_id: None,
                token: None,
            };
        }

        // KILL-SWITCH: refuse if the product itself is deactivated. The same
        // check the HTTP routes make — see `product_ineligibility`.
        match product_ineligibility(&self.pool, license.product_id).await {
            Ok(Some(ProductIneligibility::Deactivated)) => {
                return ValidationResult {
                    is_valid: false,
                    message: "Product is deactivated".to_string(),
                    license_id: None,
                    token: None,
                };
            }
            Ok(Some(ProductIneligibility::Missing)) => {
                return ValidationResult {
                    is_valid: false,
                    message: "Product no longer exists".to_string(),
                    license_id: None,
                    token: None,
                };
            }
            Ok(None) => { /* active — fall through */ }
            Err(e) => {
                // Fail CLOSED: if we cannot confirm the product is still active,
                // we do not assert the license is valid.
                return ValidationResult {
                    is_valid: false,
                    message: format!("Cannot confirm product status: {e}"),
                    license_id: None,
                    token: None,
                };
            }
        }

        // Check expiration
        if license.is_expired() {
            return ValidationResult {
                is_valid: false,
                message: "License has expired".to_string(),
                license_id: None,
                token: None,
            };
        }

        ValidationResult {
            is_valid: true,
            message: "License is valid".to_string(),
            license_id: Some(license.id),
            token: None,
        }
    }

    /// Generate a JWT that additionally bakes the plan's canonical
    /// [`Entitlements`](crate::models::Entitlements) into the signed claims,
    /// so a product can gate features/limits offline without trusting an
    /// unsigned response body or making a side-channel plan lookup.
    ///
    /// The token lasts a day, and never past `license.expires_at`: a licence
    /// ending in an hour gets a token good for an hour.
    pub fn generate_token_with_entitlements(
        &self,
        license: &License,
        device: Option<&Device>,
        plan: Option<String>,
        tier: Option<String>,
        features: Vec<String>,
        entitlements: Option<crate::models::Entitlements>,
    ) -> Result<String> {
        let now = Utc::now();
        let exp = std::cmp::min(now + Duration::hours(24), license.expires_at).timestamp();

        let claims = LicenseClaims {
            token_type: LICENSE_TOKEN_TYPE.to_string(),
            license_id: license.id.to_string(),
            product_id: license.product_id.to_string(),
            device_fingerprint: device.map(|d| d.fingerprint.clone()),
            plan,
            tier,
            features,
            entitlements,
            credential: Some(license.credential_fingerprint()),
            iat: now.timestamp(),
            exp,
        };

        let key = EncodingKey::from_secret(self.jwt_secret.as_bytes());
        encode(&Header::default(), &claims, &key)
            .map_err(|e| crate::Error::LicenseInvalid(format!("Token generation failed: {}", e)))
    }

    /// Verify JWT token
    pub fn verify_token(&self, token: &str) -> Result<LicenseClaims> {
        let key = DecodingKey::from_secret(self.jwt_secret.as_bytes());
        decode::<LicenseClaims>(token, &key, &Validation::default())
            .map(|data| data.claims)
            .map_err(|e| crate::Error::LicenseInvalid(format!("Token verification failed: {}", e)))
    }

    /// Validate device fingerprint against token claims
    pub fn validate_device_fingerprint(
        &self,
        token: &LicenseClaims,
        device_fingerprint: &str,
    ) -> Result<bool> {
        match &token.device_fingerprint {
            Some(fp) => Ok(fp == device_fingerprint),
            None => Ok(true), // No device binding required
        }
    }

    /// Get adoption metrics for a key version
    pub fn get_adoption_metrics(&self, version: u32) -> Option<AdoptionMetrics> {
        self.validator.get_metrics(version)
    }

    /// Transfer a license to a different tenant.
    ///
    /// Atomically: tombstone the source key hash, flip the source row
    /// to `Revoked`, and create a fresh license under `to_tenant_id`
    /// preserving the source's product, plan, max_activations and
    /// remaining duration. `current_activations` resets to 0 — the
    /// destination tenant must reactivate devices against the new key.
    ///
    /// The caller generates `new_plaintext_key` (so the service stays
    /// dialect-free of `KeyEnvironment` / config) and is responsible
    /// for surfacing it to the customer exactly once. Post-FU2 the
    /// plaintext is unrecoverable from the DB after this call returns.
    ///
    /// Source license must be `Active`; revoked / suspended / expired
    /// rows cannot be transferred — they must be re-issued.
    pub async fn transfer(
        &self,
        source_id: Uuid,
        to_tenant_id: &str,
        reason: &str,
        base_key_config: &LicenseKeyConfig,
    ) -> Result<TransferOutcome> {
        // Normalised once, validated before anything is locked or generated,
        // and the same value everywhere below.
        let destination = TransferDestination::parse(to_tenant_id)?;
        let mut tx = self.pool.begin().await?;

        // **The funding first, the row second.** A refund or a cancellation
        // enumerates the licences under the payment's or the subscription's
        // advisory lock and then acts on them. Taken here BEFORE the row lock,
        // in the same order every holder uses, the transfer either waits for
        // that handler to finish — and then finds the source revoked below —
        // or finishes first, and the handler's enumeration finds the
        // replacement it is about to copy the funding onto. Without this the
        // handler could read the links while the copy was uncommitted, revoke
        // the source alone, and leave a replacement running on refunded money.
        let funding =
            crate::db::repositories::funding_lock_keys_for_license(&mut *tx, source_id).await?;
        crate::db::repositories::lock_funding_in_tx(&mut tx, &funding).await?;

        // Lock the source row for the duration of the transaction.
        // NOTE: this column list must stay in sync with the `License` FromRow —
        // `environment` was added to the model later and was missing here, which
        // made every transfer 500 with "no column found for name: environment".
        let mut source: License = sqlx::query_as::<_, License>(
            "SELECT id, key_hash, tenant_id, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at, environment, device_capped, scope, metadata, quantity FROM licenses WHERE id = $1 FOR UPDATE"
        )
        .bind(source_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| {
            crate::Error::LicenseNotFound(format!("License {} not found", source_id))
        })?;

        // State guards, on the locked row.
        //
        // **Active means in force, not only a status.** Nothing sets a lapsed
        // licence's status to `expired`, so the status check alone let an
        // expired licence be transferred, and the one-day floor below then
        // brought it back to life.
        if !matches!(source.status, LicenseStatus::Active) {
            return Err(crate::Error::Conflict(format!(
                "Cannot transfer license in status {:?}",
                source.status
            )));
        }
        if source.is_expired() {
            return Err(crate::Error::Conflict(format!(
                "Cannot transfer license {}: it expired at {}",
                source.id,
                source.expires_at.to_rfc3339()
            )));
        }
        if source.tenant_id == destination.identity {
            return Err(crate::Error::validation(
                "Source and destination tenant are identical",
            ));
        }
        // A reversal that was written down but has not revoked the source yet
        // — it holds no lock between its record and its revoke — is still a
        // reversal. The status check above would let the replacement through.
        if let Some((payment, kind)) =
            crate::db::repositories::license_payment_reversed_in_tx(&mut tx, source.id).await?
        {
            return Err(crate::Error::Conflict(format!(
                "Cannot transfer license {}: the payment {payment} that funded it was \
                 reversed ({kind})",
                source.id
            )));
        }

        // **The key is made here, from the locked row.** Callers used to pass
        // one in, and each chose its environment: the API from the source
        // licence, the command line from the server's configuration — so a
        // test licence transferred there got a live key on a test row. The
        // environment is the source's, the product code its product's, and
        // the prefix the RECEIVING tenant's, whoever calls.
        //
        // **Through the transaction, never the pool.** The locked source holds
        // one connection; reading the product and the branding from the pool
        // took a second and third while it waited, so as many concurrent
        // transfers as the pool has connections each held one and waited for
        // another — until every one of them hit the acquire timeout. Order:
        // lock the source, read the product, read the branding, then write.
        let product = ProductRepository::get_by_id(&mut *tx, source.product_id)
            .await?
            .ok_or_else(|| {
                crate::Error::InternalError(format!(
                    "Product {} for license {} no longer exists",
                    source.product_id, source.id
                ))
            })?;
        let environment = if source.environment == KeyEnvironment::Live.as_str() {
            KeyEnvironment::Live
        } else {
            KeyEnvironment::Test
        };
        let key_config =
            key_config_for_tenant_in(&mut *tx, base_key_config, Some(&destination.identity))
                .await?;
        // A tenant id (a UUID) is not a key segment: the key shows the default
        // segment, as `catalog::create_license` does, and the row keeps the id.
        let key_segment = destination
            .key_segment
            .clone()
            .unwrap_or_else(|| key_config.default_tenant.clone());
        let new_plaintext_key = generate_license_key(
            &key_config,
            product.key_segment(),
            environment,
            Some(&key_segment),
        );

        // Tombstone source hash + flip source row to Revoked.
        RevokedKeyRepository::insert_by_hash_in_tx(
            &mut tx,
            &source.key_hash,
            Some(source.id),
            reason,
        )
        .await?;
        source.status = LicenseStatus::Revoked;
        source.updated_at = Utc::now();
        LicenseRepository::update_in_tx(&mut tx, &source).await?;

        let mut new_license = License::with_tenant(
            destination.identity.clone(),
            &new_plaintext_key,
            source.product_id,
            source.plan_id,
            source.max_activations,
            1,
        );
        // **The source's expiry, exactly.** It was rebuilt as whole days from
        // now with a one-day floor: five hours left became a day, 29 days and
        // 23 hours became 29 days.
        new_license.expires_at = source.expires_at;
        // Carry the source's environment forward. `with_tenant` hardcodes
        // "live"; without this a transferred *test* license would silently
        // become live and leak into live listings/validation.
        new_license.environment = source.environment.clone();
        // And its seat model. `with_tenant` sets device-capped, so a hosted
        // licence became device-capped on transfer: its gateway's validations
        // started consuming activation slots it was never meant to have.
        new_license.device_capped = source.device_capped;
        // And what of the product it covers.
        new_license.scope = source.scope.clone();
        // And the vendor's facts and the units bought: a buyer receives the
        // licence that was sold, not a blank one.
        new_license.metadata = source.metadata.clone();
        new_license.quantity = source.quantity;
        LicenseRepository::create_in_tx(&mut tx, &new_license).await?;
        // And what pays for it. The subscription and the purchase were keyed
        // on the source, which is revoked above: without this a renewal
        // extended a dead licence, a cancellation suspended it, and a refund
        // revoked it a second time while the transferred one ran on unpaid.
        crate::db::repositories::copy_license_funding_in_tx(&mut tx, source.id, new_license.id)
            .await?;
        crate::webhooks::enqueue_license_event_in_tx(
            &mut tx,
            crate::models::WebhookEventType::LicenseTransferred,
            &new_license,
            None,
            None,
            None,
            None,
        )
        .await?;

        tx.commit().await?;

        Ok(TransferOutcome {
            new_license,
            new_plaintext_key,
            revoked_source_id: source_id,
        })
    }
}

/// Where a licence is transferred to.
///
/// The destination went straight into the key and the row as given. A key is
/// six underscore-separated segments, so `acme_corp` shifted every segment
/// after it, and whitespace or capitals produced a key no validation matched.
struct TransferDestination {
    /// The tenant the new licence belongs to.
    identity: String,
    /// What the key shows for it; `None` for a tenant id, which is not one.
    key_segment: Option<String>,
}

impl TransferDestination {
    /// Trimmed, then either a tenant slug or a lowercase tenant UUID.
    fn parse(raw: &str) -> Result<Self> {
        let identity = raw.trim();
        if is_valid_tenant_slug(identity) {
            return Ok(Self {
                identity: identity.to_string(),
                key_segment: Some(identity.to_string()),
            });
        }
        if looks_like_uuid(identity) && identity == identity.to_ascii_lowercase() {
            return Ok(Self {
                identity: identity.to_string(),
                key_segment: None,
            });
        }
        Err(crate::Error::validation(format!(
            "Destination tenant {raw:?} is neither a tenant slug (lowercase letters, digits \
             and dashes, no leading or trailing dash, at most {MAX_TENANT_SLUG_LEN} characters) \
             nor a lowercase tenant UUID"
        )))
    }
}

/// Result of a successful tenant transfer.
///
/// `new_plaintext_key` is the destination key, generated inside the transfer.
/// It is the caller's responsibility to surface it to the customer exactly
/// once; it is not stored anywhere.
#[derive(Debug, Clone)]
pub struct TransferOutcome {
    pub new_license: License,
    pub new_plaintext_key: String,
    pub revoked_source_id: Uuid,
}

#[cfg(test)]
mod token_lifetime_tests {
    use super::*;

    fn service() -> LicenseService {
        // Never connected: token signing touches no database.
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://unused@localhost/unused")
            .expect("lazy pool");
        LicenseService::new(pool).with_jwt_secret("token-lifetime-test-secret".to_string())
    }

    fn licence_ending_in(minutes: i64) -> License {
        let mut license = License::with_tenant(
            "acme".to_string(),
            "SAWA-TOKEN-LIFETIME-TEST",
            Uuid::new_v4(),
            Uuid::new_v4(),
            1,
            365,
        );
        license.expires_at = Utc::now() + Duration::minutes(minutes);
        license
    }

    #[tokio::test]
    async fn a_token_never_outlives_the_licence() {
        let svc = service();
        let license = licence_ending_in(10);
        let token = svc
            .generate_token_with_entitlements(&license, None, None, None, vec![], None)
            .expect("token");
        let claims = svc.verify_token(&token).expect("verifies");
        assert_eq!(claims.exp, license.expires_at.timestamp());
        assert!(claims.exp - claims.iat <= 10 * 60);
    }

    #[tokio::test]
    async fn a_long_licence_still_gets_a_day() {
        let svc = service();
        let license = licence_ending_in(60 * 24 * 30);
        let token = svc
            .generate_token_with_entitlements(&license, None, None, None, vec![], None)
            .expect("token");
        let claims = svc.verify_token(&token).expect("verifies");
        assert_eq!(claims.exp - claims.iat, 24 * 3600);
    }
}
