//! Payment integration models for storing provider configurations and product mappings
//!
//! **Secret material is encrypted at rest.** Both the provider API key/token
//! columns (`*_encrypted`) and the webhook secret columns
//! (`webhook_secret` / `webhook_hmac_key`) store AES-GCM ciphertext produced by
//! [`crate::crypto::encryption::encode_encrypted_secret`]; they are decrypted at
//! the point of use on the verification path
//! ([`crate::services::payments::PaymentProviderFactory`]). The admin update
//! handler encrypts before writing, and `get_provider` / `list_providers` never
//! return secret material (only `webhook_configured` / `*.is_some()`).
//!
//! Migration note: rows written before webhook-secret encryption was introduced
//! hold the secret in plaintext and will fail to decrypt on load. Re-set each
//! provider's webhook secret via `PUT /api/v1/admin/payments/providers/{provider}`
//! (which now encrypts it), or run a one-time backfill that reads each plaintext
//! `webhook_secret` / `webhook_hmac_key`, encrypts it with
//! `encode_encrypted_secret(encrypt(&key, plaintext, None))`, and writes it back.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Stripe configuration
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct StripeConfig {
    pub id: Uuid,
    pub enabled: bool,
    pub secret_key_encrypted: String,   // AES-GCM encrypted
    pub webhook_secret: Option<String>, // AES-GCM encrypted at rest; decrypted at use
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Paddle (Paddle Billing) configuration
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct PaddleConfig {
    pub id: Uuid,
    pub enabled: bool,
    pub secret_key_encrypted: String, // AES-GCM encrypted (Paddle API key)
    pub webhook_secret: Option<String>, // notification-destination secret; AES-GCM encrypted at rest
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Flutterwave configuration
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct FlutterwaveConfig {
    pub id: Uuid,
    pub enabled: bool,
    pub secret_key_encrypted: String,
    pub webhook_secret: Option<String>, // AES-GCM encrypted at rest; decrypted at use
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// PayPal configuration
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct PayPalConfig {
    pub id: Uuid,
    pub enabled: bool,
    pub public_key: Option<String>,
    pub secret_key_encrypted: String,
    pub webhook_secret: Option<String>, // AES-GCM encrypted at rest; decrypted at use
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Mollie configuration.
///
/// `notification_url` is not optional in practice here: Mollie is told where to
/// call back on EVERY payment rather than learning it from a dashboard, so a
/// row without one takes money and never reports it. The column is nullable
/// only so a draft row can exist before it is filled in; enabling the provider
/// without it is refused.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct MollieConfig {
    pub id: Uuid,
    pub enabled: bool,
    pub secret_key_encrypted: String,
    /// Public webhook destination URL, passed on each payment. Not secret.
    pub notification_url: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// pawaPay configuration.
///
/// One credential and nothing else. There is no webhook secret because pawaPay
/// signs its callbacks with its OWN key and serves the matching public key from
/// its API — see the `pawapay_config` migration. There is no notification URL
/// because the callback address is set once in their dashboard rather than
/// passed on each payment.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct PawaPayConfig {
    pub id: Uuid,
    pub enabled: bool,
    pub secret_key_encrypted: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// The engine owner's own payment account.
///
/// A sentinel rather than an empty string, and it starts with `@` so it cannot
/// collide with a tenant identifier.
pub const OWNER_PAYMENT_ACCOUNT: &str = "@owner";

/// Rows written before payment accounts were recorded at all.
///
/// **A mark, never a permission.** It survives on `webhook_event_logs` so a
/// redelivery of a pre-accounts event is still recognised as a duplicate,
/// whatever account it now arrives under — deduplication is the one job for
/// which "some account, we do not know which" is a sufficient answer.
///
/// Nothing may be minted, extended, suspended or revoked on the strength of it.
/// Reads that authorise scope it away: the mapping and licence-linkage rows are
/// given a real account by the backfill in `migrations.rs`, and whatever cannot
/// be derived becomes [`UNRECONCILED_PAYMENT_ACCOUNT`].
pub const LEGACY_PAYMENT_ACCOUNT: &str = "@legacy";

/// A legacy row whose collecting account could not be derived.
///
/// It matches no account, so no ISV can act on it, and it is not silently
/// treated as the owner's either — attributing somebody else's historical sale
/// to us is the same error in the opposite direction. An operator reconciles
/// these by hand; until then the row is inert.
pub const UNRECONCILED_PAYMENT_ACCOUNT: &str = "@unreconciled";

fn owner_account() -> String {
    OWNER_PAYMENT_ACCOUNT.to_string()
}

/// Webhook event log — durable fulfillment state machine (C1).
///
/// `status` is one of `processing` | `succeeded` | `failed`. The row is
/// persisted `processing` at the idempotency gate and transitioned to
/// `succeeded` ONLY inside the same transaction that makes the license +
/// pending-key durable, so a crash/rollback leaves a re-claimable
/// `processing`/`failed` row rather than an unrecoverable acknowledged one.
/// `business_key` is the cross-event idempotency key (provider purchase +
/// plan); `attempts`/`last_error` track retries.
///
/// **PII posture**: the engine holds no customer data. `payload` stores a
/// minimal non-PII projection of the provider event (price/purchase refs —
/// never the raw payload, which carries customer email/name/address), and
/// `customer_id` is no longer populated (legacy column; provider customer
/// handles live in the SaaS layer, where customer↔tenant identity belongs).
/// Nothing reads the stored payload back: provider retries re-deliver their
/// own payload and the claim upsert never updates the column.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct WebhookEventLog {
    pub id: Uuid,
    pub provider: String,
    /// The payment account the event arrived from: an ISV's tenant for a
    /// webhook URL of their own, `@owner` for the engine owner's endpoint.
    ///
    /// Every identifier a provider hands out is unique only WITHIN one account.
    /// Two ISVs can pick the same payment reference, and without this scope the
    /// first one's payment silently suppresses the second's.
    #[serde(default = "owner_account")]
    pub provider_account: String,
    pub event_id: String,
    pub event_type: String,
    pub subscription_id: Option<String>,
    /// Legacy — always `None` since PII minimisation; see struct docs.
    pub customer_id: Option<String>,
    /// Minimal non-PII projection (`{"schema":"minimal-v1", ...}`), NOT the
    /// raw provider payload.
    pub payload: serde_json::Value,
    pub processed: bool,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub business_key: Option<String>,
    #[serde(default)]
    pub attempts: i32,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub claimed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stripe_config_creation() {
        let config = StripeConfig {
            id: Uuid::new_v4(),
            enabled: true,
            secret_key_encrypted: "encrypted_key".to_string(),
            webhook_secret: Some("secret".to_string()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        assert!(config.enabled);
        assert_eq!(config.secret_key_encrypted, "encrypted_key");
    }

    #[test]
    fn test_flutterwave_config_creation() {
        let config = FlutterwaveConfig {
            id: Uuid::new_v4(),
            enabled: true,
            secret_key_encrypted: "encrypted_key".to_string(),
            webhook_secret: Some("secret".to_string()),
            created_at: Utc::now(),
            updated_at: Utc::now(),
        };

        assert!(config.enabled);
    }
}
