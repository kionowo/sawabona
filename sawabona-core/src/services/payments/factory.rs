//! Payment provider factory for instantiation and management
//!
//! **Note:** Concrete factory implementations are provided by separate `sawabona-payment-*` crates.
//! Register them at runtime using `get_provider_registry().register()`.

use sqlx::PgPool;
use tracing::debug;

use crate::error::Result;

use super::{PaymentProvider, PaymentProviderTrait, ProviderConfig};

/// Factory trait for creating payment provider instances
///
/// Concrete implementations are provided by `sawabona-payment-*` crates.
/// Example:
/// ```ignore
/// use sawabona_payment_stripe::StripeProviderFactory;
/// use sawabona_core::services::payments::get_provider_registry;
/// use std::sync::Arc;
///
/// let mut registry = get_provider_registry();
/// registry.register(Arc::new(StripeProviderFactory));
/// ```
pub trait ProviderFactory: Send + Sync {
    /// Get the provider type this factory creates
    fn provider_type(&self) -> PaymentProvider;

    /// Create a provider instance with the given config
    fn create(&self, config: ProviderConfig) -> Box<dyn PaymentProviderTrait>;
}

/// Main payment provider factory for managing registered providers
pub struct PaymentProviderFactory {
    pool: PgPool,
}

/// Which account a payment belongs to, and what to do when a tenant has none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountPolicy {
    /// Outbound. An ISV who supplied no credentials sells through us, so the
    /// engine owner's account collects. That is the arrangement, not an
    /// accident.
    FallBackToOwner,
    /// Inbound. An address with no account behind it belongs to nobody, and
    /// borrowing the owner's secret to check somebody else's signature is how
    /// one genuine event is replayed under any account name a caller invents.
    Strict,
}

/// Whether this engine is the one that takes real money.
fn engine_takes_real_money() -> bool {
    let stated = std::env::var(crate::config::ENVIRONMENT_VAR)
        .or_else(|_| std::env::var("ENVIRONMENT"))
        .unwrap_or_default();
    stated.trim().eq_ignore_ascii_case("production")
}

/// Say so when a live path is about to use a test credential.
///
/// **A warning, and deliberately not a refusal.** Before an estate opens its
/// sales, every provider on it is a sandbox one on purpose — that is how the
/// whole chain is exercised. A refusal would block exactly that work, and it
/// would land unevenly: a provider that signals sandbox by its HOST would be
/// stopped while one that signals it by a PREFIX on its key kept selling, for
/// no reason a reader could defend.
///
/// What actually protects a buyer is one step further on: a licence minted
/// through a test credential is stamped `test`, so it cannot pass for a real
/// sale. This line is so that an operator knows before a buyer does, and
/// `test_credentials` on the provider listing is so that they can ask.
fn warn_about_test_credentials(provider: PaymentProvider, instance: &dyn PaymentProviderTrait) {
    if !engine_takes_real_money() {
        return;
    }
    if instance.is_test_mode() == Some(true) {
        tracing::warn!(
            provider = %provider,
            "This engine takes real money and {provider}'s stored credential is \
             a TEST one. A buyer would pay with play money, and the licence \
             minted from it is stamped `test`. Install the live credential."
        );
    }
}

/// The refusal for an account that exists and is switched off.
fn disabled_account(provider: PaymentProvider, account: &str) -> crate::error::Error {
    crate::error::Error::ProviderDisabled(format!(
        "{provider} is configured for account {account} but disabled; it collects nothing \
         until it is enabled"
    ))
}

/// A provider, and the account it is speaking for.
pub struct ResolvedProvider {
    pub provider: Box<dyn PaymentProviderTrait>,
    /// The account both sides of the payment must name: the checkout that
    /// opens a session and the webhook that answers it.
    pub account: String,
}

impl PaymentProviderFactory {
    /// Use the collecting account recorded on the subscription. Never fall back.
    pub async fn get_provider_for_recorded_account(
        &self,
        provider: PaymentProvider,
        account: &str,
    ) -> Result<Box<dyn PaymentProviderTrait>> {
        if matches!(account, "@legacy" | "@unreconciled") || account.is_empty() {
            return Err(crate::error::Error::ProviderNotConfigured(
                "Subscription collecting account requires reconciliation".into(),
            ));
        }
        let tenant = if account == crate::models::OWNER_PAYMENT_ACCOUNT {
            None
        } else {
            Some(account)
        };
        let resolved = self
            .resolve_for_account(provider, tenant, AccountPolicy::Strict)
            .await?
            .ok_or_else(|| {
                crate::error::Error::ProviderNotConfigured(
                    "Recorded collecting account is not configured".into(),
                )
            })?;
        if resolved.account != account {
            return Err(crate::error::Error::ProviderNotConfigured(
                "Recorded collecting account mismatch".into(),
            ));
        }
        Ok(resolved.provider)
    }
    /// Resolve the provider AND the account it collects for, from one decision.
    ///
    /// Two callers deciding the account separately is how they come to
    /// disagree: one falls back to the owner, the other does not, and a
    /// checkout is then recorded under an account the webhook will never name.
    /// So the account and its credentials come out of ONE read of ONE row —
    /// not a settled account followed by a second, fallback-enabled load of
    /// its key, which is a different way for the two to disagree.
    ///
    /// `Ok(None)` means no account is configured at this address, and only
    /// under [`AccountPolicy::Strict`]. A database that cannot answer is `Err`,
    /// never the owner: an error is not a fact about who collects.
    ///
    /// **For collecting money.** A disabled account is refused with
    /// [`Error::ProviderDisabled`](crate::error::Error::ProviderDisabled). The
    /// row was returned whatever its `enabled` said, so a configuration stored
    /// disabled — no signing secret, or switched off by its owner — still opened
    /// checkouts whose payments nothing could confirm. The read prefers the
    /// tenant's own row, so a disabled tenant account never falls back to the
    /// owner's either.
    pub async fn resolve_for_account(
        &self,
        provider_type: PaymentProvider,
        tenant: Option<&str>,
        policy: AccountPolicy,
    ) -> Result<Option<ResolvedProvider>> {
        self.resolve(provider_type, tenant, policy, false).await
    }

    /// [`Self::resolve_for_account`] for money already taken: a webhook
    /// confirming, refunding or cancelling a payment. A disabled account is
    /// still answered, because switching an account off stops new payments and
    /// must not strand the ones it already collected — their licence, their
    /// refund, their cancellation. Same row, same no-fallback rule.
    pub async fn resolve_for_settlement(
        &self,
        provider_type: PaymentProvider,
        tenant: Option<&str>,
        policy: AccountPolicy,
    ) -> Result<Option<ResolvedProvider>> {
        self.resolve(provider_type, tenant, policy, true).await
    }

    async fn resolve(
        &self,
        provider_type: PaymentProvider,
        tenant: Option<&str>,
        policy: AccountPolicy,
        accept_disabled: bool,
    ) -> Result<Option<ResolvedProvider>> {
        use crate::db::repositories::resolve_account_config;

        let factory = {
            let registry = super::registry::get_provider_registry();
            registry.get_factory(provider_type)
        }
        .ok_or_else(|| {
            crate::error::Error::InternalError(format!(
                "Provider {:?} not registered",
                provider_type
            ))
        })?;

        // **One read, one row.** The account and the credentials come out of the
        // same statement, so nothing can delete the tenant's configuration
        // between settling the account and loading its key — which used to pair
        // an ISV's account name with the engine owner's secret. Selecting the
        // account and then calling a fallback-enabled getter is exactly the
        // sequence that hole lived in; there is no second read here to fall
        // back.
        //
        // The fallback is still a real rule, and it is still only the OUTBOUND
        // one — it is expressed inside the statement (`allow_owner_fallback`)
        // rather than as a decision taken afterwards.
        let Some(row) = resolve_account_config(
            &self.pool,
            provider_type,
            tenant,
            policy == AccountPolicy::FallBackToOwner,
        )
        .await?
        else {
            return Ok(None);
        };
        if !row.enabled && !accept_disabled {
            return Err(disabled_account(provider_type, &row.account));
        }
        let account = row.account.clone();
        let config = Self::config_from_row(provider_type, row)?;
        let instance = factory.create(config);
        if !accept_disabled {
            warn_about_test_credentials(provider_type, instance.as_ref());
        }
        Ok(Some(ResolvedProvider {
            provider: instance,
            account,
        }))
    }
}

impl PaymentProviderFactory {
    /// Create a new payment provider factory
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Get a specific provider instance, on the ENGINE OWNER's account.
    pub async fn get_provider(
        &self,
        provider_type: PaymentProvider,
    ) -> Result<Box<dyn PaymentProviderTrait>> {
        self.get_provider_for(provider_type, None).await
    }

    /// Get a provider instance on `tenant`'s own payment account.
    ///
    /// **Whose account collects the money.** Every purchase used to settle into
    /// one account — ours — because the configuration was read with `LIMIT 1`.
    /// That is right while we are the only vendor and wrong the moment an ISV
    /// protects their own application: their customers would pay us.
    ///
    /// An ISV that has supplied their own credentials gets them here, so the
    /// money goes straight to them and no funds ever pass through us. Anyone
    /// else falls back to the owner's, which is what every deployment had
    /// before this existed.
    ///
    /// **For collecting money**: a disabled account is refused, and a tenant
    /// whose own row is disabled does not fall back to the owner's.
    pub async fn get_provider_for(
        &self,
        provider_type: PaymentProvider,
        tenant: Option<&str>,
    ) -> Result<Box<dyn PaymentProviderTrait>> {
        self.build_provider(provider_type, tenant, true, false)
            .await
    }

    /// [`Self::get_provider_for`] for money already taken — reading back a
    /// receipt, a payment's mode. A disabled account still answers, for the
    /// reason given on [`Self::resolve_for_settlement`].
    pub async fn get_provider_for_settlement(
        &self,
        provider_type: PaymentProvider,
        tenant: Option<&str>,
    ) -> Result<Box<dyn PaymentProviderTrait>> {
        self.build_provider(provider_type, tenant, true, true).await
    }

    /// The account itself, for looking after it — taking our intake off it when
    /// its configuration is removed. Enabled or not, and never another
    /// account's: with a tenant named, only that tenant's own row.
    pub async fn get_provider_for_maintenance(
        &self,
        provider_type: PaymentProvider,
        tenant: Option<&str>,
    ) -> Result<Box<dyn PaymentProviderTrait>> {
        self.build_provider(provider_type, tenant, false, true)
            .await
    }

    async fn build_provider(
        &self,
        provider_type: PaymentProvider,
        tenant: Option<&str>,
        allow_owner_fallback: bool,
        accept_disabled: bool,
    ) -> Result<Box<dyn PaymentProviderTrait>> {
        debug!("Getting provider: {:?}", provider_type);

        // The guard is released BEFORE the await. `get_factory` hands back a
        // cloned Arc, so nothing needs the lock afterwards — and holding a lock
        // across an await blocks every other caller of the registry on whatever
        // the configuration read is waiting for.
        let factory = {
            let registry = super::registry::get_provider_registry();
            registry.get_factory(provider_type)
        }
        .ok_or_else(|| {
            crate::error::Error::InternalError(format!(
                "Provider {:?} not registered",
                provider_type
            ))
        })?;

        let config = self
            .load_provider_config_for(provider_type, tenant, allow_owner_fallback, accept_disabled)
            .await?;
        let instance = factory.create(config);
        if !accept_disabled {
            warn_about_test_credentials(provider_type, instance.as_ref());
        }
        Ok(instance)
    }

    /// Get the active provider (tries registered providers in order)
    pub async fn get_active_provider(&self) -> Result<Box<dyn PaymentProviderTrait>> {
        debug!("Getting active provider");

        // Every factory taken under the lock, which is then released; the
        // configuration reads that follow must not hold it.
        let factories: Vec<_> = {
            let registry = super::registry::get_provider_registry();
            PaymentProvider::ALL
                .iter()
                .map(|p| (*p, registry.get_factory(*p)))
                .collect()
        };
        for (provider_type, factory) in factories {
            if let Ok(config) = self
                .load_provider_config_for(provider_type, None, true, true)
                .await
            {
                if config.enabled {
                    if let Some(factory) = factory {
                        return Ok(factory.create(config));
                    }
                }
            }
        }

        Err(crate::error::Error::InternalError(
            "No payment provider configured".to_string(),
        ))
    }

    /// List all available providers
    pub async fn list_providers(&self) -> Result<Vec<Box<dyn PaymentProviderTrait>>> {
        debug!("Listing all providers");

        let factories: Vec<_> = {
            let registry = super::registry::get_provider_registry();
            PaymentProvider::ALL
                .iter()
                .map(|p| (*p, registry.get_factory(*p)))
                .collect()
        };
        let mut providers: Vec<Box<dyn PaymentProviderTrait>> = Vec::new();

        for (provider_type, factory) in factories {
            if let Ok(config) = self
                .load_provider_config_for(provider_type, None, true, true)
                .await
            {
                if config.enabled {
                    if let Some(factory) = factory {
                        providers.push(factory.create(config));
                    }
                }
            }
        }

        Ok(providers)
    }

    /// The configuration that applies to `tenant`, falling back to the engine
    /// owner's — the OUTBOUND rule, for the callers that only need credentials.
    ///
    /// One read, then [`Self::config_from_row`]. It used to be a match with one
    /// arm per provider, each repeating the same decrypt-and-assemble by hand:
    /// five copies of one procedure, and the Mollie arm had already drifted
    /// (its own `test_mode` rule) where the drift was deliberate. The
    /// difference between providers is which COLUMN exists, which is a fact
    /// about the table and now lives in the read.
    async fn load_provider_config_for(
        &self,
        provider: PaymentProvider,
        tenant: Option<&str>,
        allow_owner_fallback: bool,
        accept_disabled: bool,
    ) -> Result<ProviderConfig> {
        use crate::db::repositories::resolve_account_config;

        let Some(row) =
            resolve_account_config(&self.pool, provider, tenant, allow_owner_fallback).await?
        else {
            return Err(crate::error::Error::ProviderNotConfigured(format!(
                "{provider:?} not configured"
            )));
        };
        if !row.enabled && !accept_disabled {
            return Err(disabled_account(provider, &row.account));
        }
        Self::config_from_row(provider, row)
    }

    /// Build a provider's configuration from the exact row it was read from.
    ///
    /// Takes the row, never a pool: whoever holds a row has already decided
    /// whose account it is, and re-reading here is what let a deletion between
    /// the two reads pair one account's name with another's key.
    fn config_from_row(
        provider: PaymentProvider,
        row: crate::db::repositories::AccountConfig,
    ) -> Result<ProviderConfig> {
        use crate::crypto::encryption::{decode_encrypted_secret, decrypt_at_rest};

        if row.secret_key_encrypted.is_empty() {
            return Err(crate::error::Error::ProviderNotConfigured(format!(
                "{provider:?} has no API key set"
            )));
        }
        let cipher = decode_encrypted_secret(&row.secret_key_encrypted).map_err(|e| {
            crate::error::Error::InternalError(format!(
                "Failed to decode {provider:?} API key: {e}"
            ))
        })?;
        let api_key_bytes = decrypt_at_rest(&cipher, None).map_err(|e| {
            crate::error::Error::InternalError(format!(
                "Failed to decrypt {provider:?} API key: {e}"
            ))
        })?;
        let api_key = String::from_utf8(api_key_bytes).map_err(|e| {
            crate::error::Error::InternalError(format!(
                "Invalid UTF-8 in {provider:?} API key: {e}"
            ))
        })?;

        // Mollie serves test and live from ONE host, so the key is the only
        // thing that says which account this is. Reading it rather than
        // trusting a stored flag is what keeps a test payment from minting a
        // live licence. Everyone else separates the two by credential at the
        // provider.
        let test_mode = match provider {
            PaymentProvider::Mollie => api_key.starts_with("test_"),
            _ => true,
        };

        Ok(ProviderConfig {
            enabled: row.enabled,
            api_key,
            // Mollie signs nothing; its webhooks are verified by reading the
            // payment back over the same key. The column does not exist, so the
            // read returns None and nothing has to remember the exception here.
            webhook_secret: decrypt_webhook_secret(&row.webhook_secret, "webhook secret")?,
            test_mode,
            merchant_account: None,
            base_url: Self::base_url_override(provider),
            notification_url: row.notification_url,
        })
    }

    /// Read a per-provider base-URL override from the environment.
    ///
    /// Recognised vars: `SAWABONA_PAYMENT__<PROVIDER>__BASE_URL`
    /// (e.g. `SAWABONA_PAYMENT__STRIPE__BASE_URL`). Returns `None` when unset
    /// or empty, in which case the provider crate's compiled-in default is used.
    pub fn base_url_override(provider: PaymentProvider) -> Option<String> {
        let key = match provider {
            PaymentProvider::Stripe => "SAWABONA_PAYMENT__STRIPE__BASE_URL",
            PaymentProvider::Flutterwave => "SAWABONA_PAYMENT__FLUTTERWAVE__BASE_URL",
            PaymentProvider::PayPal => "SAWABONA_PAYMENT__PAYPAL__BASE_URL",
            PaymentProvider::Paddle => "SAWABONA_PAYMENT__PADDLE__BASE_URL",
            PaymentProvider::Mollie => "SAWABONA_PAYMENT__MOLLIE__BASE_URL",
            PaymentProvider::PawaPay => "SAWABONA_PAYMENT__PAWAPAY__BASE_URL",
        };
        std::env::var(key).ok().filter(|s| !s.is_empty())
    }
}

/// Decrypt an at-rest webhook secret (ciphertext produced by
/// `encode_encrypted_secret`) into its plaintext for the verification path.
/// Webhook secrets are stored encrypted exactly like provider API keys; this is
/// the read-path counterpart of the encryption done in the admin update handler.
/// The key is selected from the keyring by the ciphertext's stamped version
/// ([`decrypt_at_rest`]), so secrets written under a rotated-out key still
/// decrypt. An empty / absent column yields `None`.
fn decrypt_webhook_secret(stored: &Option<String>, label: &str) -> Result<Option<String>> {
    use crate::crypto::encryption::{decode_encrypted_secret, decrypt_at_rest};
    match stored {
        Some(s) if !s.is_empty() => {
            let cipher = decode_encrypted_secret(s).map_err(|e| {
                crate::error::Error::InternalError(format!("Failed to decode {label}: {e}"))
            })?;
            let bytes = decrypt_at_rest(&cipher, None).map_err(|e| {
                crate::error::Error::InternalError(format!("Failed to decrypt {label}: {e}"))
            })?;
            let plain = String::from_utf8(bytes).map_err(|e| {
                crate::error::Error::InternalError(format!("Invalid UTF-8 in {label}: {e}"))
            })?;
            Ok(Some(plain))
        }
        _ => Ok(None),
    }
}
