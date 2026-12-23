//! Payment configuration and mapping repository

use chrono::{DateTime, Utc};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::error::Result;
use crate::models::{
    FlutterwaveConfig, MollieConfig, PaddleConfig, PawaPayConfig, PayPalConfig, StripeConfig,
    WebhookEventLog,
};
use crate::services::PaymentProvider;

/// Get Stripe configuration
pub async fn get_stripe_config(pool: &PgPool) -> Result<Option<StripeConfig>> {
    get_stripe_config_for(pool, None).await
}

/// The stripe configuration that applies to `tenant`, falling back to the
/// engine owner's.
///
/// **Why the fallback and not a hard miss.** The owner's row is the one every
/// existing deployment has, and it is the right answer for every product we
/// sell ourselves. An ISV that has supplied their own account gets theirs, so
/// their customers' money settles with them and never passes through us.
/// Falling back means adding this column changed nothing for anyone until an
/// ISV row exists.
pub async fn get_stripe_config_for(
    pool: &PgPool,
    tenant: Option<&str>,
) -> Result<Option<StripeConfig>> {
    if let Some(tenant) = tenant {
        let own = sqlx::query_as::<_, StripeConfig>(
            "SELECT id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at \
             FROM stripe_config WHERE tenant_id = $1",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await?;
        if own.is_some() {
            return Ok(own);
        }
    }
    let config = sqlx::query_as::<_, StripeConfig>(
        "SELECT id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at \
         FROM stripe_config WHERE tenant_id IS NULL LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;

    Ok(config)
}

/// Get Paddle configuration
pub async fn get_paddle_config(pool: &PgPool) -> Result<Option<PaddleConfig>> {
    get_paddle_config_for(pool, None).await
}

/// The paddle configuration that applies to `tenant`, falling back to the
/// engine owner's.
///
/// **Why the fallback and not a hard miss.** The owner's row is the one every
/// existing deployment has, and it is the right answer for every product we
/// sell ourselves. An ISV that has supplied their own account gets theirs, so
/// their customers' money settles with them and never passes through us.
/// Falling back means adding this column changed nothing for anyone until an
/// ISV row exists.
pub async fn get_paddle_config_for(
    pool: &PgPool,
    tenant: Option<&str>,
) -> Result<Option<PaddleConfig>> {
    if let Some(tenant) = tenant {
        let own = sqlx::query_as::<_, PaddleConfig>(
            "SELECT id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at \
             FROM paddle_config WHERE tenant_id = $1",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await?;
        if own.is_some() {
            return Ok(own);
        }
    }
    let config = sqlx::query_as::<_, PaddleConfig>(
        "SELECT id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at \
         FROM paddle_config WHERE tenant_id IS NULL LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;

    Ok(config)
}

/// Get Flutterwave configuration
pub async fn get_flutterwave_config(pool: &PgPool) -> Result<Option<FlutterwaveConfig>> {
    get_flutterwave_config_for(pool, None).await
}

/// The flutterwave configuration that applies to `tenant`, falling back to the
/// engine owner's.
///
/// **Why the fallback and not a hard miss.** The owner's row is the one every
/// existing deployment has, and it is the right answer for every product we
/// sell ourselves. An ISV that has supplied their own account gets theirs, so
/// their customers' money settles with them and never passes through us.
/// Falling back means adding this column changed nothing for anyone until an
/// ISV row exists.
pub async fn get_flutterwave_config_for(
    pool: &PgPool,
    tenant: Option<&str>,
) -> Result<Option<FlutterwaveConfig>> {
    if let Some(tenant) = tenant {
        let own = sqlx::query_as::<_, FlutterwaveConfig>(
            "SELECT id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at \
             FROM flutterwave_config WHERE tenant_id = $1",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await?;
        if own.is_some() {
            return Ok(own);
        }
    }
    let config = sqlx::query_as::<_, FlutterwaveConfig>(
        "SELECT id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at \
         FROM flutterwave_config WHERE tenant_id IS NULL LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;

    Ok(config)
}

/// Update Stripe configuration
pub async fn update_stripe_config(pool: &PgPool, config: &StripeConfig) -> Result<()> {
    sqlx::query(
        // Conflict on the OWNER row, not on ((true)). The singleton index the
        // old target relied on is gone: with it in place an ISV's own
        // configuration could not exist at all, because the table was
        // constrained to exactly one row.
        "INSERT INTO stripe_config (id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT ((tenant_id IS NULL)) WHERE tenant_id IS NULL DO UPDATE SET
         enabled = $2, secret_key_encrypted = $3, webhook_secret = $4, updated_at = $6"
    )
    .bind(config.id)
    .bind(config.enabled)
    .bind(&config.secret_key_encrypted)
    .bind(&config.webhook_secret)
    .bind(config.created_at)
    .bind(config.updated_at)
    .execute(pool)
    .await?;

    Ok(())
}

/// Store an ISV's OWN Stripe credentials, so their customers pay them directly.
///
/// Separate from [`update_stripe_config`] rather than a flag on it: that one
/// writes the engine owner's row and conflicts on "the row with no tenant",
/// which is a different uniqueness rule. Merging them would need a runtime
/// branch inside one SQL statement, and getting it wrong writes an ISV's key
/// over ours.
///
/// The secret arrives already encrypted, exactly as the owner path receives it
/// — this function never sees a plaintext key and cannot leak one in a log.
/// Where an ISV's own credentials for `provider` live.
///
/// One list, so a provider added to the engine cannot end up with a read path
/// and no write path — which is exactly what happened: every provider could
/// already be READ per tenant, and only Stripe could be written. An ISV who
/// brought their own Flutterwave account had nowhere to put it.
///
/// Safe in `format!`: the value is a compile-time literal chosen by a match on
/// an enum, never user input.
pub fn provider_config_table(provider: PaymentProvider) -> &'static str {
    match provider {
        PaymentProvider::Stripe => "stripe_config",
        PaymentProvider::Flutterwave => "flutterwave_config",
        PaymentProvider::PayPal => "paypal_config",
        PaymentProvider::Paddle => "paddle_config",
        PaymentProvider::Mollie => "mollie_config",
        PaymentProvider::PawaPay => "pawapay_config",
    }
}

/// Whose account collects for a product.
///
/// A product belongs to whoever sells it, and a price mapped to that product is
/// issued by the account that will take the money for it. Derived here rather
/// than passed in, so an operator mapping a price cannot label it with somebody
/// else's account by mistake.
pub async fn payment_account_for_product(
    pool: &PgPool,
    provider: PaymentProvider,
    product_id: Uuid,
    default_tenant: &str,
) -> Result<String> {
    use crate::models::OWNER_PAYMENT_ACCOUNT;

    let owner: Option<(String,)> = sqlx::query_as("SELECT tenant_id FROM products WHERE id = $1")
        .bind(product_id)
        .fetch_optional(pool)
        .await?;
    let Some((owner,)) = owner else {
        return Ok(OWNER_PAYMENT_ACCOUNT.to_string());
    };
    if owner == default_tenant {
        return Ok(OWNER_PAYMENT_ACCOUNT.to_string());
    }
    Ok(configured_payment_account(pool, provider, Some(&owner))
        .await?
        .unwrap_or_else(|| OWNER_PAYMENT_ACCOUNT.to_string()))
}

/// Which payment account is configured for a tenant — exactly, with no fallback.
///
/// Both sides of a payment ask this, and they must agree: the checkout that
/// opens a session and the webhook that answers it have to name the same
/// account, or the intent cannot be found when the money lands.
///
/// **A webhook may not borrow another account's credentials.** Reading
/// configuration falls back to the engine owner's row when a tenant has none,
/// and for choosing where to send a customer that is right: an ISV who has
/// supplied nothing sells through us. For an INBOUND webhook it is a hole. The
/// signature would then be checked against the owner's secret whatever tenant
/// the URL named, so one genuine owner-signed event, replayed at
/// `/webhooks/stripe/t/<anything>`, verifies under any account name a caller
/// invents — and every scope-aware guard downstream treats each name as a new
/// account, so each replay mints again.
///
/// `None` means "this URL belongs to nobody": refuse it, do not fall back.
///
/// The answer is also the account itself, taken from the row that exists rather
/// than from the URL segment that asked. Those are the same string when the
/// tenant is configured, and only then.
pub async fn configured_payment_account(
    pool: &PgPool,
    provider: PaymentProvider,
    tenant: Option<&str>,
) -> Result<Option<String>> {
    let table = provider_config_table(provider);
    match tenant {
        Some(tenant) => {
            let found: Option<(String,)> = sqlx::query_as(&format!(
                "SELECT tenant_id FROM {table} WHERE tenant_id = $1"
            ))
            .bind(tenant)
            .fetch_optional(pool)
            .await?;
            Ok(found.map(|(t,)| t))
        }
        None => {
            let found: Option<(Uuid,)> = sqlx::query_as(&format!(
                "SELECT id FROM {table} WHERE tenant_id IS NULL LIMIT 1"
            ))
            .fetch_optional(pool)
            .await?;
            Ok(found.map(|_| crate::models::OWNER_PAYMENT_ACCOUNT.to_string()))
        }
    }
}

/// The account that collects, and the credentials it owns, from ONE read.
///
/// **Why one read and not two.** Choosing the account and loading its
/// credentials used to be two statements: `configured_payment_account` settled
/// the account exactly, then the credentials were loaded through a getter that
/// falls back to the engine owner's row. Between the two, a tenant's
/// configuration can be deleted — an ISV offboarding, an operator correcting a
/// row — and the second read then answers with OUR key while the first had
/// already answered with THEIR account name. The result is the pairing this
/// whole scheme exists to prevent: a payment stamped `isv-acme`, opened on the
/// engine owner's Stripe account. On the inbound side the same pairing checks
/// an ISV-addressed signature against the owner's secret.
///
/// One statement cannot straddle that deletion. The row it returns is the row
/// the account name came from, so the two can never describe different things.
///
/// `allow_owner_fallback` is the outbound rule — an ISV who supplied no
/// credentials sells through us — expressed inside the same statement rather
/// than as a second lookup. Inbound passes `false`: an address with no account
/// behind it belongs to nobody.
///
/// `Ok(None)` means nothing is configured for this address. An unreadable
/// database is `Err`, never the owner.
#[derive(Debug, Clone)]
pub struct AccountConfig {
    /// Whose account this is: the tenant's own id, or `@owner`.
    pub account: String,
    pub enabled: bool,
    pub secret_key_encrypted: String,
    /// Absent for a provider with no such column (Mollie signs nothing).
    pub webhook_secret: Option<String>,
    /// Mollie only; nobody else has the column.
    pub notification_url: Option<String>,
}

pub async fn resolve_account_config(
    pool: &PgPool,
    provider: PaymentProvider,
    tenant: Option<&str>,
    allow_owner_fallback: bool,
) -> Result<Option<AccountConfig>> {
    use crate::models::OWNER_PAYMENT_ACCOUNT;

    let table = provider_config_table(provider);
    // Which extra column this provider's table actually has, asked as a
    // property rather than decided from its name. Mollie carries a
    // `notification_url` nobody else has; pawaPay carries neither that nor a
    // secret. Same shape as the upsert's.
    let extra_col = if provider.needs_notification_url() {
        "notification_url"
    } else if provider.stores_webhook_secret() {
        "webhook_secret"
    } else {
        "NULL::text"
    };

    // `own DESC` prefers the tenant's own row over the owner's, so the fallback
    // fires only where the tenant genuinely has none — the same rule the
    // per-provider getters apply, decided here in the read that returns the row.
    let row: Option<(Option<String>, bool, String, Option<String>)> = sqlx::query_as(&format!(
        "SELECT tenant_id, enabled, secret_key_encrypted, {extra_col} \
           FROM {table} \
          WHERE ($1::text IS NOT NULL AND tenant_id = $1) \
             OR ($2 AND tenant_id IS NULL) \
          ORDER BY (tenant_id IS NOT NULL) DESC \
          LIMIT 1"
    ))
    .bind(tenant)
    // The shared address (`tenant` absent) asks about the owner's row itself,
    // so it is not a fallback there and must be readable under Strict.
    .bind(allow_owner_fallback || tenant.is_none())
    .fetch_optional(pool)
    .await?;

    Ok(
        row.map(|(tenant_id, enabled, secret_key_encrypted, extra)| {
            // Which of the two the extra column held — decided by the same
            // property that chose it above, so the read and the write cannot
            // disagree about what was selected. A provider with neither gets
            // None for both, which is what it has.
            let (webhook_secret, notification_url) = if provider.needs_notification_url() {
                (None, extra)
            } else if provider.stores_webhook_secret() {
                (extra, None)
            } else {
                (None, None)
            };
            AccountConfig {
                // Taken from the row that exists, never from the segment that
                // asked. Those are the same string only when the tenant is
                // configured — which is the whole point of reading it back.
                account: tenant_id.unwrap_or_else(|| OWNER_PAYMENT_ACCOUNT.to_string()),
                enabled,
                secret_key_encrypted,
                webhook_secret,
                notification_url,
            }
        }),
    )
}

/// Store an ISV's OWN credentials for any provider, so their customers' money
/// settles with them.
///
/// Separate from the per-provider `update_*_config` functions rather than a flag
/// on them: those write the engine owner's row and conflict on "the row with no
/// tenant", which is a different uniqueness rule. Merging them would need a
/// runtime branch inside one SQL statement, and getting it wrong writes an ISV's
/// key over ours.
///
/// The secret arrives already encrypted, exactly as the owner path receives it —
/// this function never sees a plaintext key and cannot leak one in a log.
///
/// `webhook_secret` and `notification_url` are ignored where the provider has no
/// such column. Mollie signs nothing and is told its callback URL per payment;
/// everyone else signs and learns their callback from their own dashboard. That
/// difference is a column, not a caller's problem.
pub async fn upsert_tenant_provider_config(
    pool: &PgPool,
    provider: PaymentProvider,
    tenant: &str,
    enabled: bool,
    secret_key_encrypted: &str,
    webhook_secret: Option<&str>,
    notification_url: Option<&str>,
) -> Result<()> {
    upsert_tenant_provider_config_confirmed(
        pool,
        provider,
        tenant,
        enabled,
        secret_key_encrypted,
        webhook_secret,
        notification_url,
        None,
    )
    .await
}

/// [`upsert_tenant_provider_config`], also storing an operator's confirmation
/// of a hand-configured callback — the URL they confirmed — for a provider
/// whose readiness is [`CallbackReadiness::OperatorConfirmed`]. `None` keeps a
/// confirmation already stored, like the secret.
///
/// [`CallbackReadiness::OperatorConfirmed`]: crate::services::payments::CallbackReadiness::OperatorConfirmed
#[allow(clippy::too_many_arguments)]
pub async fn upsert_tenant_provider_config_confirmed(
    pool: &PgPool,
    provider: PaymentProvider,
    tenant: &str,
    enabled: bool,
    secret_key_encrypted: &str,
    webhook_secret: Option<&str>,
    notification_url: Option<&str>,
    callback_confirmed_url: Option<&str>,
) -> Result<()> {
    let table = provider_config_table(provider);
    // **A save with no new secret KEEPS the stored one.**
    //
    // A provider reveals a signing secret once, at creation, so there is no way
    // back to it. Writing NULL over it on an ordinary re-save — rotating an API
    // key, flipping `enabled` — left the engine holding nothing, and every
    // delivery from then on failed its signature check while the page said
    // "your credentials were verified when they were saved". Seen on 2026-08-20
    // during an end-to-end run: four webhooks in a row answered 400 and no
    // licence would ever have been issued again.
    //
    // COALESCE on EXCLUDED, so an explicitly supplied secret still replaces the
    // old one — what is refused is erasing by omission.
    //
    // Which extra column this table has, asked as a property of the provider.
    // Mollie carries a `notification_url` nobody else has; pawaPay carries
    // NEITHER — it signs with its own key and is told nothing per payment — so
    // its statement names no extra column at all rather than a NULL for one
    // that does not exist.
    let extra: Option<(&str, Option<&str>)> = if provider.needs_notification_url() {
        Some(("notification_url", notification_url))
    } else if provider.callback_readiness()
        == crate::services::payments::CallbackReadiness::OperatorConfirmed
    {
        Some(("callback_confirmed_url", callback_confirmed_url))
    } else if provider.stores_webhook_secret() {
        Some(("webhook_secret", webhook_secret))
    } else {
        None
    };

    match extra {
        Some((extra_col, extra_val)) => {
            sqlx::query(&format!(
                "INSERT INTO {table} \
                     (id, tenant_id, enabled, secret_key_encrypted, {extra_col}, created_at, updated_at) \
                 VALUES (gen_random_uuid(), $1, $2, $3, $4, NOW(), NOW()) \
                 ON CONFLICT (tenant_id) WHERE tenant_id IS NOT NULL DO UPDATE SET \
                     enabled = $2, secret_key_encrypted = $3, \
                     {extra_col} = COALESCE(EXCLUDED.{extra_col}, {table}.{extra_col}), \
                     updated_at = NOW()"
            ))
            .bind(tenant)
            .bind(enabled)
            .bind(secret_key_encrypted)
            .bind(extra_val)
            .execute(pool)
            .await?;
        }
        None => {
            sqlx::query(&format!(
                "INSERT INTO {table} \
                     (id, tenant_id, enabled, secret_key_encrypted, created_at, updated_at) \
                 VALUES (gen_random_uuid(), $1, $2, $3, NOW(), NOW()) \
                 ON CONFLICT (tenant_id) WHERE tenant_id IS NOT NULL DO UPDATE SET \
                     enabled = $2, secret_key_encrypted = $3, updated_at = NOW()"
            ))
            .bind(tenant)
            .bind(enabled)
            .bind(secret_key_encrypted)
            .execute(pool)
            .await?;
        }
    }
    Ok(())
}

/// Forget an ISV's credentials for one provider. Their products then settle into
/// the engine owner's account again, which is the only other account there is —
/// so this is an offboarding step, not a cleanup.
pub async fn delete_tenant_provider_config(
    pool: &PgPool,
    provider: PaymentProvider,
    tenant: &str,
) -> Result<bool> {
    let table = provider_config_table(provider);
    let r = sqlx::query(&format!("DELETE FROM {table} WHERE tenant_id = $1"))
        .bind(tenant)
        .execute(pool)
        .await?;
    Ok(r.rows_affected() > 0)
}

/// One provider an ISV has set up, as anyone but the ISV may see it.
///
/// **No secret, not even encrypted.** The question this answers is "what is
/// configured", and a caller that can ask it is not a caller that may read a
/// key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TenantProviderSummary {
    pub provider: String,
    pub enabled: bool,
    /// True when a signing secret is stored. Whether the intake will verify is
    /// a real question with a yes/no answer; the secret itself is not.
    pub has_webhook_secret: bool,
}

/// Which payment providers an ISV has credentials for.
///
/// Nothing could ask this before. Every write path existed — five tables, one
/// upsert, one delete — and no read, so an ISV console could offer to change a
/// provider without being able to show which one was in use, and nothing could
/// count them.
/// The callback URL an operator confirmed for this tenant's account, where
/// the provider needs one confirmed; `None` otherwise or when none is stored.
pub async fn stored_callback_confirmation(
    pool: &PgPool,
    provider: PaymentProvider,
    tenant: &str,
) -> Result<Option<String>> {
    if provider.callback_readiness()
        != crate::services::payments::CallbackReadiness::OperatorConfirmed
    {
        return Ok(None);
    }
    let table = provider_config_table(provider);
    let row: Option<(Option<String>,)> = sqlx::query_as(&format!(
        "SELECT callback_confirmed_url FROM {table} WHERE tenant_id = $1"
    ))
    .bind(tenant)
    .fetch_optional(pool)
    .await?;
    Ok(row.and_then(|(url,)| url))
}

pub async fn list_tenant_provider_configs(
    pool: &PgPool,
    tenant: &str,
) -> Result<Vec<TenantProviderSummary>> {
    let mut out = Vec::new();
    for &provider in PaymentProvider::ALL {
        let table = provider_config_table(provider);
        // A provider that holds no signing secret has no such column, and
        // asking for it is an error rather than an empty answer.
        let secret_col = if provider.stores_webhook_secret() {
            "webhook_secret"
        } else {
            "NULL::text"
        };
        let row: Option<(bool, Option<String>)> = sqlx::query_as(&format!(
            "SELECT enabled, {secret_col} FROM {table} WHERE tenant_id = $1"
        ))
        .bind(tenant)
        .fetch_optional(pool)
        .await?;
        if let Some((enabled, secret)) = row {
            out.push(TenantProviderSummary {
                provider: provider.to_string(),
                enabled,
                has_webhook_secret: secret.map(|s| !s.trim().is_empty()).unwrap_or(false),
            });
        }
    }
    Ok(out)
}

/// One tenant's configuration for one provider, with every secret reduced to
/// whether it is set.
///
/// What a console needs to redraw the form it saved: whether the account is
/// on, whether a key and a signing secret are stored, and the public fields a
/// provider has (a callback URL). A caller allowed to ask this is not a caller
/// allowed to read a key, so no secret leaves, encrypted or otherwise.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct TenantProviderView {
    pub provider: String,
    pub enabled: bool,
    /// An API key is stored (always, for a row that exists — the column is
    /// required — but said rather than implied).
    pub has_secret_key: bool,
    /// A webhook signing secret is stored. Named as the operator view names it.
    pub webhook_configured: bool,
    /// Where the provider is told to call back, for a provider that is told.
    pub notification_url: Option<String>,
    /// The callback URL an operator confirmed, for a provider configured by hand.
    pub callback_confirmed_url: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// [`TenantProviderView`] for `tenant` and `provider`; `None` when the tenant
/// has no row for that provider. Never reads the engine owner's NULL row.
pub async fn get_tenant_provider_view(
    pool: &PgPool,
    provider: PaymentProvider,
    tenant: &str,
) -> Result<Option<TenantProviderView>> {
    let table = provider_config_table(provider);
    // Each table has only the columns its provider uses; one that is absent
    // is selected as NULL rather than asked for and refused.
    let secret_col = if provider.stores_webhook_secret() {
        "webhook_secret"
    } else {
        "NULL::text"
    };
    let notification_col = if provider.needs_notification_url() {
        "notification_url"
    } else {
        "NULL::text"
    };
    let confirmed_col = if provider.callback_readiness()
        == crate::services::payments::CallbackReadiness::OperatorConfirmed
    {
        "callback_confirmed_url"
    } else {
        "NULL::text"
    };
    #[allow(clippy::type_complexity)]
    let row: Option<(
        bool,
        bool,
        Option<String>,
        Option<String>,
        Option<String>,
        chrono::DateTime<chrono::Utc>,
        chrono::DateTime<chrono::Utc>,
    )> = sqlx::query_as(&format!(
        "SELECT enabled, LENGTH(TRIM(secret_key_encrypted)) > 0, {secret_col}, \
                {notification_col}, {confirmed_col}, created_at, updated_at \
         FROM {table} WHERE tenant_id = $1"
    ))
    .bind(tenant)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(
            enabled,
            has_secret_key,
            secret,
            notification_url,
            callback_confirmed_url,
            created_at,
            updated_at,
        )| {
            TenantProviderView {
                provider: provider.to_string(),
                enabled,
                has_secret_key,
                webhook_configured: secret.map(|s| !s.trim().is_empty()).unwrap_or(false),
                notification_url,
                callback_confirmed_url,
                created_at,
                updated_at,
            }
        },
    ))
}

/// Stripe-shaped wrapper, kept because it is what the existing callers and
/// tests name. Delegates: there is one implementation.
pub async fn upsert_tenant_stripe_config(
    pool: &PgPool,
    tenant: &str,
    enabled: bool,
    secret_key_encrypted: &str,
    webhook_secret: Option<&str>,
) -> Result<()> {
    upsert_tenant_provider_config(
        pool,
        PaymentProvider::Stripe,
        tenant,
        enabled,
        secret_key_encrypted,
        webhook_secret,
        None,
    )
    .await
}

/// See [`delete_tenant_provider_config`].
pub async fn delete_tenant_stripe_config(pool: &PgPool, tenant: &str) -> Result<bool> {
    delete_tenant_provider_config(pool, PaymentProvider::Stripe, tenant).await
}

/// Every RECURRING Stripe price a product is currently sold at.
///
/// What a portal configuration is built from: the set the customer may switch
/// between. `is_current` excludes superseded tariffs — offering a price nobody
/// can buy any more is offering a plan change that fails at the provider.
///
/// **One-off prices are excluded, and that is not a detail.** A portal
/// configuration lists what a SUBSCRIPTION may be switched to, and Stripe
/// rejects a one-time price there — it has no cadence to switch onto. Because
/// the configuration is built in one call, a single prepaid price in the list
/// fails the whole thing, and the portal then falls back to the provider
/// default: no plan change at all, for every customer, because one prepaid
/// tariff was added. Nothing would say so.
///
/// A prepaid purchase has nothing to manage anyway — it does not renew, so
/// there is no subscription to update or cancel.
pub async fn current_stripe_prices_for_product(
    pool: &PgPool,
    // The account that collects for this product. A portal configuration is
    // built AT one account and may only name that account's prices — a price id
    // from another account is not a plan the customer can be switched onto, it
    // is an identifier this account has never heard of.
    provider_account: &str,
    product_id: Uuid,
) -> Result<Vec<String>> {
    // **Joined to the plan, like its sibling.** Without `p.is_active` a
    // DEPRECATED plan stayed in the billing portal: withdrawn from the site,
    // unknown to the gateway's registry, and still one click from a paying
    // customer — who would then be charged for a plan nothing could apply.
    // `current_offers_for_product_via` has always joined; this one did not, and
    // that difference was the whole defect.
    let rows: Vec<(String,)> = sqlx::query_as(
        "SELECT m.price_id FROM provider_price_mappings m \
           JOIN plans p ON p.id = m.plan_id \
          WHERE m.provider = 'stripe' \
            AND m.product_id = $1 AND m.provider_account = $2 \
            AND m.is_current AND NOT m.one_off AND p.is_active \
          ORDER BY m.price_id",
    )
    .bind(product_id)
    .bind(provider_account)
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(p,)| p).collect())
}

/// One thing a product is sellable as, today.
///
/// The row a catalogue is built from. It carries the sale SHAPE alongside the
/// price, because "what does this cost" and "what does buying it commit you to"
/// are different questions and a page needs both.
#[derive(Debug, Clone, sqlx::FromRow, serde::Serialize, utoipa::ToSchema)]
pub struct ProductOffer {
    /// The plan's stable slug — what a gateway's own registry keys on.
    pub plan_slug: Option<String>,
    pub plan_name: String,
    pub price_id: String,
    /// `"month"` / `"year"` on a subscription; `None` on a prepaid period.
    pub billing_interval: Option<String>,
    /// True when this is paid once and does not renew.
    pub one_off: bool,
    /// How long a prepaid period lasts. `None` on a subscription.
    pub duration_days: Option<i32>,
    /// What to charge, for a provider that is TOLD an amount. `None` where the
    /// provider owns the figure and it is read from there instead.
    pub amount_minor: Option<i64>,
    pub currency: Option<String>,
    /// **What is actually for sale, which is not always this product.** One
    /// price mapped to several products is a BUNDLE: one payment, a licence
    /// per member, and the thing on sale is the container named here. A row
    /// whose offer is another product is this product sold INSIDE something
    /// else, and removing it is not a decision about this product alone.
    ///
    /// Absent from this row until it was needed to answer "may I remove this?"
    /// — and without it two rows looked identical while belonging to two
    /// different offers, so nobody could tell what a removal would take with
    /// it.
    pub offer_product_id: Uuid,
    /// Whose credentials collect for this row.
    ///
    /// `@owner` is the engine owner's own account; a vendor's is their own; and
    /// rows written before accounts were recorded carry `@legacy` or, where
    /// that could not be derived, `@unreconciled`. A read matches the account
    /// exactly, so a row on another account is INERT — it resolves for nobody —
    /// and it still appeared in this listing with nothing to say so.
    pub provider_account: String,
}

/// Everything a product can be bought as, today, in one list.
///
/// **Why the engine answers this and not a config file.** The duration of a
/// prepaid period and the price it is sold at are declared exactly once, here,
/// when the mapping is created. A gateway that re-declared them in its own
/// environment would hold a second copy of both — and a copy of a price is how
/// a page ends up advertising a figure the checkout does not charge. That has
/// already happened once in this ecosystem, by 25 %.
///
/// Retired tariffs are excluded: this is the forward direction, what is on sale.
pub async fn current_offers_for_product(
    pool: &PgPool,
    product_id: Uuid,
) -> Result<Vec<ProductOffer>> {
    current_offers_for_product_via(pool, "stripe", product_id).await
}

/// The same list, for whichever provider a gateway actually sells through.
///
/// **Why this is not one query over all five tables.** A gateway sells through
/// ONE provider — the one whose credentials it was given — and a catalogue that
/// listed every provider's prices would offer a buyer a price their checkout
/// cannot open. Which is the failure the capability guard exists to prevent,
/// reintroduced one layer up.
///
/// `amount_minor` comes from the mapping and is `None` for a provider that owns
/// its prices; the caller reads those from the provider itself. So a row's
/// amount is either here or there, never in both places.
pub async fn current_offers_for_product_via(
    pool: &PgPool,
    provider: &str,
    product_id: Uuid,
) -> Result<Vec<ProductOffer>> {
    let Some(provider) = canonical_provider(provider) else {
        return Err(crate::error::Error::ValidationError(format!(
            "unknown payment provider: {provider}"
        )));
    };
    let rows: Vec<ProductOffer> = sqlx::query_as(&format!(
        "SELECT p.slug AS plan_slug, p.name AS plan_name, \
                m.price_id, m.billing_interval, \
                m.one_off, m.duration_days, m.amount_minor, m.currency, \
                m.offer_product_id, m.provider_account \
           FROM provider_price_mappings m \
           JOIN plans p ON p.id = m.plan_id \
          WHERE m.provider = '{provider}' \
            AND m.product_id = $1 AND m.is_current AND p.is_active \
          ORDER BY p.name, m.one_off, m.billing_interval"
    ))
    .bind(product_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

// **Every query here is scoped on the OFFER, never on membership.**
//
// Acting on a product means acting on what that product is sold AS. A row
// where it is merely a member belongs to the offer that CONTAINS it: `nazelo`
// is sold alone and inside three bundles, so withdrawing or removing "nazelo's
// price" on the strength of `product_id` would reach into those bundles and
// leave each one short a licence it has already been paid for.
//
// The engine learned this once already, in `supersede_price_mapping_for`,
// whose note records the same defect: repricing a product sold alone retired
// it inside every bundle that contained it, and those bundles quietly stopped
// being sellable. Removing a bundle is done on the BUNDLE — its container
// product — and then every member row goes together, because they all name it
// as their offer.

/// Whether a mapping is still on sale, and whether a renewal could still quote
/// it.
///
/// The two reasons a price mapping must not be deleted, answered together
/// because a caller that asks them one at a time can be told "retired" and then
/// delete a row a subscriber renews through.
#[derive(Debug, Clone, Copy)]
pub struct PriceMappingState {
    /// It exists at all.
    pub found: bool,
    /// It is what a new buyer is offered.
    pub is_current: bool,
    /// Somebody is still paying through this provider on this product.
    pub live_subscriptions: i64,
}

/// What stands in the way of deleting one provider price mapping.
pub async fn price_mapping_state(
    pool: &PgPool,
    provider: &str,
    provider_account: &str,
    product_id: Uuid,
    price_id: &str,
) -> Result<PriceMappingState> {
    let Some(provider) = canonical_provider(provider) else {
        return Err(crate::error::Error::ValidationError(format!(
            "unknown payment provider: {provider}"
        )));
    };
    let row: Option<(bool,)> = sqlx::query_as(
        "SELECT bool_or(is_current) FROM provider_price_mappings \
          WHERE provider = $1 AND price_id = $2 AND provider_account = $3 \
            AND offer_product_id = $4 \
         HAVING COUNT(*) > 0",
    )
    .bind(provider)
    .bind(price_id)
    .bind(provider_account)
    .bind(product_id)
    .fetch_optional(pool)
    .await?;

    // A renewal resolves through the mapping of the price it was BOUGHT at, not
    // the current one. `license_subscriptions` is what says somebody is still
    // paying, and through which provider — the price id itself is not recorded
    // there, so the question is answered at the provider's grain: while anyone
    // subscribes through this provider on this product, none of its retired
    // prices may go.
    let (live,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM license_subscriptions s \
           JOIN licenses l ON l.id = s.license_id \
          WHERE s.provider = $1 AND l.product_id = $2 AND l.status = 'active'",
    )
    .bind(provider)
    .bind(product_id)
    .fetch_one(pool)
    .await?;

    Ok(PriceMappingState {
        found: row.is_some(),
        is_current: row.map(|(c,)| c).unwrap_or(false),
        live_subscriptions: live,
    })
}

/// Remove one provider price mapping, current or retired.
///
/// **Call [`price_mapping_state`] first.** Deleting a current mapping takes an
/// offer off the catalogue with nothing in its place — that is `supersede`,
/// which installs the replacement in the same transaction — and deleting a
/// retired one while somebody still renews through that provider stops their
/// licence being extended with no error anywhere.
///
/// Returns how many rows went. A bundle price maps one row per product it
/// buys, so a bundle's mapping is several.
pub async fn delete_price_mapping(
    pool: &PgPool,
    provider: &str,
    provider_account: &str,
    product_id: Uuid,
    price_id: &str,
) -> Result<u64> {
    let Some(provider) = canonical_provider(provider) else {
        return Err(crate::error::Error::ValidationError(format!(
            "unknown payment provider: {provider}"
        )));
    };
    let result = sqlx::query(
        "DELETE FROM provider_price_mappings \
          WHERE provider = $1 AND price_id = $2 AND provider_account = $3 \
            AND offer_product_id = $4",
    )
    .bind(provider)
    .bind(price_id)
    .bind(provider_account)
    .bind(product_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// Take a price off sale without putting another in its place.
///
/// **The operation that was missing.** A tariff could be REPLACED (`supersede`,
/// which installs the new price and retires the old together) and a retired row
/// could be DELETED. Nothing could simply withdraw an offer — so "we no longer
/// sell through this provider" had no expression: every current mapping refused
/// deletion with `price_still_sellable`, and the only way to retire one was to
/// map a replacement at the same provider, which is absurd when the point is to
/// stop using it.
///
/// `price_id` names one price; `None` withdraws every current mapping this
/// provider holds for the product, which is what taking a provider off sale
/// actually is.
///
/// The rows stay. That is the whole difference from deletion: a renewal
/// resolves through the price it was BOUGHT at, so a subscriber keeps renewing
/// on a retired row. Deleting it is a separate act, and
/// [`price_mapping_state`] is what says when it is safe.
pub async fn retire_price_mappings(
    pool: &PgPool,
    provider: &str,
    provider_account: &str,
    product_id: Uuid,
    price_id: Option<&str>,
) -> Result<u64> {
    let Some(provider) = canonical_provider(provider) else {
        return Err(crate::error::Error::ValidationError(format!(
            "unknown payment provider: {provider}"
        )));
    };
    let result = sqlx::query(
        "UPDATE provider_price_mappings \
            SET is_current = FALSE, superseded_at = NOW() \
          WHERE provider = $1 AND provider_account = $2 \
            AND offer_product_id = $3 \
            AND ($4::text IS NULL OR price_id = $4) \
            AND is_current",
    )
    .bind(provider)
    .bind(provider_account)
    .bind(product_id)
    .bind(price_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// How many prices a product still SELLS, per provider.
///
/// Answered after a withdrawal so the caller learns what they have done: a
/// plan with no current price anywhere cannot be bought, and that is a thing
/// to be told rather than to discover on a page.
///
/// **A current row behind an inactive plan is not on sale**, and counting it
/// said otherwise. Withdrawing Stripe from `sawabona` reported seven Paddle
/// prices left where the catalogue sells five: the difference was rows hanging
/// off a plan that had been retired, and off a legacy row with no plan pinned
/// at all. The whole point of this number is to tell an operator what they can
/// still sell, so it now asks the same three questions the catalogue asks —
/// current, a plan, and that plan active.
pub async fn current_price_counts(
    pool: &PgPool,
    provider_account: &str,
    product_id: Uuid,
) -> Result<Vec<(String, i64)>> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT m.provider, COUNT(*) FROM provider_price_mappings m \
           JOIN plans p ON p.id = m.plan_id \
          WHERE m.provider_account = $1 \
            AND m.offer_product_id = $2 \
            AND m.is_current AND p.is_active \
         GROUP BY m.provider ORDER BY m.provider",
    )
    .bind(provider_account)
    .bind(product_id)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Remember the portal configuration built for a product, so it is built once.
pub async fn set_product_portal_configuration(
    pool: &PgPool,
    product_id: Uuid,
    configuration_id: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE products SET portal_configuration_id = $2, updated_at = NOW() WHERE id = $1",
    )
    .bind(product_id)
    .bind(configuration_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Forget the portal configuration, so the next open rebuilds it.
///
/// **A configuration built once is a catalogue frozen once.** It is assembled
/// from the product's current prices and then remembered — so a plan withdrawn
/// afterwards stayed in the billing portal, one click from a paying customer,
/// with nothing anywhere saying so. Called wherever the answer it was built
/// from changes: a plan deactivated, a price put on sale or superseded.
///
/// Cheap: the rebuild is one call to the provider, and only on the next portal
/// open.
pub async fn clear_product_portal_configuration(pool: &PgPool, product_id: Uuid) -> Result<()> {
    sqlx::query(
        "UPDATE products SET portal_configuration_id = NULL, updated_at = NOW() \
          WHERE id = $1 AND portal_configuration_id IS NOT NULL",
    )
    .bind(product_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// Update Paddle configuration
pub async fn update_paddle_config(pool: &PgPool, config: &PaddleConfig) -> Result<()> {
    sqlx::query(
        // Conflict on the OWNER row, not on ((true)). The singleton index the
        // old target relied on is gone: with it in place an ISV's own
        // configuration could not exist at all, because the table was
        // constrained to exactly one row.
        "INSERT INTO paddle_config (id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT ((tenant_id IS NULL)) WHERE tenant_id IS NULL DO UPDATE SET
         enabled = $2, secret_key_encrypted = $3, webhook_secret = $4, updated_at = $6"
    )
    .bind(config.id)
    .bind(config.enabled)
    .bind(&config.secret_key_encrypted)
    .bind(&config.webhook_secret)
    .bind(config.created_at)
    .bind(config.updated_at)
    .execute(pool)
    .await?;

    Ok(())
}

/// Update Flutterwave configuration
pub async fn update_flutterwave_config(pool: &PgPool, config: &FlutterwaveConfig) -> Result<()> {
    sqlx::query(
        // Conflict on the OWNER row, not on ((true)). The singleton index the
        // old target relied on is gone: with it in place an ISV's own
        // configuration could not exist at all, because the table was
        // constrained to exactly one row.
        "INSERT INTO flutterwave_config (id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT ((tenant_id IS NULL)) WHERE tenant_id IS NULL DO UPDATE SET
         enabled = $2, secret_key_encrypted = $3, webhook_secret = $4, updated_at = $6"
    )
    .bind(config.id)
    .bind(config.enabled)
    .bind(&config.secret_key_encrypted)
    .bind(&config.webhook_secret)
    .bind(config.created_at)
    .bind(config.updated_at)
    .execute(pool)
    .await?;

    Ok(())
}

/// Get PayPal configuration
pub async fn get_paypal_config(pool: &PgPool) -> Result<Option<PayPalConfig>> {
    get_paypal_config_for(pool, None).await
}

/// The paypal configuration that applies to `tenant`, falling back to the
/// engine owner's.
///
/// **Why the fallback and not a hard miss.** The owner's row is the one every
/// existing deployment has, and it is the right answer for every product we
/// sell ourselves. An ISV that has supplied their own account gets theirs, so
/// their customers' money settles with them and never passes through us.
/// Falling back means adding this column changed nothing for anyone until an
/// ISV row exists.
pub async fn get_paypal_config_for(
    pool: &PgPool,
    tenant: Option<&str>,
) -> Result<Option<PayPalConfig>> {
    if let Some(tenant) = tenant {
        let own = sqlx::query_as::<_, PayPalConfig>(
            "SELECT id, enabled, public_key, secret_key_encrypted, webhook_secret, created_at, updated_at \
             FROM paypal_config WHERE tenant_id = $1",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await?;
        if own.is_some() {
            return Ok(own);
        }
    }
    let config = sqlx::query_as::<_, PayPalConfig>(
        "SELECT id, enabled, public_key, secret_key_encrypted, webhook_secret, created_at, updated_at \
         FROM paypal_config WHERE tenant_id IS NULL LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;

    Ok(config)
}

/// Get Mollie configuration
pub async fn get_mollie_config(pool: &PgPool) -> Result<Option<MollieConfig>> {
    get_mollie_config_for(pool, None).await
}

/// The Mollie configuration that applies to `tenant`, falling back to the
/// engine owner's. See [`get_paypal_config_for`] for why the fallback exists.
pub async fn get_mollie_config_for(
    pool: &PgPool,
    tenant: Option<&str>,
) -> Result<Option<MollieConfig>> {
    if let Some(tenant) = tenant {
        let own = sqlx::query_as::<_, MollieConfig>(
            "SELECT id, enabled, secret_key_encrypted, notification_url, created_at, updated_at \
             FROM mollie_config WHERE tenant_id = $1",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await?;
        if own.is_some() {
            return Ok(own);
        }
    }
    let config = sqlx::query_as::<_, MollieConfig>(
        "SELECT id, enabled, secret_key_encrypted, notification_url, created_at, updated_at \
         FROM mollie_config WHERE tenant_id IS NULL LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;

    Ok(config)
}

/// The pawaPay configuration for the engine owner.
pub async fn get_pawapay_config(pool: &PgPool) -> Result<Option<PawaPayConfig>> {
    get_pawapay_config_for(pool, None).await
}

/// The pawaPay configuration that applies to `tenant`, falling back to the
/// engine owner's. See [`get_paypal_config_for`] for why the fallback exists.
pub async fn get_pawapay_config_for(
    pool: &PgPool,
    tenant: Option<&str>,
) -> Result<Option<PawaPayConfig>> {
    if let Some(tenant) = tenant {
        let own = sqlx::query_as::<_, PawaPayConfig>(
            "SELECT id, enabled, secret_key_encrypted, created_at, updated_at \
             FROM pawapay_config WHERE tenant_id = $1",
        )
        .bind(tenant)
        .fetch_optional(pool)
        .await?;
        if own.is_some() {
            return Ok(own);
        }
    }
    let config = sqlx::query_as::<_, PawaPayConfig>(
        "SELECT id, enabled, secret_key_encrypted, created_at, updated_at \
         FROM pawapay_config WHERE tenant_id IS NULL LIMIT 1",
    )
    .fetch_optional(pool)
    .await?;

    Ok(config)
}

/// Update pawaPay configuration
pub async fn update_pawapay_config(pool: &PgPool, config: &PawaPayConfig) -> Result<()> {
    sqlx::query(
        "INSERT INTO pawapay_config (id, enabled, secret_key_encrypted, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT ((tenant_id IS NULL)) WHERE tenant_id IS NULL DO UPDATE SET
         enabled = $2, secret_key_encrypted = $3, updated_at = $5",
    )
    .bind(config.id)
    .bind(config.enabled)
    .bind(&config.secret_key_encrypted)
    .bind(config.created_at)
    .bind(config.updated_at)
    .execute(pool)
    .await?;
    Ok(())
}

/// Update Mollie configuration
pub async fn update_mollie_config(pool: &PgPool, config: &MollieConfig) -> Result<()> {
    sqlx::query(
        "INSERT INTO mollie_config (id, enabled, secret_key_encrypted, notification_url, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT ((tenant_id IS NULL)) WHERE tenant_id IS NULL DO UPDATE SET
         enabled = $2, secret_key_encrypted = $3, notification_url = $4, updated_at = $6"
    )
    .bind(config.id)
    .bind(config.enabled)
    .bind(&config.secret_key_encrypted)
    .bind(&config.notification_url)
    .bind(config.created_at)
    .bind(config.updated_at)
    .execute(pool)
    .await?;

    Ok(())
}

/// Update PayPal configuration
pub async fn update_paypal_config(pool: &PgPool, config: &PayPalConfig) -> Result<()> {
    sqlx::query(
        "INSERT INTO paypal_config (id, enabled, public_key, secret_key_encrypted, webhook_secret, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT ((tenant_id IS NULL)) WHERE tenant_id IS NULL DO UPDATE SET
         enabled = $2, public_key = $3, secret_key_encrypted = $4, webhook_secret = $5, updated_at = $7"
    )
    .bind(config.id)
    .bind(config.enabled)
    .bind(&config.public_key)
    .bind(&config.secret_key_encrypted)
    .bind(&config.webhook_secret)
    .bind(config.created_at)
    .bind(config.updated_at)
    .execute(pool)
    .await?;

    Ok(())
}

/// The price a product is sold at through one provider.
///
/// **This was a six-armed `match`,** one query per provider, each naming that
/// provider's table and its own column for the price id — the same statement
/// written six times. The provider is a bind now.
pub async fn get_product_mapping(
    pool: &PgPool,
    product_id: Uuid,
    provider: PaymentProvider,
) -> Result<Option<String>> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT price_id FROM provider_price_mappings \
          WHERE product_id = $1 AND provider = $2",
    )
    .bind(product_id)
    .bind(provider.slug())
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(price_id,)| price_id))
}

/// Reverse lookup: find the Sawabona product_id for a given Stripe price ID
/// Reverse-lookup helper: the single product_id mapped to a provider price/plan
/// id, or **fail loudly** if the mapping is ambiguous (more than one row).
///
/// The `(provider price/plan id)` columns are uniquely indexed (see
/// `migrations.rs`), so post-migration this can only ever see ≤1 row. The
/// explicit `> 1` guard is defense-in-depth for a migration-rollout window
/// (or a manual DB edit): better an authoritative error than silently
/// provisioning a webhook against an arbitrary product.
///
/// A provider price/plan mapping row: which product and plan a given provider
/// price maps to, and how often it bills.
///
/// The interval lives HERE and not on the plan: a plan carries both
/// `price_monthly` and `price_annual`, so it has no single interval — the
/// PRICE decides. One mapping row per provider price, per account, which is
/// exactly the granularity at which "monthly" is a fact.
///
/// **A price id is not always the provider's.** Mollie and pawaPay have no
/// price object to point at, so the identifier is one WE choose: it is what
/// the checkout stamps into the payment metadata and what the webhook resolves
/// the product from. The amount those providers charge lives in the row's own
/// `amount_minor` and `currency`, because there is nowhere else for it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct ProviderMapping {
    pub product_id: Uuid,
    pub plan_id: Option<Uuid>,
    /// `"month"` / `"year"`, or `None` for a mapping configured before the
    /// column existed. `None` means "unknown", never "monthly".
    ///
    /// A prepaid mapping carries none: it has no cadence, it has a duration.
    pub billing_interval: Option<String>,
    /// How long a PREPAID period lasts, in days. `None` on a subscription.
    ///
    /// Separate from the cadence because they are different things. A
    /// subscription renews every month; a prepaid period lasts however long the
    /// seller sold — three months, thirty days, a fortnight. Stretching
    /// "month"/"year" to cover that would make an ISV express a 90-day licence
    /// as something it is not.
    pub duration_days: Option<i32>,
    /// What to charge, for a provider that is TOLD an amount rather than given
    /// a price id. Minor units. `None` wherever the provider owns the figure —
    /// see the migration note; a value here beside a provider-owned price would
    /// be a second copy of it.
    pub amount_minor: Option<i64>,
    /// ISO 4217, alongside `amount_minor`.
    pub currency: Option<String>,
}

async fn provider_mappings_for(
    pool: &PgPool,
    provider: &'static str,
    id_value: &str,
    // Whose prices to read. A price identifier is one account's, and answering
    // another account's question with it sells a product nobody bought.
    //
    // **Exactly this account.** Rows written before accounts were recorded used
    // to be readable by ANY account, so that an old renewal kept resolving.
    // That made every one of them a wildcard: an ISV who quotes a legacy price
    // id on their own account is answered with somebody else's product, and a
    // licence is minted for software they never sold. A price id is short and
    // frequently chosen by hand — `standard-monthly` — so the collision needs
    // no luck at all.
    //
    // The legacy rows are given a real account by the backfill in
    // `migrations.rs` instead, derived from the product's owner; the ones it
    // cannot derive are quarantined under `@unreconciled`, which matches no
    // account and waits for an operator.
    provider_account: &str,
) -> Result<Vec<ProviderMapping>> {
    let rows: Vec<ProviderMapping> = sqlx::query_as(&format!(
        "SELECT product_id, plan_id, billing_interval, duration_days, amount_minor, currency \
         FROM provider_price_mappings \
         WHERE provider = '{provider}' AND price_id = $1 AND provider_account = $2 \
         ORDER BY product_id"
    ))
    .bind(id_value)
    .bind(provider_account)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Every product one provider price buys.
///
/// **Usually one. Several is a BUNDLE** — one price, one payment, one licence
/// per product, all with the same term. `ORDER BY product_id` so the order is
/// the same on every call: the purchase's idempotency key is derived from the
/// first member, and a key that changed between two deliveries of the same
/// event would mint the bundle twice.
pub async fn provider_price_mappings(
    pool: &PgPool,
    provider: &str,
    provider_account: &str,
    price_id: &str,
) -> Result<Vec<ProviderMapping>> {
    let Some(provider) = canonical_provider(provider) else {
        return Err(crate::error::Error::ValidationError(format!(
            "unknown payment provider: {provider}"
        )));
    };
    provider_mappings_for(pool, provider, price_id, provider_account).await
}

/// The FIRST product a price buys, for callers that need any member.
///
/// "Whose account collects" is the same answer for every member of a bundle —
/// they belong to one seller — so the first is the whole answer there. A caller
/// that must MINT reads [`provider_price_mappings`] instead; taking the first
/// there would sell three products and deliver one.
async fn product_id_for_provider_mapping(
    pool: &PgPool,
    provider: &'static str,
    id_value: &str,
    provider_account: &str,
) -> Result<Option<ProviderMapping>> {
    let rows = provider_mappings_for(pool, provider, id_value, provider_account).await?;
    if rows.len() > 1 {
        tracing::debug!(
            "{provider} price {id_value} buys {} products (a bundle); \
             answering with the first",
            rows.len()
        );
    }
    Ok(rows.into_iter().next())
}

/// Reverse lookup: `(product_id, plan_id)` for a given Stripe price ID.
///
/// `plan_id` is `None` for a legacy / not-yet-pinned mapping; the caller must
/// fail closed on `None` rather than fall back to an arbitrary active plan (C2).
pub async fn get_product_by_stripe_price_id(
    pool: &PgPool,
    provider_account: &str,
    stripe_price_id: &str,
) -> Result<Option<ProviderMapping>> {
    product_id_for_provider_mapping(pool, "stripe", stripe_price_id, provider_account).await
}

/// Reverse lookup: `(product_id, plan_id)` for a given Paddle price ID.
pub async fn get_product_by_paddle_price_id(
    pool: &PgPool,
    provider_account: &str,
    paddle_price_id: &str,
) -> Result<Option<ProviderMapping>> {
    product_id_for_provider_mapping(pool, "paddle", paddle_price_id, provider_account).await
}

/// Reverse lookup: `(product_id, plan_id)` for a given Flutterwave plan ID.
pub async fn get_product_by_flutterwave_plan_id(
    pool: &PgPool,
    provider_account: &str,
    flutterwave_plan_id: &str,
) -> Result<Option<ProviderMapping>> {
    product_id_for_provider_mapping(pool, "flutterwave", flutterwave_plan_id, provider_account)
        .await
}

/// Reverse lookup: `(product_id, plan_id)` for a given PayPal plan ID.
/// Reverse lookup: `(product_id, plan_id)` for a given Mollie price mapping.
///
/// The identifier is ours, not Mollie's — see [`MollieProductMapping`]. It
/// travels out in the payment metadata and comes back on the webhook.
pub async fn get_product_by_mollie_price_id(
    pool: &PgPool,
    provider_account: &str,
    mollie_price_id: &str,
) -> Result<Option<ProviderMapping>> {
    product_id_for_provider_mapping(pool, "mollie", mollie_price_id, provider_account).await
}

pub async fn get_product_by_paypal_plan_id(
    pool: &PgPool,
    provider_account: &str,
    paypal_plan_id: &str,
) -> Result<Option<ProviderMapping>> {
    product_id_for_provider_mapping(pool, "paypal", paypal_plan_id, provider_account).await
}

/// Blank out IP addresses — and, on the audit log, user agents — older than
/// `retention_days`, keeping the rows.
///
/// An IP address is personal data. The engine records one per device
/// activation and per validation, and nothing ever removed them — a table that
/// only grows is a breach waiting to be worse than it needed to be.
///
/// Redacted rather than deleted, because the rows themselves still earn their
/// keep: a device row is an activation slot, a validation log is the audit
/// trail of who checked what and when. Only the identifying field goes; the
/// facts stay. Deleting them would trade a privacy problem for an
/// accountability one.
pub async fn redact_stale_ip_addresses(pool: &PgPool, retention_days: i64) -> Result<u64> {
    let cutoff = chrono::Utc::now() - chrono::Duration::days(retention_days);
    let mut redacted = 0u64;

    // The audit table is `license_audit_log` and its timestamp is `occurred_at`.
    //
    // It was `validation_logs` / `validated_at` until a migration renamed both,
    // and this sweep kept the old names — so it raised `relation
    // "validation_logs" does not exist` on every hourly run against any
    // correctly migrated database, and the loop returned before the audit rows
    // were ever touched. Addresses in the audit log were never redacted.
    //
    // The failure was a warning in the log, once an hour, saying only
    // "Hygiene sweep of stale IP addresses failed". A retention promise kept
    // by a job nobody reads the output of is not kept — and this is the second
    // time this same function has been wrong about the same table's schema.
    //
    // **And the audit table is not updated from here.** It is written and never
    // rewritten — the application role has no UPDATE on it — so this statement
    // was refused every hour from 2026-08-03 to 2026-10-06, and the log said
    // so. The one rewrite the trail allows is `sawabona_redact_audit_identity`,
    // a SECURITY DEFINER function installed by the migrations that blanks the
    // address and the user agent, which identifies a person's machine nearly
    // as well, on rows older than the cutoff and touches nothing else.
    let devices = sqlx::query(
        "UPDATE devices SET ip_address = NULL \
         WHERE ip_address IS NOT NULL AND last_seen_at < $1",
    )
    .bind(cutoff)
    .execute(pool)
    .await?;
    redacted += devices.rows_affected();

    let audit: (i64,) = sqlx::query_as("SELECT public.sawabona_redact_audit_identity($1)")
        .bind(cutoff)
        .fetch_one(pool)
        .await?;
    redacted += audit.0.max(0) as u64;

    Ok(redacted)
}

/// The billing intervals a provider mapping may declare.
pub const BILLING_INTERVALS: [&str; 2] = ["month", "year"];

/// Reject an interval the fulfilment path would not understand.
///
/// Validated at the door rather than at billing time: a mapping stored with a
/// typo silently falls back to the flat license lifetime months later, which
/// is exactly the class of silent misconfiguration this column exists to end.
pub fn validate_billing_interval(interval: &str) -> Result<()> {
    if BILLING_INTERVALS.contains(&interval) {
        return Ok(());
    }
    Err(crate::error::Error::ValidationError(format!(
        "Unknown billing interval {interval:?}; expected one of {BILLING_INTERVALS:?}"
    )))
}

/// Insert a Stripe product mapping (`stripe_price_id` → product + exact plan).
///
/// `plan_id` pins the price to the plan it sells (C2); it belongs to
/// `product_id` (caller-validated).
///
/// `billing_interval` is REQUIRED, not optional. A subscription license expires
/// on what its payment covers, and a checkout-session event carries no period —
/// so a mapping without an interval leaves the license on a flat year that
/// outlives its funding. Making it a parameter rather than a nullable argument
/// means the compiler asks the question at every future call site, instead of
/// an operator discovering the omission a billing cycle later.
pub async fn insert_stripe_product_mapping(
    pool: &PgPool,
    // Whose account issues this price. Derive it with
    // [`payment_account_for_product`] rather than inventing one.
    provider_account: &str,
    product_id: Uuid,
    plan_id: Uuid,
    stripe_price_id: &str,
    billing_interval: &str,
) -> Result<()> {
    insert_stripe_product_mapping_for(
        pool,
        provider_account,
        product_id,
        plan_id,
        stripe_price_id,
        billing_interval,
        false,
    )
    .await
}

/// The same, inside a named OFFER — a bundle whose container carries the plan.
pub async fn insert_stripe_bundle_member_mapping(
    pool: &PgPool,
    provider_account: &str,
    offer_product_id: Uuid,
    product_id: Uuid,
    plan_id: Uuid,
    stripe_price_id: &str,
    billing_interval: &str,
) -> Result<()> {
    insert_stripe_product_mapping_full(
        pool,
        provider_account,
        offer_product_id,
        product_id,
        plan_id,
        stripe_price_id,
        Some(billing_interval),
        false,
        None,
    )
    .await
}

/// The same insert, stating the SALE SHAPE.
///
/// `one_off = true` is a period paid once up front; `false` is a subscription
/// that renews. Both may exist for one plan at one cadence — they answer
/// different questions, and a customer whose payment method cannot be charged
/// again by the provider can only buy the first.
pub async fn insert_stripe_product_mapping_for(
    pool: &PgPool,
    provider_account: &str,
    product_id: Uuid,
    plan_id: Uuid,
    stripe_price_id: &str,
    billing_interval: &str,
    one_off: bool,
) -> Result<()> {
    insert_stripe_product_mapping_full(
        // A standalone sale: the product IS the offer.
        pool,
        provider_account,
        product_id,
        product_id,
        plan_id,
        stripe_price_id,
        Some(billing_interval),
        one_off,
        None,
    )
    .await
}

/// The full form: a cadence OR a duration, never both invented.
///
/// A subscription states `billing_interval` and no duration — it renews. A
/// prepaid period states `duration_days` and needs no cadence: three months,
/// thirty days, a fortnight are all ordinary things to sell, and "month"/"year"
/// cannot say any of them.
#[allow(clippy::too_many_arguments)]
pub async fn insert_stripe_product_mapping_full(
    pool: &PgPool,
    provider_account: &str,
    // The offer. Pass `product_id` for a standalone sale.
    offer_product_id: Uuid,
    product_id: Uuid,
    plan_id: Uuid,
    stripe_price_id: &str,
    billing_interval: Option<&str>,
    one_off: bool,
    duration_days: Option<i32>,
) -> Result<()> {
    if let Some(iv) = billing_interval {
        validate_billing_interval(iv)?;
    }
    assert_plan_belongs_to_product(pool, plan_id, product_id).await?;
    if one_off && billing_interval.is_none() && duration_days.is_none() {
        return Err(crate::error::Error::ValidationError(
            "a one-off mapping must state duration_days: nothing else says how \
             long the licence lasts"
                .to_string(),
        ));
    }
    if let Some(d) = duration_days {
        if d <= 0 {
            return Err(crate::error::Error::ValidationError(format!(
                "duration_days must be positive, got {d}"
            )));
        }
    }
    let result = sqlx::query(
        "INSERT INTO provider_price_mappings \
             (id, provider, product_id, plan_id, price_id, billing_interval, created_at, \
              one_off, duration_days, provider_account, offer_product_id)
         VALUES ($1, 'stripe', $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(product_id)
    .bind(plan_id)
    .bind(stripe_price_id)
    .bind(billing_interval)
    .bind(chrono::Utc::now())
    .bind(one_off)
    .bind(duration_days)
    .bind(provider_account)
    .bind(offer_product_id)
    .execute(pool)
    .await?;

    // `DO NOTHING` makes a re-run harmless, which is what this is for. But it
    // ALSO swallows a genuinely new price for a plan and cadence that already
    // has one — an operator who meant to change the tariff would see success
    // and no change. Replacing is `supersede_stripe_price_mapping_for`; say so
    // rather than leave them to discover it at a checkout.
    if result.rows_affected() == 0 {
        tracing::warn!(
            "Price {} was NOT mapped: plan {} already has a current {} {} price. \
             Use supersede_stripe_price_mapping_for to replace a tariff.",
            stripe_price_id,
            plan_id,
            billing_interval.unwrap_or("(no cadence)"),
            if one_off { "one-off" } else { "subscription" },
        );
    }

    Ok(())
}

/// Which table and which column hold a given provider's price identifiers.
///
/// One place, because the five tables differ only in the name of that column
/// and a match written per call site is a match that goes stale on the sixth
/// provider.
/// The stored spelling of a provider name the caller supplied, or `None` when
/// the engine has no such provider.
///
/// **This replaced a table lookup.** Each provider used to own a mapping table
/// with its own column name for the price id, and this function turned a slug
/// into that pair so the SQL could be built by interpolation. Adding a
/// provider therefore meant a migration, two constant lists and a branch here.
/// The mappings now live in one `provider_price_mappings` table with a
/// `provider` column, so all that is left to do is check the name — and the
/// check reads [`PaymentProvider`], which is the list the payment crates
/// themselves are built from. A name that parses has an implementation behind
/// it; one that does not could never have been fulfilled.
///
/// The return is `&'static str`, not the caller's string: it is one of six
/// constants, which is what makes it safe to write into a query.
pub fn canonical_provider(provider: &str) -> Option<&'static str> {
    provider
        .parse::<crate::services::PaymentProvider>()
        .ok()
        .map(|p| p.slug())
}

/// Put a price on sale for ANY provider, including one that is told an amount.
///
/// [`insert_stripe_product_mapping_full`] stays as the Stripe-shaped entry
/// point; this is the general one. The extra pair — `amount_minor` and
/// `currency` — is what a provider with no price object needs, and what nothing
/// could supply before it existed.
///
/// Refuses the two mappings that cannot be fulfilled, rather than accepting
/// them and failing at somebody's checkout:
///
/// * a prepaid period with no duration — nothing else says how long the licence
///   lasts, so the buyer would silently get the flat default;
/// * an amount-based provider with no amount — the checkout would have nothing
///   to charge, and inventing one is worse than refusing.
#[allow(clippy::too_many_arguments)]
pub async fn insert_provider_price_mapping(
    pool: &PgPool,
    provider: &str,
    // Whose account issued this price. Derive it with
    // [`payment_account_for_product`] rather than inventing one.
    provider_account: &str,
    // Which OFFER this row belongs to: the container product for a bundle
    // member, the product itself for a standalone. A plan may be current in
    // several offers — `nazelo` is sold alone and inside three bundles — and
    // keying the rule on the plan alone let only the first one exist.
    offer_product_id: Uuid,
    product_id: Uuid,
    plan_id: Uuid,
    price_id: &str,
    billing_interval: Option<&str>,
    one_off: bool,
    duration_days: Option<i32>,
    amount_minor: Option<i64>,
    currency: Option<&str>,
) -> Result<()> {
    let Some(provider) = canonical_provider(provider) else {
        return Err(crate::error::Error::ValidationError(format!(
            "unknown payment provider: {provider}"
        )));
    };
    if let Some(iv) = billing_interval {
        validate_billing_interval(iv)?;
    }
    assert_plan_belongs_to_product(pool, plan_id, product_id).await?;
    if one_off && billing_interval.is_none() && duration_days.is_none() {
        return Err(crate::error::Error::ValidationError(
            "a one-off mapping must state duration_days: nothing else says how \
             long the licence lasts"
                .to_string(),
        ));
    }
    if let Some(d) = duration_days {
        if d <= 0 {
            return Err(crate::error::Error::ValidationError(format!(
                "duration_days must be positive, got {d}"
            )));
        }
    }
    if let Some(a) = amount_minor {
        if a < 0 {
            return Err(crate::error::Error::ValidationError(format!(
                "amount_minor must not be negative, got {a}"
            )));
        }
        if currency.is_none() {
            return Err(crate::error::Error::ValidationError(
                "an amount needs a currency: a bare number is not a price".to_string(),
            ));
        }
    }

    let result = sqlx::query(&format!(
        "INSERT INTO provider_price_mappings \
             (id, provider, product_id, plan_id, price_id, billing_interval, created_at, \
              one_off, duration_days, amount_minor, currency, provider_account, \
              offer_product_id) \
         VALUES ($1, '{provider}', $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) \
         ON CONFLICT DO NOTHING"
    ))
    .bind(Uuid::new_v4())
    .bind(product_id)
    .bind(plan_id)
    .bind(price_id)
    .bind(billing_interval)
    .bind(chrono::Utc::now())
    .bind(one_off)
    .bind(duration_days)
    .bind(amount_minor)
    .bind(currency)
    .bind(provider_account)
    .bind(offer_product_id)
    .execute(pool)
    .await?;

    if result.rows_affected() == 0 {
        tracing::warn!(
            "Price {} was NOT mapped on {}: plan {} already has a current {} {} price.",
            price_id,
            provider,
            plan_id,
            billing_interval.unwrap_or("(no cadence)"),
            if one_off { "one-off" } else { "subscription" },
        );
    }
    Ok(())
}

/// Correct the amount on a PREPAID mapping a provider does not own.
///
/// **Why this is allowed here and not for a subscription.** Where the provider
/// owns the price, a tariff change is a new price plus a retirement, never an
/// edit — the old row must keep resolving so existing subscribers renew at what
/// they agreed to. Where WE hold the amount, the same reasoning applies to a
/// subscription and does not apply to a period bought outright: nothing renews
/// it, so no customer is charged again at either figure. Editing it changes
/// what the NEXT buyer pays and nothing else.
///
/// Refuses a subscription row for exactly that reason, rather than silently
/// repricing people who are already paying.
#[allow(clippy::too_many_arguments)]
pub async fn reprice_prepaid_mapping(
    pool: &PgPool,
    provider: &str,
    // Whose price is being corrected. Unqualified, this UPDATE matched on the
    // price id alone, so an operator of one account editing `standard-monthly`
    // rewrote what the OTHER account's next buyer pays — a silent price change
    // in somebody else's shop.
    provider_account: &str,
    price_id: &str,
    amount_minor: i64,
    currency: &str,
    duration_days: Option<i32>,
) -> Result<bool> {
    let Some(provider) = canonical_provider(provider) else {
        return Err(crate::error::Error::ValidationError(format!(
            "unknown payment provider: {provider}"
        )));
    };
    if amount_minor < 0 {
        return Err(crate::error::Error::ValidationError(
            "amount_minor must not be negative".to_string(),
        ));
    }
    if let Some(d) = duration_days {
        if d <= 0 {
            return Err(crate::error::Error::ValidationError(format!(
                "duration_days must be positive, got {d}"
            )));
        }
    }
    let result = sqlx::query(&format!(
        "UPDATE provider_price_mappings SET amount_minor = $2, currency = $3, \
                duration_days = COALESCE($4, duration_days) \
          WHERE provider = '{provider}' AND price_id = $1 \
            AND provider_account = $5 AND one_off AND is_current"
    ))
    .bind(price_id)
    .bind(amount_minor)
    .bind(currency)
    .bind(duration_days)
    .bind(provider_account)
    .execute(pool)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Everything one provider price buys, once it is agreed it may still be sold.
///
/// Usually one product. Several is a BUNDLE — one price, one payment, one
/// licence per product — and the members are not alternatives to check one of.
#[derive(Debug, Clone)]
pub struct CheckoutBundle {
    /// Every product the price buys, in a stable order.
    pub members: Vec<ProviderMapping>,
    /// The sale shape, agreed by every member.
    pub one_off: bool,
    pub billing_interval: Option<String>,
    pub duration_days: Option<i32>,
    pub amount_minor: Option<i64>,
    pub currency: Option<String>,
    /// Whose payment account collects. One seller for the whole bundle.
    pub collecting_tenant: String,
}

/// What a price id resolves to for a NEW checkout.
#[derive(Debug, Clone)]
pub enum CheckoutPrice {
    /// May be sold, with everything the checkout needs.
    OnSale(Box<CheckoutBundle>),
    /// Nothing is mapped to this price id at all.
    NotMapped,
    /// Mapped, and not sellable. The sentence says which of the reasons it is.
    Withdrawn(String),
}

/// What a checkout may open TODAY, or why it may not.
///
/// The plain reverse lookup answers "what did this price buy?", and it must keep
/// resolving retired prices so a grandfathered subscriber renews. Opening a NEW
/// checkout is the opposite question, and four different things make the same
/// price unsellable: the mapping was superseded, the plan was deactivated, the
/// product was deactivated, or — for a bundle — any ONE member is in one of
/// those states.
///
/// **Every member is read, and none is filtered out in SQL.** Filtering would
/// turn a half-withdrawn bundle into a smaller bundle that still sells: the
/// customer pays one price and receives fewer licences than the price names.
/// The rows are fetched as they are, and any member that fails withdraws the
/// whole price.
/// **Scoped by the payment account that will collect.**
///
/// This lookup used to be global, because the account was DISCOVERED from it:
/// the mapping names the product, the product names its seller, the seller's
/// configuration names the account. Scoping by the answer would have been
/// circular, so nothing scoped it — and a price id that two accounts both use
/// then matched both their rows. Two sellers disagreeing about who collects
/// withdrew the price, so each ISV made the OTHER's offer unsellable by
/// choosing a price id, with a message about a misconfiguration neither of them
/// had. A provider-local price id is only ever unique within an account;
/// `standard-monthly` is a legitimate name for both of them.
///
/// The circularity is broken one level up instead: the caller establishes the
/// SELLER first — from an authoritative scope, not from the price — and the
/// collecting account follows from the seller. By the time this runs the
/// account is already known, so it is a parameter.
///
/// The cross-seller check below stays as a second line: within one account the
/// rows should agree, and a bundle whose members are owned by different tenants
/// is still a misconfiguration nobody should be charged for.
pub async fn current_mapping_for_checkout(
    pool: &PgPool,
    provider: &str,
    // Whose prices these are. A price from another account is not a bundle
    // member and not an alternative — it is a different seller's, and combining
    // equal identifiers across accounts is what invented the collision.
    provider_account: &str,
    price_id: &str,
) -> Result<CheckoutPrice> {
    let Some(provider) = canonical_provider(provider) else {
        return Err(crate::error::Error::ValidationError(format!(
            "unknown payment provider: {provider}"
        )));
    };

    // product_id, plan_id, interval, duration, amount, currency, one_off,
    // is_current, plan_active, product_active, product_tenant
    type Row = (
        Uuid,
        Option<Uuid>,
        Option<String>,
        Option<i32>,
        Option<i64>,
        Option<String>,
        bool,
        bool,
        Option<bool>,
        Option<bool>,
        Option<String>,
        Option<Uuid>,
    );
    let rows: Vec<Row> = sqlx::query_as(&format!(
        "SELECT m.product_id, m.plan_id, m.billing_interval, m.duration_days, \
                m.amount_minor, m.currency, m.one_off, m.is_current, \
                pl.is_active, pr.is_active, pr.tenant_id, pl.product_id \
           FROM provider_price_mappings m \
           LEFT JOIN plans pl ON pl.id = m.plan_id \
           LEFT JOIN products pr ON pr.id = m.product_id \
          WHERE m.provider = '{provider}' \
            AND m.price_id = $1 AND m.provider_account = $2 \
          ORDER BY m.product_id"
    ))
    .bind(price_id)
    .bind(provider_account)
    .fetch_all(pool)
    .await?;

    if rows.is_empty() {
        return Ok(CheckoutPrice::NotMapped);
    }

    let mut members = Vec::with_capacity(rows.len());
    let mut tenants = std::collections::BTreeSet::new();
    for (
        product_id,
        plan_id,
        billing_interval,
        duration_days,
        amount_minor,
        currency,
        one_off,
        is_current,
        plan_active,
        product_active,
        product_tenant,
        plan_product,
    ) in rows
    {
        if !is_current {
            return Ok(CheckoutPrice::Withdrawn(
                "the price mapping has been superseded".to_string(),
            ));
        }
        // A mapping with no plan pinned resolves nothing here — failing closed,
        // because falling back to any active plan would sell whichever row the
        // planner reached first.
        if plan_id.is_none() || plan_active != Some(true) {
            return Ok(CheckoutPrice::Withdrawn(
                "the plan this price belongs to is not active".to_string(),
            ));
        }
        // **The plan must belong to the product it is mapped beside.** Joining
        // by plan id alone accepts an ACTIVE plan of a DIFFERENT product: the
        // checkout opens, the customer pays, and fulfilment then fails with
        // nothing to mint — the worst possible moment to discover it.
        if plan_product != Some(product_id) {
            return Ok(CheckoutPrice::Withdrawn(
                "the plan this price names belongs to a different product".to_string(),
            ));
        }
        if product_active != Some(true) {
            return Ok(CheckoutPrice::Withdrawn(
                "the product this price sells is not active".to_string(),
            ));
        }
        let Some(tenant) = product_tenant else {
            return Ok(CheckoutPrice::Withdrawn(
                "the product this price sells has no owner".to_string(),
            ));
        };
        tenants.insert(tenant);
        members.push((
            ProviderMapping {
                product_id,
                plan_id,
                billing_interval,
                duration_days,
                amount_minor,
                currency,
            },
            one_off,
        ));
    }

    // One payment cannot be two shapes, and cannot be collected by two sellers.
    // Rows that disagree are a misconfiguration, not a choice to resolve: the
    // checkout would have to pick one and silently sell under it.
    if tenants.len() > 1 {
        return Ok(CheckoutPrice::Withdrawn(
            "the products this price sells belong to different sellers".to_string(),
        ));
    }
    let first = &members[0];
    let disagrees = members.iter().any(|(m, one_off)| {
        *one_off != first.1
            || m.billing_interval != first.0.billing_interval
            || m.duration_days != first.0.duration_days
            || m.amount_minor != first.0.amount_minor
            || m.currency != first.0.currency
    });
    if disagrees {
        return Ok(CheckoutPrice::Withdrawn(
            "the mappings for this price disagree on the sale shape or the amount".to_string(),
        ));
    }

    let one_off = first.1;
    let billing_interval = first.0.billing_interval.clone();
    let duration_days = first.0.duration_days;
    let amount_minor = first.0.amount_minor;
    let currency = first.0.currency.clone();
    Ok(CheckoutPrice::OnSale(Box::new(CheckoutBundle {
        members: members.into_iter().map(|(m, _)| m).collect(),
        one_off,
        billing_interval,
        duration_days,
        amount_minor,
        currency,
        collecting_tenant: tenants.into_iter().next().expect("one tenant"),
    })))
}

/// What a checkout session promised, written before the session existed.
#[derive(Debug, Clone)]
pub struct CheckoutIntent {
    pub id: Uuid,
    pub provider: String,
    /// Whose payment account opened it.
    pub provider_account: String,
    pub session_id: Option<String>,
    pub tenant_id: String,
    pub tenant_slug: Option<String>,
    pub one_off: bool,
    pub billing_interval: Option<String>,
    pub duration_days: Option<i32>,
    pub amount_minor: Option<i64>,
    pub currency: Option<String>,
    pub seats: i32,
    /// `(product_id, plan_id)` per member, in the order the checkout resolved.
    pub members: Vec<(Uuid, Uuid)>,
    /// Why `members` is empty, when it should not be.
    ///
    /// Kept beside the list rather than raised as an error from the read: the
    /// rest of the row — whose provider, which session, which tenant — is still
    /// perfectly readable, and it is what decides whether this payment is
    /// allowed to touch this intent at all. Refusing to read the row would
    /// leave a paid checkout open forever because one column is corrupt.
    pub members_error: Option<String>,
    pub status: String,
    pub expires_at: DateTime<Utc>,
    pub unfulfillable_reason: Option<String>,
    pub settled_at: Option<DateTime<Utc>>,
}

/// Where a session stands. Five answers, and none of them is "look elsewhere".
///
/// A payment that names a session the engine has never heard of is a payment
/// for something it did not sell. A payment for an expired or already-settled
/// intent is not a licence waiting to be minted either. Collapsing any of these
/// into "resolve from the catalogue instead" is how a purchase gets fulfilled
/// against a price nobody was shown.
#[derive(Debug, Clone)]
pub enum CheckoutIntentState {
    /// Nothing recorded under this reference at all.
    Missing,
    /// Recorded, but no session was ever attached — the checkout never became
    /// payable. A payment quoting it is a payment for something that was not
    /// on sale, and delivering it would mint against a promise never made.
    Pending(Box<CheckoutIntent>),
    /// The session was never made payable and nobody paid. No refund is owed;
    /// this must never reach the refund queue.
    Abandoned(Box<CheckoutIntent>),
    /// Recorded, unpaid, still inside its window. The authority for fulfilment.
    Open(Box<CheckoutIntent>),
    /// Recorded and past its window. A session nobody is being shown a price
    /// for; paying into it must not mint against today's catalogue.
    Expired(Box<CheckoutIntent>),
    /// Already delivered. A redelivered webhook, not a second purchase.
    Fulfilled(Box<CheckoutIntent>),
    /// Paid and never delivered. Terminal, and owed a refund.
    PaidUnfulfilled(Box<CheckoutIntent>),
}

impl CheckoutIntentState {
    /// The intent behind any state that has one.
    pub fn intent(&self) -> Option<&CheckoutIntent> {
        match self {
            CheckoutIntentState::Missing => None,
            CheckoutIntentState::Pending(i)
            | CheckoutIntentState::Abandoned(i)
            | CheckoutIntentState::Open(i)
            | CheckoutIntentState::Expired(i)
            | CheckoutIntentState::Fulfilled(i)
            | CheckoutIntentState::PaidUnfulfilled(i) => Some(i),
        }
    }
}

/// Write what this checkout is for, BEFORE the provider is asked to open it.
///
/// The order matters and it is the whole point. Written after the provider
/// call, a failure to record leaves a payable URL in a customer's browser with
/// no record of what it buys — and fulfilment falls back to whatever the
/// catalogue says an hour later. Written first, a session can never exist at
/// the provider without an intent here.
///
/// The returned id is embedded in the provider's metadata, so a webhook can
/// find its intent even if attaching the session id failed.
#[allow(clippy::too_many_arguments)]
pub async fn create_checkout_intent(
    pool: &PgPool,
    provider: &str,
    // Whose payment account will collect. Must be the same value the webhook
    // derives, or the money lands and the intent cannot be found.
    provider_account: &str,
    tenant_id: &str,
    tenant_slug: Option<&str>,
    one_off: bool,
    billing_interval: Option<&str>,
    duration_days: Option<i32>,
    amount_minor: Option<i64>,
    currency: Option<&str>,
    seats: i32,
    members: &[(Uuid, Uuid)],
    ttl_hours: i64,
) -> Result<Uuid> {
    let id = Uuid::new_v4();
    let members_json = serde_json::json!(members
        .iter()
        .map(|(p, pl)| serde_json::json!({ "product_id": p, "plan_id": pl }))
        .collect::<Vec<_>>());
    sqlx::query(
        "INSERT INTO checkout_intents \
             (id, provider, provider_account, tenant_id, tenant_slug, one_off, \
              billing_interval, duration_days, amount_minor, currency, seats, \
              members, expires_at, status) \
         VALUES ($1, $2, $13, $3, $4, $5, $6, $7, $8, $9, $10, $11, \
                 NOW() + ($12 || ' hours')::interval, 'pending')",
    )
    .bind(id)
    .bind(provider)
    .bind(tenant_id)
    .bind(tenant_slug)
    .bind(one_off)
    .bind(billing_interval)
    .bind(duration_days)
    .bind(amount_minor)
    .bind(currency)
    .bind(seats)
    .bind(members_json)
    .bind(ttl_hours.clamp(1, 24 * 30).to_string())
    .bind(provider_account)
    .execute(pool)
    .await?;
    Ok(id)
}

/// Attach the session the provider handed back, and open the intent.
///
/// Fails if the row is not `pending`: attaching a second session to one intent
/// would make one promise answer two payments.
pub async fn attach_provider_session(pool: &PgPool, id: Uuid, session_id: &str) -> Result<()> {
    let done = sqlx::query(
        "UPDATE checkout_intents SET session_id = $2, status = 'open' \
          WHERE id = $1 AND status = 'pending'",
    )
    .bind(id)
    .bind(session_id)
    .execute(pool)
    .await?;
    if done.rows_affected() == 0 {
        return Err(crate::error::Error::ValidationError(format!(
            "checkout intent {id} is not pending; a session cannot be attached to it"
        )));
    }
    Ok(())
}

/// What a checkout said it was selling, or why it cannot be read.
///
/// The stored list is the whole answer to "what was bought". Dropping an entry
/// that does not parse turns a bundle of three into a delivery of two, and an
/// unreadable list into an empty one — which the caller then indexes, or sells
/// nothing against. Both are silent, and both happen after the money moved.
fn decode_members(id: Uuid, members: &serde_json::Value) -> Result<Vec<(Uuid, Uuid)>> {
    let unreadable = |what: &str| {
        crate::error::Error::ValidationError(format!("checkout intent {id} cannot be read: {what}"))
    };
    let rows = members
        .as_array()
        .ok_or_else(|| unreadable("its member list is not a list"))?;
    if rows.is_empty() {
        return Err(unreadable("it names no product at all"));
    }
    let mut out = Vec::with_capacity(rows.len());
    for (n, m) in rows.iter().enumerate() {
        let field = |key: &str| -> Result<Uuid> {
            m.get(key)
                .and_then(|v| v.as_str())
                .ok_or_else(|| unreadable(&format!("member {n} has no {key}")))?
                .parse()
                .map_err(|_| unreadable(&format!("member {n} has an unreadable {key}")))
        };
        out.push((field("product_id")?, field("plan_id")?));
    }
    Ok(out)
}

/// One `checkout_intents` row, exactly as the columns come back.
///
/// A struct rather than a tuple: sqlx implements `FromRow` for tuples only up
/// to sixteen elements, and this row has more.
#[derive(sqlx::FromRow)]
struct IntentRow {
    id: Uuid,
    provider: String,
    provider_account: String,
    session_id: Option<String>,
    tenant_id: String,
    tenant_slug: Option<String>,
    one_off: bool,
    billing_interval: Option<String>,
    duration_days: Option<i32>,
    amount_minor: Option<i64>,
    currency: Option<String>,
    seats: i32,
    members: serde_json::Value,
    status: String,
    expires_at: DateTime<Utc>,
    unfulfillable_reason: Option<String>,
    settled_at: Option<DateTime<Utc>>,
}

impl From<IntentRow> for CheckoutIntent {
    fn from(r: IntentRow) -> Self {
        let (members, members_error) = match decode_members(r.id, &r.members) {
            Ok(m) => (m, None),
            Err(e) => (vec![], Some(e.to_string())),
        };
        CheckoutIntent {
            id: r.id,
            provider: r.provider,
            provider_account: r.provider_account,
            session_id: r.session_id,
            tenant_id: r.tenant_id,
            tenant_slug: r.tenant_slug,
            one_off: r.one_off,
            billing_interval: r.billing_interval,
            duration_days: r.duration_days,
            amount_minor: r.amount_minor,
            currency: r.currency,
            seats: r.seats,
            members,
            members_error,
            status: r.status,
            expires_at: r.expires_at,
            unfulfillable_reason: r.unfulfillable_reason,
            settled_at: r.settled_at,
        }
    }
}

async fn read_intent(
    pool: &PgPool,
    sql: &str,
    bind1: &str,
    bind2: Option<&str>,
    bind3: Option<&str>,
    by_id: Option<Uuid>,
) -> Result<Option<CheckoutIntent>> {
    let mut q = sqlx::query_as::<_, IntentRow>(sql);
    if let Some(id) = by_id {
        q = q.bind(id);
    } else {
        q = q.bind(bind1);
        for b in [bind2, bind3].into_iter().flatten() {
            q = q.bind(b);
        }
    }
    Ok(q.fetch_optional(pool).await?.map(CheckoutIntent::from))
}

const INTENT_COLUMNS: &str = "id, provider, provider_account, session_id, tenant_id, tenant_slug, \
     one_off, billing_interval, duration_days, amount_minor, currency, seats, \
     members, status, expires_at, unfulfillable_reason, settled_at";

/// Where an intent stands, from the row itself.
pub fn classify_intent(intent: Option<CheckoutIntent>) -> CheckoutIntentState {
    classify(intent)
}

fn classify(intent: Option<CheckoutIntent>) -> CheckoutIntentState {
    let Some(i) = intent else {
        return CheckoutIntentState::Missing;
    };
    match i.status.as_str() {
        "fulfilled" => CheckoutIntentState::Fulfilled(Box::new(i)),
        "paid_unfulfilled" => CheckoutIntentState::PaidUnfulfilled(Box::new(i)),
        "abandoned" => CheckoutIntentState::Abandoned(Box::new(i)),
        "pending" => CheckoutIntentState::Pending(Box::new(i)),
        _ if i.expires_at < Utc::now() => CheckoutIntentState::Expired(Box::new(i)),
        _ => CheckoutIntentState::Open(Box::new(i)),
    }
}

/// Where the session behind a payment stands.
pub async fn checkout_intent_state(
    pool: &PgPool,
    provider: &str,
    provider_account: &str,
    session_id: &str,
) -> Result<CheckoutIntentState> {
    let sql = format!(
        "SELECT {INTENT_COLUMNS} FROM checkout_intents \
          WHERE provider = $1 AND session_id = $2 AND provider_account = $3"
    );
    Ok(classify(
        read_intent(
            pool,
            &sql,
            provider,
            Some(session_id),
            Some(provider_account),
            None,
        )
        .await?,
    ))
}

/// The same, by the id the checkout embedded in the provider's metadata.
///
/// The session id can be missing — attaching it is a separate write, and it can
/// fail — but the id travels with the payment itself.
pub async fn checkout_intent_state_by_id(pool: &PgPool, id: Uuid) -> Result<CheckoutIntentState> {
    let sql = format!("SELECT {INTENT_COLUMNS} FROM checkout_intents WHERE id = $1");
    Ok(classify(
        read_intent(pool, &sql, "", None, None, Some(id)).await?,
    ))
}

/// Mark an intent delivered, in the transaction that delivered it.
///
/// Committed with the licence and the webhook event: settled separately, a
/// crash between the two leaves a delivered purchase sitting in the queue an
/// operator refunds from.
///
/// Fails if the row is not open — a transition out of a terminal state is a bug
/// worth surfacing, not a no-op worth swallowing.
pub async fn settle_checkout_intent_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
) -> Result<()> {
    let done = sqlx::query(
        "UPDATE checkout_intents SET status = 'fulfilled', settled_at = NOW() \
          WHERE id = $1 AND status = 'open'",
    )
    .bind(id)
    .execute(&mut **tx)
    .await?;
    if done.rows_affected() == 0 {
        return Err(crate::error::Error::ValidationError(format!(
            "checkout intent {id} cannot be settled: it is not open"
        )));
    }
    Ok(())
}

/// Money taken, nothing delivered, and it never will be.
///
/// A terminal state, deliberately. Answering the provider 503 forever means it
/// retries forever, nobody is told, and a customer who paid waits for a licence
/// nobody will mint. Recorded here it is a queue an operator reads.
///
/// **The engine cannot issue a refund.** It receives a provider's refund
/// webhooks; it has no outbound call to ask for one. This records the debt so a
/// person can settle it — it does not settle it.
pub async fn mark_paid_unfulfilled_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    reason: &str,
) -> Result<()> {
    let done = sqlx::query(
        "UPDATE checkout_intents \
            SET status = 'paid_unfulfilled', unfulfillable_reason = $2, \
                settled_at = NOW() \
          WHERE id = $1 AND status IN ('open', 'pending', 'abandoned')",
    )
    .bind(id)
    .bind(reason)
    .execute(&mut **tx)
    .await?;
    if done.rows_affected() == 0 {
        return Err(crate::error::Error::ValidationError(format!(
            "checkout intent {id} cannot be marked unfulfilled: it is already settled"
        )));
    }
    Ok(())
}

/// The same two transitions outside a transaction, for a caller that has none.
pub async fn mark_paid_unfulfilled(pool: &PgPool, id: Uuid, reason: &str) -> Result<()> {
    let mut tx = pool.begin().await?;
    mark_paid_unfulfilled_in_tx(&mut tx, id, reason).await?;
    tx.commit().await?;
    Ok(())
}

/// The checkout never became payable, and nobody paid.
///
/// Distinct from [`mark_paid_unfulfilled`] and it matters: that one is a debt.
/// A session that failed to open, or failed to attach, took no money — filing
/// it as a debt fills the refund queue with purchases nobody paid for, and an
/// operator working that list refunds nothing, repeatedly.
pub async fn mark_abandoned(pool: &PgPool, id: Uuid, reason: &str) -> Result<()> {
    let done = sqlx::query(
        "UPDATE checkout_intents \
            SET status = 'abandoned', unfulfillable_reason = $2, settled_at = NOW() \
          WHERE id = $1 AND status IN ('pending', 'open')",
    )
    .bind(id)
    .bind(reason)
    .execute(pool)
    .await?;
    if done.rows_affected() == 0 {
        return Err(crate::error::Error::ValidationError(format!(
            "checkout intent {id} cannot be abandoned: it is already settled"
        )));
    }
    Ok(())
}

/// The advisory lock every write about ONE payment takes.
///
/// A reversal and the delivery it reverses can arrive in either order and at
/// the same time. Both take this lock on the payment's identity — provider,
/// collecting account, reference — so whichever commits first is seen by the
/// other: a delivery checks for a recorded reversal after the lock, a
/// reversal is recorded under it before the grants are looked up.
/// The advisory-lock key of one payment on one collecting account.
pub fn payment_lock_key(provider: &str, provider_account: &str, purchase_ref: &str) -> String {
    format!("payment:{provider}:{provider_account}:{purchase_ref}")
}

/// The advisory-lock key of one subscription on one collecting account.
pub fn subscription_lock_key(
    provider: &str,
    provider_account: &str,
    subscription_ref: &str,
) -> String {
    format!("subscription:{provider}:{provider_account}:{subscription_ref}")
}

/// The advisory-lock key of one usage right — the one an account holds on a
/// product in one environment, which is what `usage_rights` is unique on.
///
/// A right is funded by whatever pays for it: the subscription it was bought
/// on, a prepaid period on top, a second subscription for the same product.
/// A subscription's lock serialises its own renewals and nothing else, so the
/// terms a renewal reads "before" it writes could be a prepaid purchase
/// halfway through writing its own. Every writer of a right takes this key
/// AFTER the payment and subscription keys it holds, and never in the same
/// call as them: the keys are sorted inside a call, and `right:` would sort
/// before `subscription:`.
pub fn right_lock_key(tenant_id: &str, product_id: Uuid, environment: &str) -> String {
    format!("right:{tenant_id}:{product_id}:{environment}")
}

/// Serialise on what funds a grant: a payment, a subscription, or both.
///
/// One transaction-scoped advisory lock per key, taken in sorted order so two
/// callers wanting the same two keys cannot each hold one and wait for the
/// other. Held until the transaction ends — there is no unlock.
///
/// **Who takes it, and in what order with the row locks.** The lifecycle
/// handlers (reversal, subscription end) take ONE key, then enumerate the
/// grants under it, then write to those rows. A transfer or a reissue takes
/// EVERY key of its source, then locks the source row `FOR UPDATE`, then
/// copies the funding onto the replacement. Advisory first, row second, on
/// both sides — a transfer never waits for an advisory lock while holding a
/// row, so a handler waiting on that row cannot be waited on in turn. The
/// handler's enumeration therefore sees the replacement if the transfer
/// committed first, and the transfer sees the ended funding if the handler
/// did.
pub async fn lock_funding_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    keys: &[String],
) -> Result<()> {
    let mut keys: Vec<&String> = keys.iter().collect();
    keys.sort();
    keys.dedup();
    for key in keys {
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
            .bind(key)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

pub async fn lock_payment_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    provider: &str,
    provider_account: &str,
    purchase_ref: &str,
) -> Result<()> {
    lock_funding_in_tx(
        tx,
        &[payment_lock_key(provider, provider_account, purchase_ref)],
    )
    .await
}

/// Every lock key a licence's funding answers to: its subscription, its
/// payment, both or neither. Read without locking the licence — the links are
/// written once and never moved — so a caller can take these BEFORE the row.
pub async fn funding_lock_keys_for_license<'e, E>(
    executor: E,
    license_id: Uuid,
) -> Result<Vec<String>>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let rows: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT 'subscription', provider, provider_account, subscription_ref \
           FROM license_subscriptions WHERE license_id = $1 \
         UNION ALL \
         SELECT 'payment', provider, provider_account, purchase_ref \
           FROM license_purchases WHERE license_id = $1",
    )
    .bind(license_id)
    .fetch_all(executor)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(kind, provider, account, reference)| match kind.as_str() {
            "payment" => payment_lock_key(&provider, &account, &reference),
            _ => subscription_lock_key(&provider, &account, &reference),
        })
        .collect())
}

/// Whether the payment that bought this licence has been reversed.
///
/// `Some((payment, kind))` when it has. Asked by a transfer or a reissue
/// after it holds the funding locks and the source row: a replacement of a
/// licence whose money went back would be a licence for nothing.
pub async fn license_payment_reversed_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    license_id: Uuid,
) -> Result<Option<(String, String)>> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT r.purchase_ref, r.kind \
           FROM license_purchases p \
           JOIN payment_reversals r \
             ON r.provider = p.provider \
            AND r.provider_account = p.provider_account \
            AND r.purchase_ref = p.purchase_ref \
          WHERE p.license_id = $1",
    )
    .bind(license_id)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(row)
}

/// Write a reversal down inside a transaction the caller already holds the
/// payment lock in — see [`record_payment_reversal`] for the pool form.
pub async fn record_payment_reversal_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    provider: &str,
    provider_account: &str,
    purchase_ref: &str,
    kind: &str,
    event_id: &str,
) -> Result<()> {
    lock_payment_in_tx(tx, provider, provider_account, purchase_ref).await?;
    sqlx::query(
        "INSERT INTO payment_reversals \
            (provider, provider_account, purchase_ref, kind, event_id, recorded_at) \
         VALUES ($1, $2, $3, $4, $5, NOW()) \
         ON CONFLICT (provider, provider_account, purchase_ref) DO NOTHING",
    )
    .bind(provider)
    .bind(provider_account)
    .bind(purchase_ref)
    .bind(kind)
    .bind(event_id)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// What a payment's terms were written for: a licence or a right.
pub const TERMS_FOR_LICENSE: &str = "license";
pub const TERMS_FOR_RIGHT: &str = "right";

/// What a grant holds at one moment: its paid-through date, its plan, and —
/// for a licence — the seats it was sized for and the ceiling that gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantTerms {
    pub expires_at: chrono::DateTime<chrono::Utc>,
    pub plan_id: Option<Uuid>,
    pub seats: Option<i32>,
    pub max_activations: Option<i32>,
}

/// What one payment did to one grant: the terms it found and the terms it
/// left, and whether that money has since gone back.
///
/// **One row per (payment, grant), kept for good — for EVERY payment.** A
/// reversal names the payment and nothing else, and a renewal's payment is
/// linked nowhere else — `license_purchases` holds the FIRST payment only.
/// The row is how a refunded twelfth invoice finds what it paid for. It is
/// also what makes the undoing coherent: a refunded upgrade takes its plan
/// and its seats back with it, a refunded renewal takes its term, and
/// whatever OTHER payments bought is recomputed from their rows rather than
/// guessed from the previous aggregate. That is the model the app-store intake
/// already keeps per transaction — `store_paid_transactions` — applied to the
/// provider webhooks.
///
/// The payment that DELIVERED the grant writes a row too (`created_grant`),
/// and so does a prepaid purchase that extended a right it did not create
/// (no `subscription_ref`). A usage right is one row per account and product,
/// and anything can pay for it — the subscription it was bought on, a prepaid
/// period, a second subscription. Without every contribution on the ledger,
/// "what the grant held before the first recorded payment" is taken for a
/// floor nobody can refund, when it may be the very period being refunded, or
/// one a later purchase paid for that the recomputation then throws away.
#[derive(Debug, Clone)]
pub struct PaymentTerms {
    pub purchase_ref: String,
    /// The subscription the payment renewed or started, when there is one. A
    /// prepaid purchase has none.
    pub subscription_ref: Option<String>,
    pub grant_kind: String,
    pub grant_id: Uuid,
    /// This payment delivered the grant: nothing was owed before it, and
    /// `before` is a placeholder nothing reads.
    pub created_grant: bool,
    pub before: GrantTerms,
    pub after: GrantTerms,
    pub reversed: bool,
    pub recorded_at: chrono::DateTime<chrono::Utc>,
}

#[derive(sqlx::FromRow)]
struct PaymentTermsRow {
    purchase_ref: String,
    subscription_ref: Option<String>,
    grant_kind: String,
    grant_id: Uuid,
    created_grant: bool,
    expires_before: chrono::DateTime<chrono::Utc>,
    expires_after: chrono::DateTime<chrono::Utc>,
    plan_before: Option<Uuid>,
    plan_after: Option<Uuid>,
    seats_before: Option<i32>,
    seats_after: Option<i32>,
    max_activations_before: Option<i32>,
    max_activations_after: Option<i32>,
    reversed: bool,
    recorded_at: chrono::DateTime<chrono::Utc>,
}

impl From<PaymentTermsRow> for PaymentTerms {
    fn from(r: PaymentTermsRow) -> Self {
        PaymentTerms {
            purchase_ref: r.purchase_ref,
            subscription_ref: r.subscription_ref,
            grant_kind: r.grant_kind,
            grant_id: r.grant_id,
            created_grant: r.created_grant,
            before: GrantTerms {
                expires_at: r.expires_before,
                plan_id: r.plan_before,
                seats: r.seats_before,
                max_activations: r.max_activations_before,
            },
            after: GrantTerms {
                expires_at: r.expires_after,
                plan_id: r.plan_after,
                seats: r.seats_after,
                max_activations: r.max_activations_after,
            },
            reversed: r.reversed,
            recorded_at: r.recorded_at,
        }
    }
}

const PAYMENT_TERMS_COLUMNS: &str =
    "t.purchase_ref, t.subscription_ref, t.grant_kind, t.grant_id, t.created_grant, \
     t.expires_before, t.expires_after, t.plan_before, t.plan_after, \
     t.seats_before, t.seats_after, t.max_activations_before, t.max_activations_after, \
     (r.purchase_ref IS NOT NULL) AS reversed, t.recorded_at";

const PAYMENT_TERMS_FROM: &str = "FROM payment_terms t \
     LEFT JOIN payment_reversals r \
       ON r.provider = t.provider AND r.provider_account = t.provider_account \
      AND r.purchase_ref = t.purchase_ref";

/// Write down what a payment did to a grant.
///
/// Called inside the transaction that applied the payment, under the
/// payment's lock, the subscription's when there is one, and the right's for
/// a usage right. `before` is what the grant held when that transaction read
/// it, after locking — `None` when the payment delivered the grant and
/// nothing was held before it; `after` is what the payment leaves: the date
/// IT reaches, and the plan, seats and ceiling the grant holds now. A
/// redelivery of the same payment — a plan change that failed and is retried,
/// say — finds its row and rewrites only the `after` half: the `before` half
/// is the baseline this payment started from, and the retry's own reading of
/// "before" would be the state this very payment had already left. For the
/// same reason a delivery's row stays a delivery's when the first invoice of
/// its subscription, carrying the same payment, writes its own.
///
/// `recorded_at` is the clock, not the transaction's start: two payments for
/// one grant are serialised by its lock, so the order they were applied in is
/// the order the clock shows, which `NOW()` — fixed when a transaction began,
/// before it waited for the lock — would not guarantee.
#[allow(clippy::too_many_arguments)]
pub async fn record_payment_terms_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    provider: &str,
    provider_account: &str,
    purchase_ref: &str,
    subscription_ref: Option<&str>,
    grant_kind: &str,
    grant_id: Uuid,
    before: Option<GrantTerms>,
    after: GrantTerms,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO payment_terms \
            (provider, provider_account, purchase_ref, subscription_ref, grant_kind, grant_id, \
             created_grant, expires_before, expires_after, plan_before, plan_after, \
             seats_before, seats_after, max_activations_before, max_activations_after, \
             recorded_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, \
                 clock_timestamp()) \
         ON CONFLICT (provider, provider_account, purchase_ref, grant_kind, grant_id) \
         DO UPDATE SET expires_after = EXCLUDED.expires_after, \
                       plan_after = EXCLUDED.plan_after, \
                       seats_after = EXCLUDED.seats_after, \
                       max_activations_after = EXCLUDED.max_activations_after",
    )
    .bind(provider)
    .bind(provider_account)
    .bind(purchase_ref)
    .bind(subscription_ref)
    .bind(grant_kind)
    .bind(grant_id)
    .bind(before.is_none())
    .bind(before.map_or(after.expires_at, |b| b.expires_at))
    .bind(after.expires_at)
    .bind(before.and_then(|b| b.plan_id))
    .bind(after.plan_id)
    .bind(before.and_then(|b| b.seats))
    .bind(after.seats)
    .bind(before.and_then(|b| b.max_activations))
    .bind(after.max_activations)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Every grant a payment wrote terms for, on its collecting account.
pub async fn terms_for_payment<'e, E>(
    executor: E,
    provider: &str,
    provider_account: &str,
    purchase_ref: &str,
) -> Result<Vec<PaymentTerms>>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let sql = format!(
        "SELECT {PAYMENT_TERMS_COLUMNS} {PAYMENT_TERMS_FROM} \
          WHERE t.provider = $1 AND t.provider_account = $2 AND t.purchase_ref = $3 \
          ORDER BY t.grant_kind, t.grant_id"
    );
    let rows = sqlx::query_as::<_, PaymentTermsRow>(&sql)
        .bind(provider)
        .bind(provider_account)
        .bind(purchase_ref)
        .fetch_all(executor)
        .await?;
    Ok(rows.into_iter().map(PaymentTerms::from).collect())
}

/// Every payment that wrote terms for a grant, oldest first.
pub async fn terms_for_grant<'e, E>(
    executor: E,
    grant_kind: &str,
    grant_id: Uuid,
) -> Result<Vec<PaymentTerms>>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let sql = format!(
        "SELECT {PAYMENT_TERMS_COLUMNS} {PAYMENT_TERMS_FROM} \
          WHERE t.grant_kind = $1 AND t.grant_id = $2 \
          ORDER BY t.recorded_at, t.purchase_ref"
    );
    let rows = sqlx::query_as::<_, PaymentTermsRow>(&sql)
        .bind(grant_kind)
        .bind(grant_id)
        .fetch_all(executor)
        .await?;
    Ok(rows.into_iter().map(PaymentTerms::from).collect())
}

/// What a grant's ledger says it is owed — see [`terms_owed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owed {
    /// No payment ever wrote terms for the grant: there is nothing to
    /// recompute from, and the grant keeps what it has.
    Unknown,
    /// Every payment that funded the grant went back, the one that delivered
    /// it included. Nothing is owed: the grant ends.
    Nothing,
    /// What the payments still standing owe.
    Terms(GrantTerms),
}

/// The terms a grant is owed by the payments that still stand.
///
/// * the **baseline** is what the grant held before the first recorded
///   payment touched it — the `before` of the oldest row, reversed or not —
///   when that payment found a grant already there: one delivered before
///   terms were kept, whose funding nobody can name. Nothing before that is
///   undone, because nothing before that is known. When the oldest row is
///   the delivery's own, there is no baseline: a grant whose every payment
///   went back, delivery included, is owed nothing;
/// * the **paid-through date** is the furthest any unreversed payment
///   reaches, or the baseline's if none does. A refunded month is taken
///   back; a month another payment reached past is kept — a later renewal of
///   the same subscription, a prepaid period on top, a second subscription —
///   whichever order the two were refunded or delivered in, and a shorter
///   period nobody refunded keeps counting;
/// * the **plan, seats and ceiling** are those of whichever reaches that
///   date — the one payment whose money still covers the period the grant is
///   in — the most recent of them on a tie, and the baseline's when the
///   baseline reaches past every payment still standing, or when every
///   payment went back. A refunded upgrade therefore gives back its plan and
///   its seats even when it extended nothing; a refunded renewal after an
///   upgrade keeps the upgrade, which the invoices since have paid for; and
///   a shorter period on a smaller plan, whenever it arrives, never takes
///   the plan from the longer period somebody else paid for.
///
/// This is the one rule every payment goes through — delivery, renewal,
/// prepaid purchase, refund — so what a grant holds never depends on the
/// order its payments arrived in.
pub fn terms_owed(terms: &[PaymentTerms]) -> Owed {
    let Some(first) = terms.first() else {
        return Owed::Unknown;
    };
    // The baseline competes like a payment that reaches its own date and was
    // recorded before every other: what was paid for before the records
    // began is still paid for, and a real payment wins a tie with it.
    let baseline =
        (!first.created_grant).then_some((first.before, chrono::DateTime::<chrono::Utc>::MIN_UTC));
    let decides = baseline
        .into_iter()
        .chain(
            terms
                .iter()
                .filter(|t| !t.reversed)
                .map(|t| (t.after, t.recorded_at)),
        )
        .max_by_key(|(terms, recorded_at)| (terms.expires_at, *recorded_at));
    match decides {
        None => Owed::Nothing,
        Some((terms, _)) => Owed::Terms(terms),
    }
}

/// What a recomputation left: the terms applied, and whether the plan moved
/// — the one change a gateway is told about.
#[derive(Debug, Clone, Copy)]
pub struct RecomputedTerms {
    pub terms: GrantTerms,
    pub changed: bool,
    pub plan_changed: bool,
}

/// What putting a grant on its owed terms did.
#[derive(Debug, Clone, Copy)]
pub enum Recomputed {
    /// No payment ever wrote terms for the grant, or there is no such grant:
    /// nothing was touched.
    Unknown,
    /// Nothing is owed — every payment that funded the grant went back. A
    /// right is ended here (`ended` says whether it was still in force); a
    /// licence is left to the caller, whose revocation carries an audit row.
    NothingOwed { ended: bool },
    /// The grant was put on its terms, or already held them.
    Applied(RecomputedTerms),
}

/// Put a licence on the terms its standing payments owe it — see
/// [`terms_owed`].
///
/// Called under the subscription's lock, after a reversal was written: that
/// lock is what every renewal of the subscription takes before it writes a
/// row, so the rows read here are all there are, and nothing is being added
/// while they are applied. Writes only what differs, only on a licence still
/// in force — a revoked or suspended one is somebody else's decision, and the
/// terms it would be owed are moot.
pub async fn apply_owed_license_terms_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    license_id: Uuid,
) -> Result<Recomputed> {
    let terms = terms_for_grant(&mut **tx, TERMS_FOR_LICENSE, license_id).await?;
    let owed = match terms_owed(&terms) {
        Owed::Unknown => return Ok(Recomputed::Unknown),
        Owed::Nothing => return Ok(Recomputed::NothingOwed { ended: false }),
        Owed::Terms(owed) => owed,
    };
    /// (expires_at, plan_id, max_activations, status, seats) as the licence
    /// and its subscription row hold them now.
    type Held = (
        chrono::DateTime<chrono::Utc>,
        Option<Uuid>,
        i32,
        String,
        Option<i32>,
    );
    let current: Option<Held> = sqlx::query_as(
        "SELECT l.expires_at, l.plan_id, l.max_activations, l.status, s.seats \
           FROM licenses l LEFT JOIN license_subscriptions s ON s.license_id = l.id \
          WHERE l.id = $1 FOR UPDATE OF l",
    )
    .bind(license_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((expires_at, plan_id, max_activations, status, seats)) = current else {
        return Ok(Recomputed::Unknown);
    };
    let in_force = status == "active" || status == "pending_activation";
    let ceiling = owed.max_activations.unwrap_or(max_activations);
    let plan_changed = in_force && plan_id != owed.plan_id;
    let changed =
        in_force && (expires_at != owed.expires_at || plan_changed || max_activations != ceiling);
    if changed {
        sqlx::query(
            "UPDATE licenses SET expires_at = $2, plan_id = $3, max_activations = $4, \
                    updated_at = NOW(), \
                    over_cap_since = CASE WHEN current_activations > $4 \
                                          THEN COALESCE(over_cap_since, NOW()) \
                                          ELSE NULL END \
              WHERE id = $1",
        )
        .bind(license_id)
        .bind(owed.expires_at)
        .bind(owed.plan_id)
        .bind(ceiling)
        .execute(&mut **tx)
        .await?;
        if plan_changed {
            let license =
                crate::db::repositories::LicenseRepository::get_by_id_for_update(tx, license_id)
                    .await?
                    .ok_or_else(|| crate::error::Error::LicenseNotFound(license_id.to_string()))?;
            crate::webhooks::enqueue_license_event_in_tx(
                tx,
                crate::models::WebhookEventType::LicensePlanChanged,
                &license,
                None,
                None,
                None,
                None,
            )
            .await?;
        }
    }
    if in_force && seats != owed.seats {
        sqlx::query("UPDATE license_subscriptions SET seats = $2 WHERE license_id = $1")
            .bind(license_id)
            .bind(owed.seats)
            .execute(&mut **tx)
            .await?;
    }
    Ok(Recomputed::Applied(RecomputedTerms {
        terms: GrantTerms {
            max_activations: Some(ceiling),
            ..owed
        },
        changed,
        plan_changed,
    }))
}

/// The same, for a usage right: its paid-through date and its plan — or its
/// end, when no payment that funded it still stands.
///
/// Called under the right's own lock, which every payment for it writes
/// under: the rows read here are every contribution there is — the
/// subscription it was bought on, a prepaid period, another subscription —
/// so a refund of one of them leaves exactly what the others paid for.
pub async fn apply_owed_right_terms_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    right_id: Uuid,
) -> Result<Recomputed> {
    let terms = terms_for_grant(&mut **tx, TERMS_FOR_RIGHT, right_id).await?;
    let owed = match terms_owed(&terms) {
        Owed::Unknown => return Ok(Recomputed::Unknown),
        Owed::Nothing => {
            // `Revoked`, not `Suspended`, and for the reason the reversal
            // handler gives: a cancelled subscription keeps what it paid for
            // until the period ends, a refunded one paid for nothing.
            let ended = sqlx::query(
                "UPDATE usage_rights SET status = 'revoked', updated_at = NOW() \
                  WHERE id = $1 AND status = 'active'",
            )
            .bind(right_id)
            .execute(&mut **tx)
            .await?
            .rows_affected()
                > 0;
            return Ok(Recomputed::NothingOwed { ended });
        }
        Owed::Terms(owed) => owed,
    };
    let current: Option<(chrono::DateTime<chrono::Utc>, Uuid, String)> = sqlx::query_as(
        "SELECT expires_at, plan_id, status FROM usage_rights WHERE id = $1 FOR UPDATE",
    )
    .bind(right_id)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((expires_at, plan_id, status)) = current else {
        return Ok(Recomputed::Unknown);
    };
    // A right always has a plan; a row that recorded none for it keeps the
    // one it has.
    let plan = owed.plan_id.unwrap_or(plan_id);
    let in_force = status == "active";
    let plan_changed = in_force && plan != plan_id;
    let changed = in_force && (expires_at != owed.expires_at || plan_changed);
    if changed {
        sqlx::query(
            "UPDATE usage_rights SET expires_at = $2, plan_id = $3, updated_at = NOW() \
              WHERE id = $1",
        )
        .bind(right_id)
        .bind(owed.expires_at)
        .bind(plan)
        .execute(&mut **tx)
        .await?;
    }
    Ok(Recomputed::Applied(RecomputedTerms {
        terms: GrantTerms {
            plan_id: Some(plan),
            ..owed
        },
        changed,
        plan_changed,
    }))
}

/// Remember that a payment was reversed, whether or not it delivered anything.
///
/// A refund that arrived before the payment it reverses used to be answered
/// "nothing is linked to it" and forgotten — and the payment, delivered later
/// (a mapping pinned after the refund, a redelivery after an outage), minted
/// a licence for money that had already gone back. The row is keyed on the
/// payment's identity on the collecting account, so a later purchase under a
/// different reference is untouched, and a replay of the same reversal is a
/// no-op.
pub async fn record_payment_reversal(
    pool: &PgPool,
    provider: &str,
    provider_account: &str,
    purchase_ref: &str,
    kind: &str,
    event_id: &str,
) -> Result<()> {
    let mut tx = pool.begin().await?;
    record_payment_reversal_in_tx(
        &mut tx,
        provider,
        provider_account,
        purchase_ref,
        kind,
        event_id,
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Whether this payment is on record as reversed — asked under the payment's
/// lock, inside the transaction that is about to deliver it.
pub async fn payment_reversed_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    provider: &str,
    provider_account: &str,
    purchase_ref: &str,
) -> Result<Option<String>> {
    lock_payment_in_tx(tx, provider, provider_account, purchase_ref).await?;
    let kind: Option<(String,)> = sqlx::query_as(
        "SELECT kind FROM payment_reversals \
          WHERE provider = $1 AND provider_account = $2 AND purchase_ref = $3",
    )
    .bind(provider)
    .bind(provider_account)
    .bind(purchase_ref)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(kind.map(|k| k.0))
}

/// Abandon an open checkout from inside a transaction, saying why.
///
/// Unlike [`mark_abandoned`] this is silent on an intent already settled:
/// the caller is closing a purchase whose money went back, and the intent's
/// state is a detail of that, not a reason to roll the closure back.
pub async fn abandon_checkout_intent_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    id: Uuid,
    reason: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE checkout_intents \
            SET status = 'abandoned', unfulfillable_reason = $2, settled_at = NOW() \
          WHERE id = $1 AND status IN ('pending', 'open')",
    )
    .bind(id)
    .bind(reason)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// Record that a person has refunded a debt, with the provider's own reference.
///
/// The row stays `paid_unfulfilled` — it happened, and the history should say
/// so. What changes is that it leaves the queue.
pub async fn record_refund(
    pool: &PgPool,
    id: Uuid,
    refund_reference: &str,
    // Same scope as the queue, and enforced in the same statement rather than
    // read-then-check: a debt belonging to another tenant must be
    // indistinguishable from one that does not exist.
    tenant: Option<&str>,
) -> Result<()> {
    let done = sqlx::query(
        "UPDATE checkout_intents \
            SET refunded_at = NOW(), refund_reference = $2 \
          WHERE id = $1 AND status = 'paid_unfulfilled' AND refunded_at IS NULL \
            AND ($3::text IS NULL OR tenant_id = $3)",
    )
    .bind(id)
    .bind(refund_reference)
    .bind(tenant)
    .execute(pool)
    .await?;
    if done.rows_affected() == 0 {
        return Err(crate::error::Error::ValidationError(format!(
            "intent {id} is not an outstanding debt; nothing to record a refund against"
        )));
    }
    Ok(())
}

/// One page of everything paid for and never delivered.
///
/// What an operator refunds from: the provider and session to find the payment,
/// the amount and currency to refund, the tenant to tell, and the reason.
pub async fn paid_unfulfilled_page(
    pool: &PgPool,
    limit: i64,
    offset: i64,
    // Whose debts. `Some(t)` for a key bound to one tenant — an ISV reselling
    // through this engine sees what its own customers paid and nothing else.
    // `None` only for a key with no tenant of its own, which is the engine
    // operator's.
    tenant: Option<&str>,
) -> Result<Vec<CheckoutIntent>> {
    let sql = format!(
        "SELECT {INTENT_COLUMNS} FROM checkout_intents \
          WHERE status = 'paid_unfulfilled' AND refunded_at IS NULL \
            AND ($3::text IS NULL OR tenant_id = $3) \
          ORDER BY settled_at DESC, id \
          LIMIT $1 OFFSET $2"
    );
    // Best-effort decoding, unlike `read_intent`: this is the list a person
    // reads to give money back. A row whose members cannot be parsed is exactly
    // the kind that needs a human, and refusing to display it would hide the
    // debt it represents — which `CheckoutIntent::from` already does, by
    // keeping the reason beside an empty list.
    let rows: Vec<IntentRow> = sqlx::query_as(&sql)
        .bind(limit.clamp(1, 200))
        .bind(offset.max(0))
        .bind(tenant)
        .fetch_all(pool)
        .await?;
    Ok(rows.into_iter().map(CheckoutIntent::from).collect())
}

/// A price may only map a product to that product's OWN plan.
///
/// Refused at the write rather than discovered at fulfilment: a mapping naming
/// another product's plan opens a checkout, takes the money, and then has
/// nothing to mint. The write is the only moment the mistake is cheap.
///
/// One function rather than a copy in each writer — two copies is how the third
/// writer came to have none.
async fn assert_plan_belongs_to_product(
    pool: &PgPool,
    plan_id: Uuid,
    product_id: Uuid,
) -> Result<()> {
    let plan_product: Option<(Uuid,)> =
        sqlx::query_as("SELECT product_id FROM plans WHERE id = $1")
            .bind(plan_id)
            .fetch_optional(pool)
            .await?;
    match plan_product {
        None => Err(crate::error::Error::ValidationError(format!(
            "plan {plan_id} does not exist"
        ))),
        Some((owner,)) if owner != product_id => {
            Err(crate::error::Error::ValidationError(format!(
                "plan {plan_id} belongs to product {owner}, not to {product_id}; \
                 a price cannot map a product to another product's plan"
            )))
        }
        Some(_) => Ok(()),
    }
}

/// Reverse lookup for any provider — `(product, plan, shape)` for a price id.
pub async fn get_product_by_provider_price_id(
    pool: &PgPool,
    provider: &str,
    provider_account: &str,
    price_id: &str,
) -> Result<Option<ProviderMapping>> {
    let Some(provider) = canonical_provider(provider) else {
        return Err(crate::error::Error::ValidationError(format!(
            "unknown payment provider: {provider}"
        )));
    };
    product_id_for_provider_mapping(pool, provider, price_id, provider_account).await
}

/// The price a plan is sold at TODAY, for one billing interval.
///
/// Distinct from [`get_product_by_stripe_price_id`], which answers the opposite
/// question — "what did this invoice buy?" — and must keep resolving retired
/// prices so grandfathered subscribers renew. This one is the forward
/// direction, and it must never return a retired price or a customer would be
/// charged a tariff that is no longer offered.
pub async fn current_stripe_price_for_plan(
    pool: &PgPool,
    provider_account: &str,
    plan_id: Uuid,
    billing_interval: &str,
) -> Result<Option<String>> {
    current_stripe_price_for(pool, provider_account, plan_id, billing_interval, false).await
}

/// The same forward lookup, qualified by the SALE SHAPE.
///
/// A plan can carry a subscription and a prepaid period at the same cadence —
/// they are not alternatives, the second exists because an entire market cannot
/// buy the first. `one_off` is therefore part of the question, not a variant of
/// it: asking without it would return whichever row the planner reached first,
/// which is the ambiguity the unique index exists to prevent.
pub async fn current_stripe_price_for(
    pool: &PgPool,
    provider_account: &str,
    plan_id: Uuid,
    billing_interval: &str,
    one_off: bool,
) -> Result<Option<String>> {
    // These two are the Stripe-shaped standalone lookups; the offer is the
    // plan's own product, read here rather than asked for.
    let product_id: Option<(Uuid,)> = sqlx::query_as("SELECT product_id FROM plans WHERE id = $1")
        .bind(plan_id)
        .fetch_optional(pool)
        .await?;
    let Some((product_id,)) = product_id else {
        return Ok(None);
    };
    current_price_for(
        pool,
        "stripe",
        provider_account,
        product_id,
        plan_id,
        billing_interval,
        one_off,
    )
    .await
}

/// The same forward lookup, on ANY provider's table.
///
/// [`current_stripe_price_for`] was the whole of it, because Stripe was the
/// only provider anything sold through. A plan change has to name the price the
/// account that took the money will recognise, and asking Stripe's table for a
/// Paddle subscription's next price returns either nothing or — worse — an
/// identifier the other account will not accept.
///
/// The five tables differ only in the name of their identifier column, which is
/// what [`provider_mapping_table`] already answers.
pub async fn current_price_for(
    pool: &PgPool,
    provider: &str,
    // The account that will be TOLD this price id. A plan change names a price
    // to the account holding the subscription, so a price belonging to another
    // account is not a usable answer — it is an identifier that account will
    // reject, or worse, one it happens to recognise as something else.
    //
    // Also what makes the lookup single-valued again: two accounts each selling
    // the same plan at the same cadence are two current rows, and asking
    // without the account returns whichever the planner reached first.
    provider_account: &str,
    // Which OFFER to price. A plan can be current in several — sold alone and
    // inside a bundle — so "the price this plan is sold at" is only a question
    // once the offer is named.
    //
    // A plan change wants the STANDALONE offer: nobody switches a subscription
    // onto a bundle price, which buys other products too. Callers pass the
    // plan's own product, and [`standalone_price_for`] says so at the call site.
    offer_product_id: Uuid,
    plan_id: Uuid,
    billing_interval: &str,
    one_off: bool,
) -> Result<Option<String>> {
    let Some(provider) = canonical_provider(provider) else {
        return Err(crate::error::Error::ValidationError(format!(
            "unknown payment provider: {provider}"
        )));
    };
    validate_billing_interval(billing_interval)?;
    let row: Option<(String,)> = sqlx::query_as(&format!(
        "SELECT price_id FROM provider_price_mappings \
         WHERE provider = '{provider}' \
           AND plan_id = $1 AND billing_interval = $2 AND one_off = $3 \
           AND provider_account = $4 AND offer_product_id = $5 AND is_current"
    ))
    .bind(plan_id)
    .bind(billing_interval)
    .bind(one_off)
    .bind(provider_account)
    .bind(offer_product_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(|(id,)| id))
}

/// The price a plan is sold at ON ITS OWN, which is what a plan change wants.
///
/// Named rather than left as a bare `product_id` argument repeated at every
/// call site: "the offer is the product itself" is the thing being said, and it
/// is easy to pass the wrong id to a function that takes two.
pub async fn standalone_price_for(
    pool: &PgPool,
    provider: &str,
    provider_account: &str,
    product_id: Uuid,
    plan_id: Uuid,
    billing_interval: &str,
    one_off: bool,
) -> Result<Option<String>> {
    current_price_for(
        pool,
        provider,
        provider_account,
        product_id,
        plan_id,
        billing_interval,
        one_off,
    )
    .await
}

/// Retire the price a plan is currently sold at and put a new one in its place.
///
/// A Stripe price cannot be edited, so this is what "changing a tariff" really
/// is: the old row stays, flagged as no longer sellable, and a new row becomes
/// current. Both halves happen in one transaction because the partial unique
/// index allows exactly one current row per (plan, interval) — inserting before
/// retiring would violate it, and retiring before inserting would leave a
/// window where the plan cannot be bought at all.
pub async fn supersede_stripe_price_mapping(
    pool: &PgPool,
    // Whose tariff is being replaced. Unqualified, the retirement UPDATE below
    // matched on (plan, interval, shape) alone — so one seller changing their
    // price RETIRED the other seller's current row for the same plan, and that
    // product silently stopped being buyable in the other shop.
    provider_account: &str,
    product_id: Uuid,
    plan_id: Uuid,
    new_stripe_price_id: &str,
    billing_interval: &str,
) -> Result<()> {
    supersede_stripe_price_mapping_for(
        pool,
        provider_account,
        product_id,
        plan_id,
        new_stripe_price_id,
        billing_interval,
        false,
    )
    .await
}

/// The same replacement, qualified by the SALE SHAPE.
///
/// A subscription tariff and a prepaid one live side by side at the same
/// cadence, so replacing one must not retire the other.
#[allow(clippy::too_many_arguments)]
pub async fn supersede_stripe_price_mapping_for(
    pool: &PgPool,
    provider_account: &str,
    product_id: Uuid,
    plan_id: Uuid,
    new_stripe_price_id: &str,
    billing_interval: &str,
    one_off: bool,
) -> Result<()> {
    supersede_price_mapping_for(
        pool,
        "stripe",
        provider_account,
        product_id,
        plan_id,
        new_stripe_price_id,
        billing_interval,
        one_off,
    )
    .await
}

/// Replace the tariff a plan is sold at, through ANY provider.
///
/// **Changing a price was Stripe's privilege.** This operation existed only in
/// a Stripe-named form, so a vendor selling through Paddle had no supported way
/// to reprice: the insert refuses a second current row and `DO NOTHING`
/// swallows it, which reads as success. Retiring the old row and installing the
/// new one in one transaction is what a reprice is, whoever collects the money.
#[allow(clippy::too_many_arguments)]
pub async fn supersede_price_mapping_for(
    pool: &PgPool,
    provider: &str,
    provider_account: &str,
    product_id: Uuid,
    plan_id: Uuid,
    new_stripe_price_id: &str,
    billing_interval: &str,
    one_off: bool,
) -> Result<()> {
    let Some(provider) = canonical_provider(provider) else {
        return Err(crate::error::Error::ValidationError(format!(
            "unknown payment provider: {provider}"
        )));
    };
    validate_billing_interval(billing_interval)?;
    // Before the retirement, not after: a refusal that has already retired the
    // current tariff would leave the product with no price at all.
    assert_plan_belongs_to_product(pool, plan_id, product_id).await?;
    let mut tx = pool.begin().await?;

    // Retire only the SAME sale shape. Without the `one_off` clause, replacing
    // a subscription tariff would silently retire the prepaid price beside it,
    // and the prepaid offer would vanish from the catalogue with nothing said.
    // **Retired within the OFFER.** Without `offer_product_id` this retired
    // every row that shared the plan — so repricing a product sold alone also
    // retired it inside each bundle that contains it, and those bundles quietly
    // stopped being sellable. A standalone supersede is `product_id`'s own
    // offer, which is what this function is for.
    sqlx::query(
        "UPDATE provider_price_mappings SET is_current = FALSE, superseded_at = $1 \
         WHERE provider = $7 \
           AND plan_id = $2 AND billing_interval = $3 AND one_off = $4 \
           AND provider_account = $5 AND offer_product_id = $6 AND is_current",
    )
    .bind(chrono::Utc::now())
    .bind(plan_id)
    .bind(billing_interval)
    .bind(one_off)
    .bind(provider_account)
    .bind(product_id)
    .bind(provider)
    .execute(&mut *tx)
    .await?;

    // The arbiter must name every column the unique index does, or Postgres
    // answers 42P10 and the supersede fails outright — it did once, when the
    // index was widened and this was not. The index is
    // (provider, price_id, product_id, provider_account): the same price id may
    // be one row per account, so leaving the account out of the arbiter would
    // let one seller's supersede UPDATE the other seller's row, and leaving the
    // provider out would let a Paddle price id collide with a Stripe one.
    sqlx::query(
        "INSERT INTO provider_price_mappings \
             (id, provider, product_id, plan_id, price_id, billing_interval, created_at, \
              is_current, one_off, provider_account, offer_product_id)
         VALUES ($1, $9, $2, $3, $4, $5, $6, TRUE, $7, $8, $2)
         ON CONFLICT (provider, price_id, product_id, provider_account) DO UPDATE
             SET is_current = TRUE, superseded_at = NULL,
                 plan_id = EXCLUDED.plan_id,
                 billing_interval = EXCLUDED.billing_interval,
                 one_off = EXCLUDED.one_off,
                 offer_product_id = EXCLUDED.offer_product_id",
    )
    .bind(Uuid::new_v4())
    .bind(product_id)
    .bind(plan_id)
    .bind(new_stripe_price_id)
    .bind(billing_interval)
    .bind(chrono::Utc::now())
    .bind(one_off)
    .bind(provider_account)
    .bind(provider)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(())
}

/// One sellable line of the public catalogue.
#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct CatalogueEntry {
    /// Who collects for this line: `stripe`, `paddle`, … .
    ///
    /// A catalogue without it cannot be acted on. Two providers may both sell
    /// one plan — during a move from one to the other they do — and a reader
    /// handed a bare price id has no way to tell which checkout opens it.
    pub provider: String,
    pub product_slug: String,
    pub plan_id: Uuid,
    pub plan_name: String,
    pub tier: String,
    /// Minor units (cents), as stored. `null` when the plan is contract-based.
    pub amount: Option<i64>,
    /// `"month"` / `"year"` on a subscription. A prepaid period may carry one
    /// too — it says what length the price was meant to mirror — and may carry
    /// none, so this is optional: a cadence absent is what [`one_off`] and
    /// [`duration_days`] are for.
    ///
    /// [`one_off`]: CatalogueEntry::one_off
    /// [`duration_days`]: CatalogueEntry::duration_days
    pub billing_interval: Option<String>,
    /// **Paid once, and it expires.** Nothing renews it: the buyer comes back
    /// or their licence stops. That is a different commitment from a
    /// subscription, not a different way to pay for one, and a page that puts
    /// the two in one column says something untrue about both.
    pub one_off: bool,
    /// How long a prepaid period lasts. `None` on a subscription.
    ///
    /// Without it a prepaid line could not be stated, which is why the
    /// catalogue used to leave those lines out altogether.
    pub duration_days: Option<i32>,
    /// The provider's own identifier for this price.
    ///
    /// Not `stripe_price_id`: the column is spelled that way for history, and
    /// the mapping table holds Paddle and Mollie rows too. A row shape that
    /// names one provider makes every reader of the catalogue believe the
    /// engine only sells through that one.
    pub price_id: String,
    /// The currency, for a provider that is TOLD an amount rather than given a
    /// price id. `None` on a provider that owns the figure itself, where a
    /// second copy here is how a page comes to advertise what a checkout will
    /// not charge.
    pub currency: Option<String>,
    /// Machines one SEAT may activate. A seat is a person, and a person has a
    /// workstation and a CI runner. Published so a pricing page can render the
    /// same number the engine enforces.
    pub machines_per_seat: Option<i32>,
}

/// Everything that can be bought right now, with the price id to buy it at.
///
/// This is what makes a published tariff and a charged tariff the same number:
/// a site or an upgrade button that reads this cannot hardcode a price id and
/// keep billing an amount that was retired months ago.
pub async fn list_current_catalogue(
    pool: &PgPool,
    // Which provider's lines to return, or every one of them.
    //
    // **This read `stripe_product_mappings` by name.** Every other part of the
    // engine takes the provider as an argument, and this one — the only place
    // that publishes a catalogue — was wired to one provider's table. The day
    // the owner's prices moved to Paddle, the public catalogue would have
    // emptied while the rest of the engine worked perfectly.
    provider: Option<&str>,
    // ── One subscription, one price, whatever the provider ──────────────
    //
    // A SUBSCRIPTION line's amount is read off the PLAN below, not off the
    // mapping, so two providers cannot quote two different figures for the
    // same subscription. **That is deliberate and it is not to be relaxed.**
    // Letting it drift gives one plan several prices depending on which
    // checkout a buyer reaches — the page can then be right about none of
    // them, and nobody can say what the plan costs.
    //
    // A second TARIFF is a different sale shape, not a second price for the
    // same one: a prepaid period, with its own amount and its own currency on
    // the mapping, which is how a provider with no price object is sold
    // through. That is the prepaid market — mobile money in West Africa,
    // and the same shape in Latin America and parts of Asia.
) -> Result<Vec<CatalogueEntry>> {
    let provider = match provider {
        Some(name) => match canonical_provider(name) {
            Some(slug) => Some(slug),
            None => {
                return Err(crate::error::Error::ValidationError(format!(
                    "unknown payment provider: {name}"
                )))
            }
        },
        None => None,
    };
    let rows: Vec<CatalogueEntry> = sqlx::query_as(
        // ── One line per OFFER, on the owner's account, subscriptions only ──
        //
        // Three things this got wrong, and each one is visible on a public page.
        //
        // **It listed every account's prices.** No `provider_account` filter, so
        // an ISV's tariffs appeared on the engine owner's own public catalogue —
        // their pricing published on our page, by us, without them.
        //
        // **It listed a bundle once per member.** A bundle price maps one row
        // per product it buys, and this returned a line for each: three
        // products each appearing to cost the whole bundle. The rows are read
        // through `offer_product_id` now, so a bundle is one line naming the
        // thing that is actually for sale. `DISTINCT ON` collapses the members;
        // the amount and the name come from the OFFER's own plan at the same
        // rung, which is where the tariff lives.
        //
        // **A prepaid price used to be left out.** Those rows may carry no
        // cadence, `billing_interval` was not optional here, and one of them
        // turned the whole endpoint into a 500. Excluding them was the right
        // repair at the time — the row shape had no way to say "30 days", and a
        // period shown as if it renewed is worse than one not shown — but it
        // left a whole market invisible: a provider with no price object sells
        // a PREPAID PERIOD, so mobile money had prices in the engine that no
        // page could show. The row says `one_off` and `duration_days` now, and
        // the lines are in.
        //
        // **A prepaid line's amount is its own.** The provider was TOLD it, and
        // in its own currency, so it comes off the mapping. A SUBSCRIPTION
        // line's amount still comes from the plan, which is what keeps two
        // providers from quoting two figures for one subscription.
        //
        // The join onto the offer's plan is INNER on purpose. A bundle whose
        // container product carries no plan at the member's rung drops out of
        // the catalogue instead of borrowing a member's price — absent is a
        // page nobody can buy from, which someone notices; a wrong amount is
        // one they buy at.
        "SELECT provider, product_slug, plan_id, plan_name, tier, amount, \
                billing_interval, one_off, duration_days, price_id, currency, \
                machines_per_seat \
           FROM ( \
             SELECT DISTINCT ON (m.provider, m.offer_product_id, m.price_id, \
                                 m.billing_interval, m.one_off, m.duration_days) \
                    m.provider, \
                    op.slug AS product_slug, opl.id AS plan_id, opl.name AS plan_name, \
                    opl.tier AS tier, \
                    CASE WHEN m.one_off THEN m.amount_minor \
                         WHEN m.billing_interval = 'year' THEN opl.price_annual \
                         ELSE opl.price_monthly END AS amount, \
                    m.billing_interval, m.one_off, m.duration_days, \
                    m.price_id, m.currency, \
                    opl.max_devices AS machines_per_seat, \
                    m.offer_product_id \
               FROM provider_price_mappings m \
               JOIN plans mpl ON mpl.id = m.plan_id \
               JOIN products op ON op.id = m.offer_product_id \
               JOIN plans opl ON opl.product_id = m.offer_product_id \
                             AND opl.tier = mpl.tier \
              WHERE m.is_current \
                AND m.provider_account = $1 \
                AND ($2::text IS NULL OR m.provider = $2) \
                AND mpl.is_active AND opl.is_active AND op.is_active \
              ORDER BY m.provider, m.offer_product_id, m.price_id, \
                       m.billing_interval, m.one_off, m.duration_days \
           ) offers \
          ORDER BY product_slug, one_off, amount, billing_interval, provider",
    )
    .bind(crate::models::OWNER_PAYMENT_ACCOUNT)
    .bind(provider)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Seed Stripe config from environment variables into the DB.
///
/// Encrypt a secret to the canonical at-rest format
/// ([`encode_encrypted_secret`]) — the exact encoding the admin update path and
/// [`crate::services::payments::PaymentProviderFactory`] /
/// `decrypt_webhook_secret` expect. Shared by the secret key and the webhook
/// secret so the two encoders cannot drift apart again.
fn encrypt_secret(plaintext: &[u8]) -> Result<String> {
    use crate::crypto::encryption::{encode_encrypted_secret, encrypt_at_rest};
    // encrypt_at_rest loads the keyring from env and stamps the current key
    // version onto the ciphertext (rotation-aware).
    let cipher = encrypt_at_rest(plaintext, None)
        .map_err(|e| crate::error::Error::InternalError(format!("Encryption failed: {}", e)))?;
    encode_encrypted_secret(&cipher)
        .map_err(|e| crate::error::Error::InternalError(format!("Encode failed: {}", e)))
}

/// Reads `SAWABONA_STRIPE_SECRET_KEY` and `SAWABONA_STRIPE_WEBHOOK_SECRET`,
/// encrypts both (secret key + webhook secret), and upserts into `stripe_config`.
/// No-ops silently if the env var is not set.
pub async fn seed_stripe_config_from_env(pool: &PgPool) -> Result<()> {
    let secret_key = match crate::secret_env::var("SAWABONA_STRIPE_SECRET_KEY") {
        Ok(k) if !k.is_empty() => k,
        _ => {
            tracing::debug!("SAWABONA_STRIPE_SECRET_KEY not set, skipping Stripe config seeding");
            return Ok(());
        }
    };

    // Check if already seeded
    if let Some(existing) = get_stripe_config(pool).await? {
        refuse_env_and_db_disagreement(
            pool,
            "SAWABONA_STRIPE_SECRET_KEY",
            Some(&existing.secret_key_encrypted),
        )
        .await?;
        tracing::debug!("Stripe config already seeded, skipping");
        return Ok(());
    }

    tracing::info!("Seeding Stripe config from environment variables");

    let webhook_secret_plain = crate::secret_env::var("SAWABONA_STRIPE_WEBHOOK_SECRET")
        .ok()
        .filter(|s| !s.is_empty());

    // Encrypt the secret key and (when present) the webhook secret via the
    // keyring (encrypt_at_rest): same canonical at-rest format the admin update
    // path + decrypt_webhook_secret round-trip on load, now key-versioned.
    // Surfaces a clear error if no encryption key is configured.
    let secret_key_encrypted = encrypt_secret(secret_key.as_bytes())?;
    let webhook_secret = match &webhook_secret_plain {
        Some(s) => Some(encrypt_secret(s.as_bytes())?),
        None => None,
    };

    let config = StripeConfig {
        id: Uuid::new_v4(),
        enabled: true,
        secret_key_encrypted,
        webhook_secret,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };

    update_stripe_config(pool, &config).await?;
    tracing::info!("Stripe config seeded successfully from environment variables");
    Ok(())
}

/// Refuse to start when the environment names one key and the database holds
/// another.
///
/// **The trap this closes.** Every `seed_*_from_env` no-ops once a row exists,
/// which is right — a key set through the admin API must not be reverted by a
/// stale variable at the next restart. What was wrong is that it said nothing:
/// an operator who set `SAWABONA_PADDLE_API_KEY` on the service, restarted it,
/// and watched it come up healthy had every reason to believe the new key was
/// in use. It was not, and nothing anywhere said so. Found on 2026-09-04, when
/// exactly that was about to be done.
///
/// Agreement is silence. Divergence stops the engine, because the alternative
/// is charging cards with a key nobody in the building believes is live.
async fn refuse_env_and_db_disagreement(
    pool: &PgPool,
    env_var: &str,
    stored: Option<&str>,
) -> Result<()> {
    use crate::crypto::encryption::{decode_encrypted_secret, decrypt_at_rest};
    let Ok(from_env) = std::env::var(env_var) else {
        return Ok(());
    };
    if from_env.is_empty() {
        return Ok(());
    }
    let Some(stored) = stored else {
        return Ok(());
    };
    let cipher = decode_encrypted_secret(stored)
        .map_err(|e| crate::error::Error::InternalError(format!("decode: {e}")))?;
    let plain = decrypt_at_rest(&cipher, None)
        .map_err(|e| crate::error::Error::InternalError(format!("decrypt: {e}")))?;
    if plain.as_slice() == from_env.as_bytes() {
        return Ok(());
    }
    let _ = pool;
    Err(crate::error::Error::InternalError(format!(
        "{env_var} is set to a key the database does not hold. Seeding from the \
         environment only ever runs on an empty table, so this variable is \
         being ignored — and a restart would not change that. Either remove it, \
         or set the key through PUT /api/v1/admin/payments/providers/<provider>, \
         which is what actually changes a credential."
    )))
}

/// Seed Paddle config from `SAWABONA_PADDLE_API_KEY` /
/// `SAWABONA_PADDLE_WEBHOOK_SECRET`. Symmetric with
/// [`seed_stripe_config_from_env`]: encrypts both secrets to the canonical
/// at-rest format and upserts into `paddle_config`. No-ops if the API key env
/// var is unset or the table is already seeded.
pub async fn seed_paddle_config_from_env(pool: &PgPool) -> Result<()> {
    let secret_key = match crate::secret_env::var("SAWABONA_PADDLE_API_KEY") {
        Ok(k) if !k.is_empty() => k,
        _ => {
            tracing::debug!("SAWABONA_PADDLE_API_KEY not set, skipping Paddle config seeding");
            return Ok(());
        }
    };
    if let Some(existing) = get_paddle_config(pool).await? {
        refuse_env_and_db_disagreement(
            pool,
            "SAWABONA_PADDLE_API_KEY",
            Some(&existing.secret_key_encrypted),
        )
        .await?;
        tracing::debug!("Paddle config already seeded, skipping");
        return Ok(());
    }
    tracing::info!("Seeding Paddle config from environment variables");

    let webhook_secret = crate::secret_env::var("SAWABONA_PADDLE_WEBHOOK_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| encrypt_secret(s.as_bytes()))
        .transpose()?;

    let config = PaddleConfig {
        id: Uuid::new_v4(),
        enabled: true,
        secret_key_encrypted: encrypt_secret(secret_key.as_bytes())?,
        webhook_secret,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    update_paddle_config(pool, &config).await?;
    tracing::info!("Paddle config seeded successfully from environment variables");
    Ok(())
}

/// Seed Flutterwave config from `SAWABONA_FLUTTERWAVE_SECRET_KEY` /
/// `SAWABONA_FLUTTERWAVE_WEBHOOK_SECRET`. Symmetric with
/// [`seed_stripe_config_from_env`].
pub async fn seed_flutterwave_config_from_env(pool: &PgPool) -> Result<()> {
    let secret_key = match crate::secret_env::var("SAWABONA_FLUTTERWAVE_SECRET_KEY") {
        Ok(k) if !k.is_empty() => k,
        _ => {
            tracing::debug!(
                "SAWABONA_FLUTTERWAVE_SECRET_KEY not set, skipping Flutterwave config seeding"
            );
            return Ok(());
        }
    };
    if let Some(existing) = get_flutterwave_config(pool).await? {
        refuse_env_and_db_disagreement(
            pool,
            "SAWABONA_FLUTTERWAVE_SECRET_KEY",
            Some(&existing.secret_key_encrypted),
        )
        .await?;
        tracing::debug!("Flutterwave config already seeded, skipping");
        return Ok(());
    }
    tracing::info!("Seeding Flutterwave config from environment variables");

    let webhook_secret = crate::secret_env::var("SAWABONA_FLUTTERWAVE_WEBHOOK_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| encrypt_secret(s.as_bytes()))
        .transpose()?;

    let config = FlutterwaveConfig {
        id: Uuid::new_v4(),
        enabled: true,
        secret_key_encrypted: encrypt_secret(secret_key.as_bytes())?,
        webhook_secret,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    update_flutterwave_config(pool, &config).await?;
    tracing::info!("Flutterwave config seeded successfully from environment variables");
    Ok(())
}

/// Seed PayPal config from `SAWABONA_PAYPAL_SECRET_KEY` /
/// `SAWABONA_PAYPAL_WEBHOOK_SECRET` / `SAWABONA_PAYPAL_PUBLIC_KEY`.
/// Symmetric with [`seed_stripe_config_from_env`].
/// Seed Mollie config from `SAWABONA_MOLLIE_API_KEY` /
/// `SAWABONA_MOLLIE_NOTIFICATION_URL`.
///
/// There is no webhook secret to seed: Mollie signs nothing, and its webhooks
/// are verified by reading the payment back. The notification URL takes that
/// slot instead, and it is not optional in practice — Mollie is told where to
/// call back on every payment, so without one a payment succeeds and no
/// licence is ever issued.
pub async fn seed_mollie_config_from_env(pool: &PgPool) -> Result<()> {
    let api_key = match crate::secret_env::var("SAWABONA_MOLLIE_API_KEY") {
        Ok(k) if !k.is_empty() => k,
        _ => {
            tracing::debug!("SAWABONA_MOLLIE_API_KEY not set, skipping Mollie config seeding");
            return Ok(());
        }
    };
    if get_mollie_config(pool).await?.is_some() {
        tracing::debug!("Mollie config already seeded, skipping");
        return Ok(());
    }
    tracing::info!("Seeding Mollie config from environment variables");

    let notification_url = crate::secret_env::var("SAWABONA_MOLLIE_NOTIFICATION_URL")
        .ok()
        .filter(|s| !s.is_empty());
    if notification_url.is_none() {
        tracing::warn!(
            "Mollie is being seeded without SAWABONA_MOLLIE_NOTIFICATION_URL. \
             Checkout will refuse until one is set: Mollie is told where to call \
             back on every payment, and without it a payment succeeds and no \
             licence is issued."
        );
    }

    let config = MollieConfig {
        id: Uuid::new_v4(),
        enabled: true,
        secret_key_encrypted: encrypt_secret(api_key.as_bytes())?,
        notification_url,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    update_mollie_config(pool, &config).await?;
    tracing::info!("Mollie config seeded successfully from environment variables");
    Ok(())
}

/// Seed the pawaPay credential from the environment.
///
/// One variable and nothing else: pawaPay has no webhook secret to hold (it
/// signs with its own key) and is not told a callback address per payment (it
/// learns one from its dashboard). Which HOST the token belongs to is decided
/// by `SAWABONA_PAYMENT__PAWAPAY__BASE_URL` — a sandbox token is refused in
/// production, so the two cannot silently disagree.
pub async fn seed_pawapay_config_from_env(pool: &PgPool) -> Result<()> {
    let api_key = match crate::secret_env::var("SAWABONA_PAWAPAY_API_TOKEN") {
        Ok(k) if !k.is_empty() => k,
        _ => {
            tracing::debug!("SAWABONA_PAWAPAY_API_TOKEN not set, skipping pawaPay config seeding");
            return Ok(());
        }
    };
    if let Some(existing) = get_pawapay_config(pool).await? {
        // The variable is being ignored, and a restart will not change that.
        // Saying so is the whole point: an operator who thinks they rotated a
        // token and did not is the failure this catches.
        refuse_env_and_db_disagreement(
            pool,
            "SAWABONA_PAWAPAY_API_TOKEN",
            Some(existing.secret_key_encrypted.as_str()),
        )
        .await?;
        tracing::debug!("pawaPay config already seeded, skipping");
        return Ok(());
    }
    tracing::info!("Seeding pawaPay config from environment variables");

    let config = PawaPayConfig {
        id: Uuid::new_v4(),
        enabled: true,
        secret_key_encrypted: encrypt_secret(api_key.as_bytes())?,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    update_pawapay_config(pool, &config).await?;
    tracing::info!("pawaPay config seeded successfully from environment variables");
    Ok(())
}

pub async fn seed_paypal_config_from_env(pool: &PgPool) -> Result<()> {
    let secret_key = match crate::secret_env::var("SAWABONA_PAYPAL_SECRET_KEY") {
        Ok(k) if !k.is_empty() => k,
        _ => {
            tracing::debug!("SAWABONA_PAYPAL_SECRET_KEY not set, skipping PayPal config seeding");
            return Ok(());
        }
    };
    if get_paypal_config(pool).await?.is_some() {
        tracing::debug!("PayPal config already seeded, skipping");
        return Ok(());
    }
    tracing::info!("Seeding PayPal config from environment variables");

    let webhook_secret = crate::secret_env::var("SAWABONA_PAYPAL_WEBHOOK_SECRET")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| encrypt_secret(s.as_bytes()))
        .transpose()?;

    let config = PayPalConfig {
        id: Uuid::new_v4(),
        enabled: true,
        public_key: crate::secret_env::var("SAWABONA_PAYPAL_PUBLIC_KEY")
            .ok()
            .filter(|s| !s.is_empty()),
        secret_key_encrypted: encrypt_secret(secret_key.as_bytes())?,
        webhook_secret,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    update_paypal_config(pool, &config).await?;
    tracing::info!("PayPal config seeded successfully from environment variables");
    Ok(())
}

/// Check if a webhook event has already been processed (idempotency check)
pub async fn webhook_event_exists(pool: &PgPool, provider: &str, event_id: &str) -> Result<bool> {
    let row: (bool,) = sqlx::query_as(
        "SELECT EXISTS(SELECT 1 FROM webhook_event_logs WHERE provider = $1 AND event_id = $2)",
    )
    .bind(provider)
    .bind(event_id)
    .fetch_one(pool)
    .await?;

    Ok(row.0)
}

/// Outcome of claiming a webhook event for processing (C1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebhookClaim {
    /// This caller owns fulfillment: the row is now `processing`. `id` is the
    /// row id to transition; `attempts` is the (post-increment) attempt count.
    Claimed { id: Uuid, attempts: i32 },
    /// This exact `(provider, event_id)` already reached a terminal
    /// `succeeded` state — an idempotent replay, safe to acknowledge.
    AlreadySucceeded,
    /// Another worker holds it right now and has committed nothing yet.
    ///
    /// **Not the same as succeeded, and acknowledging it is how a payment
    /// disappears.** The provider is told there is nothing left to send; the
    /// worker that holds the event then rolls back, and no delivery ever
    /// happens. The right answer is one the provider will retry.
    InFlight,
    /// A DIFFERENT event for the SAME business purchase (`business_key`) is
    /// already recorded AND finished. A second checkout/invoice for one
    /// purchase must not mint a second licence.
    ///
    /// Only a *finished* one lands here. A collision with a purchase that is
    /// still being worked on, or that failed, is `InFlight` or `Claimed`: those
    /// are not "already done", and saying they are is how one paid purchase
    /// ends with no licence and nobody told.
    DuplicateBusiness,
}

fn is_business_key_conflict(err: &sqlx::Error) -> bool {
    matches!(
        err,
        sqlx::Error::Database(db)
            if db.code().as_deref() == Some("23505")
                && db.constraint() == Some("uq_webhook_event_logs_account_business")
    )
}

/// Claim a webhook event for fulfillment, persisting it as `processing` (C1).
///
/// This is the durable idempotency gate. Semantics:
///   * brand-new `(provider, event_id)` → inserted `processing` → `Claimed`.
///   * existing `failed` row → re-claimed (retry), attempts++ → `Claimed`.
///   * existing `processing` row **older than `stale_after`** (a crashed
///     worker that never reached a terminal state) → re-claimed → `Claimed`.
///   * existing `processing` row still fresh (a CONCURRENT in-flight delivery)
///     → not re-claimed → `InFlight` (the other worker owns it, and has
///     committed nothing — so nothing may be acknowledged on its behalf).
///   * existing `succeeded` row → `AlreadySucceeded`.
///   * a DIFFERENT event id colliding on `business_key` → depends on what that
///     other row is doing:
///       - `succeeded` → `DuplicateBusiness` (the purchase is delivered).
///       - fresh `processing` → `InFlight` (somebody is on it; nothing is
///         decided, so nothing may be acknowledged).
///       - `failed`, or `processing` gone stale → `Claimed` on that same row.
///         The purchase is picked up by whichever event arrives, and there is
///         still exactly one row for it, so no second licence can be minted.
///
/// Re-claiming only `failed`/stale rows (never a fresh `processing`) is what
/// makes concurrent redelivery exactly-once while still allowing retries.
/// The succeed-transition is committed in the SAME txn as the license, so a
/// re-claim only ever re-runs an un-committed fulfillment — no double-mint.
pub async fn claim_webhook_event(
    pool: &PgPool,
    event: &WebhookEventLog,
    business_key: Option<&str>,
    stale_after: chrono::Duration,
) -> Result<WebhookClaim> {
    let mut conn = pool.acquire().await?;
    claim_webhook_event_on(&mut conn, event, business_key, stale_after).await
}

/// The claim, on any executor.
///
/// Generic so the claim can be taken INSIDE the transaction that also records
/// what was decided about the payment. Acknowledging a payment whose record did
/// not commit tells the provider there is nothing left to send, and the only
/// trace of the money is in somebody else's dashboard.
pub async fn claim_webhook_event_on(
    conn: &mut sqlx::PgConnection,
    event: &WebhookEventLog,
    business_key: Option<&str>,
    stale_after: chrono::Duration,
) -> Result<WebhookClaim> {
    // **The rows nobody attributed still count.**
    //
    // An event processed before payment accounts were recorded carries the
    // legacy mark. Its provider will redeliver it under whatever account it
    // really belonged to, and every scope-aware check below would then see
    // something new — a second licence for money taken once. Checked first,
    // across accounts, and only for a finished one: an unfinished legacy row is
    // work nobody completed, and this delivery may as well do it.
    if already_done_before_accounts(conn, event, business_key).await? {
        return Ok(WebhookClaim::AlreadySucceeded);
    }

    let stale_secs = stale_after.num_seconds().max(0) as f64;
    let claimed: std::result::Result<Option<(Uuid, i32)>, sqlx::Error> = sqlx::query_as(
        "INSERT INTO webhook_event_logs
            (id, provider, provider_account, event_id, event_type, subscription_id,
             customer_id, payload, business_key, status, processed, attempts,
             claimed_at, created_at)
         VALUES ($1, $2, $11, $3, $4, $5, $6, $7, $8, 'processing', false, 0, NOW(), $9)
         ON CONFLICT (provider, provider_account, event_id) DO UPDATE
            SET status = 'processing',
                processed = false,
                attempts = webhook_event_logs.attempts + 1,
                claimed_at = NOW()
          WHERE webhook_event_logs.status = 'failed'
             OR (webhook_event_logs.status = 'processing'
                 AND webhook_event_logs.claimed_at
                     < NOW() - make_interval(secs => $10))
         RETURNING id, attempts",
    )
    .bind(event.id)
    .bind(&event.provider)
    .bind(&event.event_id)
    .bind(&event.event_type)
    .bind(&event.subscription_id)
    .bind(&event.customer_id)
    .bind(&event.payload)
    .bind(business_key)
    .bind(event.created_at)
    .bind(stale_secs)
    .bind(&event.provider_account)
    .fetch_optional(&mut *conn)
    .await;

    match claimed {
        Ok(Some((id, attempts))) => Ok(WebhookClaim::Claimed { id, attempts }),
        // The `DO UPDATE … WHERE` matched nothing, which is two different
        // situations: the event is done, or somebody else is doing it. Read
        // which.
        Ok(None) => {
            let status: Option<(String,)> = sqlx::query_as(
                "SELECT status FROM webhook_event_logs \
                  WHERE provider = $1 AND provider_account = $3 AND event_id = $2",
            )
            .bind(&event.provider)
            .bind(&event.event_id)
            .bind(&event.provider_account)
            .fetch_optional(&mut *conn)
            .await?;
            match status.as_ref().map(|(s,)| s.as_str()) {
                Some("succeeded") => Ok(WebhookClaim::AlreadySucceeded),
                // 'processing' and fresh. Also the row that vanished between
                // the two statements: unknown is not "done".
                _ => Ok(WebhookClaim::InFlight),
            }
        }
        Err(e) if is_business_key_conflict(&e) => {
            claim_the_colliding_purchase(conn, &event.provider_account, business_key, stale_secs)
                .await
        }
        Err(e) => Err(e.into()),
    }
}

/// Was this already delivered, back when no account was recorded?
///
/// Matched on the event, and on the purchase: a provider may redeliver either
/// the event that was seen or a different one for the same purchase, and both
/// have to read as done.
///
/// **The one place `@legacy` is still read across accounts, and deliberately.**
/// This answers "has this already been delivered?", and the safe direction of
/// that question is YES: a wrong yes withholds a duplicate, a wrong no mints a
/// second licence for one payment. Everywhere the answer would AUTHORISE
/// something — resolving a price, reaching a licence, claiming a checkout —
/// `@legacy` is scoped away, because there the safe direction is the opposite
/// one. Deduplication is not authorisation, and this function must never be
/// reused as if it were.
async fn already_done_before_accounts(
    conn: &mut sqlx::PgConnection,
    event: &WebhookEventLog,
    business_key: Option<&str>,
) -> Result<bool> {
    use crate::models::LEGACY_PAYMENT_ACCOUNT;

    let found: Option<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM webhook_event_logs \
          WHERE provider_account = $1 AND status = 'succeeded' \
            AND ((provider = $2 AND event_id = $3) \
                 OR ($4::text IS NOT NULL AND business_key = $4)) \
          LIMIT 1",
    )
    .bind(LEGACY_PAYMENT_ACCOUNT)
    .bind(&event.provider)
    .bind(&event.event_id)
    .bind(business_key)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(found.is_some())
}

/// Another event already speaks for this purchase. Find out whether it finished.
///
/// The collision alone says nothing. It is the same purchase, so a second
/// licence must never be minted — but "already recorded" covers a row that
/// succeeded, a row somebody is working on right now, and a row that failed and
/// left the purchase undelivered. Answering the last one "done" is how a
/// customer pays and receives nothing: the checkout event rolls back, the
/// invoice event is told the purchase is complete, and no third event exists.
///
/// Runs after a failed INSERT, so it must not be reached inside a transaction:
/// a constraint violation aborts one, and the read below would then fail rather
/// than answer. Nothing passes a business key inside a transaction today, and
/// the failure mode if something did is an error the caller reports — never a
/// payment quietly acknowledged.
async fn claim_the_colliding_purchase(
    conn: &mut sqlx::PgConnection,
    account: &str,
    business_key: Option<&str>,
    stale_secs: f64,
) -> Result<WebhookClaim> {
    let Some(key) = business_key else {
        // A conflict on a key we did not supply is not ours to resolve.
        return Ok(WebhookClaim::DuplicateBusiness);
    };

    // **One statement, not a read followed by a write.**
    //
    // Reading the row and then updating it is two statements on a connection
    // with no transaction around them, so `FOR UPDATE` holds its lock only
    // until the read ends. Two replacement events arriving together both saw
    // `failed`, both wrote, and both were told they owned the purchase — which
    // is two workers fulfilling one payment. The condition is evaluated by the
    // UPDATE itself: the second one waits for the first, re-reads the row it
    // has now changed, matches nothing, and gets no row back.
    let taken: Option<(Uuid, i32)> = sqlx::query_as(
        "UPDATE webhook_event_logs \
            SET status = 'processing', processed = false, \
                attempts = attempts + 1, claimed_at = NOW() \
          WHERE business_key = $1 AND provider_account = $3 \
            AND status <> 'succeeded' \
            AND (status <> 'processing' \
                 OR claimed_at IS NULL \
                 OR claimed_at < NOW() - make_interval(secs => $2)) \
      RETURNING id, attempts",
    )
    .bind(key)
    .bind(stale_secs)
    .bind(account)
    .fetch_optional(&mut *conn)
    .await?;

    // Taken over. The SAME row, so there is still one row per purchase and no
    // second licence can be minted.
    //
    // The row keeps the event id it was opened with. Renaming it to the event
    // doing the work reads better and is wrong: the original event's own row
    // would then match nothing on the conflict target, and its next redelivery
    // collides on the primary key instead — an error, not a decision. The row
    // identifies the PURCHASE; `business_key` is how it is found, and that has
    // not changed.
    if let Some((id, attempts)) = taken {
        return Ok(WebhookClaim::Claimed { id, attempts });
    }

    // Nothing to take: either it is finished, or somebody else has it.
    let status: Option<(String,)> = sqlx::query_as(
        "SELECT status FROM webhook_event_logs \
              WHERE business_key = $1 AND provider_account = $2",
    )
    .bind(key)
    .bind(account)
    .fetch_optional(&mut *conn)
    .await?;
    match status.as_ref().map(|(s,)| s.as_str()) {
        Some("succeeded") => Ok(WebhookClaim::DuplicateBusiness),
        // Fresh `processing`, and also the row that vanished between the two
        // statements: unknown is not "done".
        _ => Ok(WebhookClaim::InFlight),
    }
}

/// What happened when a debt was charged to a checkout intent.
///
/// Every one of these is a different thing to do next, which is why the result
/// is not a `Result<()>` whose `Err` gets dropped: "already a debt" is a
/// redelivery and fine, "already delivered" must not become a debt at all, and
/// "no such intent" means the row this payment was matched to has gone — which
/// nothing here should acknowledge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DebtOutcome {
    /// Newly owed.
    Queued,
    /// It was already owed. A redelivery of the same payment.
    AlreadyQueued,
    /// The licences exist. This is not a debt.
    Delivered,
    /// No such intent — it was there when the payment was matched to it.
    Missing,
    /// A status this engine does not know how to leave.
    Unexpected(String),
}

/// Charge a debt to the checkout intent that owes it, and say what happened.
///
/// The row is locked first and its status read, because every answer below is
/// a different decision for the caller. A blind `UPDATE … WHERE status = 'open'`
/// affecting no rows cannot tell "already a debt" from "already delivered".
pub async fn charge_debt_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: Uuid,
    reason: &str,
) -> Result<DebtOutcome> {
    let current: Option<(String,)> =
        sqlx::query_as("SELECT status FROM checkout_intents WHERE id = $1 FOR UPDATE")
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some((status,)) = current else {
        return Ok(DebtOutcome::Missing);
    };
    match status.as_str() {
        "paid_unfulfilled" => Ok(DebtOutcome::AlreadyQueued),
        "fulfilled" => Ok(DebtOutcome::Delivered),
        "open" | "pending" | "abandoned" => {
            sqlx::query(
                "UPDATE checkout_intents \
                    SET status = 'paid_unfulfilled', unfulfillable_reason = $2, \
                        settled_at = NOW() \
                  WHERE id = $1",
            )
            .bind(id)
            .bind(reason)
            .execute(&mut **tx)
            .await?;
            Ok(DebtOutcome::Queued)
        }
        other => Ok(DebtOutcome::Unexpected(other.to_string())),
    }
}

/// What a payment that cannot be delivered leaves behind.
#[derive(Debug, Clone)]
pub struct Compensation<'a> {
    /// The provider that sent the payment, and its own id for the event. Not
    /// whatever the payload claimed about a checkout — this is the pair an
    /// operator types into a dashboard to find the money.
    pub provider: &'a str,
    /// The payment account it arrived from. Everything below is unique only
    /// within one account.
    pub provider_account: &'a str,
    pub event_id: &'a str,
    /// The checkout reference the payment named, if any.
    pub session_reference: Option<&'a str>,
    /// The intent the payment pointed at. Recorded, never modified.
    pub attempted_intent_id: Option<Uuid>,
    /// The provider's own identifier for the MONEY, when the payload states
    /// one. Two events describing one payment carry the same value, and that
    /// is what makes them one debt. `None` when the provider names no such
    /// thing, and then nothing is merged — see `write_one_compensation`.
    pub payment_key: Option<&'a str>,
    pub reason: &'a str,
    /// The intent to charge the debt to — `Some` ONLY when the payment is
    /// genuinely bound to it (right provider, right session). A payment that
    /// could not be matched leaves this `None`: marking the nearest candidate
    /// settles a purchase that is still waiting for its own payment.
    pub charge_intent: Option<Uuid>,
}

/// Whether the payment was newly recorded or had already been dealt with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompensationOutcome {
    Recorded,
    /// A redelivery of a payment already recorded. Nothing changed.
    AlreadyRecorded,
    /// The purchase turned out to be delivered. No debt was written.
    AlreadyDelivered,
}

/// Record a payment that cannot be delivered — the claim and the record
/// together, or neither.
///
/// Answering the provider `200` says "nothing left to send". If that answer
/// goes out and the record did not commit, the money exists only in the
/// provider's dashboard and nobody here knows. So the webhook claim, the
/// incident, the intent's debt and the event's terminal state all commit in one
/// transaction; a failure anywhere returns an error, and the caller answers
/// with something the provider will retry.
pub async fn record_compensation(
    pool: &PgPool,
    event: &WebhookEventLog,
    stale_after: chrono::Duration,
    compensation: Compensation<'_>,
) -> Result<CompensationOutcome> {
    let mut tx = pool.begin().await?;

    let claim = claim_webhook_event_on(&mut tx, event, None, stale_after).await?;
    let claimed_id = match claim {
        WebhookClaim::Claimed { id, .. } => id,
        // Done, by this engine, durably. Saying so again changes nothing.
        WebhookClaim::AlreadySucceeded | WebhookClaim::DuplicateBusiness => {
            tx.rollback().await?;
            return Ok(CompensationOutcome::AlreadyRecorded);
        }
        // Somebody else holds it and has committed nothing. Whatever they end
        // up doing, this request must not answer for it.
        WebhookClaim::InFlight => {
            tx.rollback().await?;
            return Err(crate::error::Error::InternalError(
                "another worker holds this payment; nothing is decided yet".to_string(),
            ));
        }
    };

    let outcome = write_one_compensation(&mut tx, &compensation).await?;
    finalise_event(&mut tx, claimed_id, compensation.reason).await?;
    tx.commit().await?;
    Ok(outcome)
}

/// One record per payment: the intent's debt, or an incident — never both.
///
/// A payment matched to a checkout already has a row that says everything: whose
/// it was, what it bought, what it cost, and now why it could not be delivered.
/// Writing an incident beside it makes one payment appear twice on the list a
/// person refunds from, and the second copy has no tenant and no amount.
///
/// An incident exists for the payments that have no such row — the ones nothing
/// here explains.
async fn write_one_compensation(
    tx: &mut Transaction<'_, Postgres>,
    compensation: &Compensation<'_>,
) -> Result<CompensationOutcome> {
    let Some(intent_id) = compensation.charge_intent else {
        record_incident(tx, compensation).await?;
        return Ok(CompensationOutcome::Recorded);
    };

    match charge_debt_in_tx(tx, intent_id, compensation.reason).await? {
        DebtOutcome::Queued | DebtOutcome::AlreadyQueued => Ok(CompensationOutcome::Recorded),
        // The licences exist after all — a race with the worker that minted
        // them. Not a debt, and the payment is answered as the duplicate it is.
        DebtOutcome::Delivered => Ok(CompensationOutcome::AlreadyDelivered),
        // The row was read a moment ago and is gone, or is in a state this
        // engine cannot leave. Nothing is acknowledged: the transaction rolls
        // back and the provider is asked to come again.
        DebtOutcome::Missing => Err(crate::error::Error::InternalError(format!(
            "checkout intent {intent_id} vanished between matching and charging"
        ))),
        DebtOutcome::Unexpected(status) => Err(crate::error::Error::InternalError(format!(
            "checkout intent {intent_id} is in an unknown state {status:?}"
        ))),
    }
}

/// One debt per payment, and every event that reported it.
///
/// A provider describes one payment with several events — a checkout completing
/// and then the invoice for it. Keyed on the event, each becomes its own debt,
/// and an operator refunds the same money twice or gives up trying to tell them
/// apart. Keyed on the payment, they are one row with both events attached.
///
/// **A payload that names no payment is not merged with anything.** Deciding
/// two such payments are "probably the same" would silently stop owing a real
/// second one. They are recorded separately and marked as needing a person.
async fn record_incident(
    tx: &mut Transaction<'_, Postgres>,
    compensation: &Compensation<'_>,
) -> Result<Uuid> {
    let incident_id = match compensation.payment_key {
        Some(key) => {
            let existing: Option<(Uuid,)> = sqlx::query_as(
                "SELECT id FROM payment_incidents \
                  WHERE provider = $1 AND provider_account = $3 AND payment_key = $2",
            )
            .bind(compensation.provider)
            .bind(key)
            .bind(compensation.provider_account)
            .fetch_optional(&mut **tx)
            .await?;
            match existing {
                Some((id,)) => id,
                None => insert_incident(tx, compensation).await?,
            }
        }
        None => insert_incident(tx, compensation).await?,
    };

    sqlx::query(
        "INSERT INTO payment_incident_events \
           (id, incident_id, provider, provider_account, event_id) \
         VALUES ($1, $2, $3, $5, $4) \
         ON CONFLICT (provider, provider_account, event_id) DO NOTHING",
    )
    .bind(Uuid::new_v4())
    .bind(incident_id)
    .bind(compensation.provider)
    .bind(compensation.event_id)
    .bind(compensation.provider_account)
    .execute(&mut **tx)
    .await?;

    Ok(incident_id)
}

async fn insert_incident(
    tx: &mut Transaction<'_, Postgres>,
    compensation: &Compensation<'_>,
) -> Result<Uuid> {
    let id = Uuid::new_v4();
    let inserted: Option<(Uuid,)> = sqlx::query_as(
        "INSERT INTO payment_incidents \
           (id, provider, provider_account, event_id, session_reference, \
            attempted_intent_id, payment_key, reason) \
         VALUES ($1, $2, $8, $3, $4, $5, $6, $7) \
         ON CONFLICT DO NOTHING \
         RETURNING id",
    )
    .bind(id)
    .bind(compensation.provider)
    .bind(compensation.event_id)
    .bind(compensation.session_reference)
    .bind(compensation.attempted_intent_id)
    .bind(compensation.payment_key)
    .bind(compensation.reason)
    .bind(compensation.provider_account)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((id,)) = inserted {
        return Ok(id);
    }
    // Another delivery inserted it between the read and this write. Read it
    // back rather than failing: the row that exists is the answer.
    let (existing,): (Uuid,) = sqlx::query_as(
        "SELECT id FROM payment_incidents \
          WHERE provider = $1 AND provider_account = $4 \
            AND ((payment_key IS NOT DISTINCT FROM $2 AND $2 IS NOT NULL) \
                 OR event_id = $3)",
    )
    .bind(compensation.provider)
    .bind(compensation.payment_key)
    .bind(compensation.event_id)
    .bind(compensation.provider_account)
    .fetch_one(&mut **tx)
    .await?;
    Ok(existing)
}

async fn finalise_event(
    tx: &mut Transaction<'_, Postgres>,
    event_row_id: Uuid,
    reason: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE webhook_event_logs \
            SET status = 'succeeded', processed = true, last_error = $2 \
          WHERE id = $1",
    )
    .bind(event_row_id)
    .bind(reason)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The same record, for a payment whose webhook this caller has ALREADY claimed.
///
/// [`record_compensation`] takes the claim itself, which is right when the
/// payment is refused before any work starts. Once fulfilment has been
/// attempted the row is `processing` in this worker's name, and claiming it
/// again would come back "somebody else's" — so the claim is skipped and the
/// row finalised by id.
pub async fn record_compensation_for_claimed(
    pool: &PgPool,
    event_row_id: Uuid,
    compensation: Compensation<'_>,
) -> Result<CompensationOutcome> {
    let mut tx = pool.begin().await?;
    let outcome = write_one_compensation(&mut tx, &compensation).await?;
    finalise_event(&mut tx, event_row_id, compensation.reason).await?;
    tx.commit().await?;
    Ok(outcome)
}

/// One payment taken and not delivered, with nothing here that explains it.
#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct PaymentIncident {
    pub id: Uuid,
    pub provider: String,
    /// Whose payment account it arrived from.
    pub provider_account: String,
    pub event_id: String,
    pub session_reference: Option<String>,
    pub attempted_intent_id: Option<Uuid>,
    /// The provider's identifier for the money. `None` means the payload named
    /// none, so this row was never merged with any other — two rows like it may
    /// be one payment or two, and only a person can say.
    pub payment_key: Option<String>,
    pub reason: String,
    pub created_at: DateTime<Utc>,
    /// Every event that reported this payment.
    #[sqlx(skip)]
    pub event_ids: Vec<String>,
}

impl PaymentIncident {
    /// Whether an operator has to check this one against the provider by hand.
    pub fn needs_manual_verification(&self) -> bool {
        self.payment_key.is_none()
    }
}

/// Every unexplained payment still waiting for a person.
pub async fn open_payment_incidents(
    pool: &PgPool,
    limit: i64,
    offset: i64,
) -> Result<Vec<PaymentIncident>> {
    let mut rows: Vec<PaymentIncident> = sqlx::query_as(
        "SELECT id, provider, provider_account, event_id, session_reference, \
                attempted_intent_id, payment_key, reason, created_at \
           FROM payment_incidents \
          WHERE resolved_at IS NULL \
          ORDER BY created_at DESC, id \
          LIMIT $1 OFFSET $2",
    )
    .bind(limit.clamp(1, 200))
    .bind(offset.max(0))
    .fetch_all(pool)
    .await?;

    for row in &mut rows {
        row.event_ids = sqlx::query_scalar(
            "SELECT event_id FROM payment_incident_events \
              WHERE incident_id = $1 ORDER BY created_at, event_id",
        )
        .bind(row.id)
        .fetch_all(pool)
        .await?;
    }
    Ok(rows)
}

/// Close an incident: a person dealt with the payment.
pub async fn resolve_payment_incident(
    pool: &PgPool,
    id: Uuid,
    resolution_reference: &str,
) -> Result<()> {
    let done = sqlx::query(
        "UPDATE payment_incidents \
            SET resolved_at = NOW(), resolution_reference = $2 \
          WHERE id = $1 AND resolved_at IS NULL",
    )
    .bind(id)
    .bind(resolution_reference)
    .execute(pool)
    .await?;
    if done.rows_affected() == 0 {
        return Err(crate::error::Error::ValidationError(format!(
            "payment incident {id} is not open; nothing to resolve"
        )));
    }
    Ok(())
}

/// Transition a claimed webhook event to a terminal/failed state (C1).
///
/// `succeeded` is normally set INSIDE the fulfillment transaction via
/// [`succeed_webhook_event_in_tx`]; this pool-level helper is used to record a
/// `failed` outcome (with `last_error`) after a rolled-back fulfillment so the
/// next provider delivery re-claims and retries.
pub async fn transition_webhook_event(
    pool: &PgPool,
    id: Uuid,
    status: &str,
    last_error: Option<&str>,
) -> Result<()> {
    sqlx::query(
        "UPDATE webhook_event_logs
            SET status = $2,
                processed = ($2 = 'succeeded'),
                last_error = $3
          WHERE id = $1",
    )
    .bind(id)
    .bind(status)
    .bind(last_error)
    .execute(pool)
    .await?;
    Ok(())
}

/// One paid purchase that could not be routed to a tenant.
#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct UnattributedLicense {
    pub license_id: Uuid,
    pub provider: String,
    /// Provider purchase handle (subscription / payment intent / …) to match
    /// against the PSP dashboard. Never customer identity.
    pub purchase_ref: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Product the license was minted for, so an operator can tell what was
    /// actually bought without a second lookup.
    pub product_id: Uuid,
}

/// Record a license minted from a payment that carried no tenant reference.
///
/// Generic over the executor so it commits in the SAME transaction as the
/// license: a purchase must never become invisible AND unrecorded because the
/// bookkeeping write happened to fail after the license was durable.
/// Remember a paid purchase the engine could not resolve.
///
/// **The intake's 503 asks the provider to try again; this is what asks a
/// person.** Without it the retry ran down on the provider's schedule and
/// stopped, and nothing anywhere said a payment was waiting on a mapping.
///
/// Idempotent per `(provider, event_id)`: a redelivery bumps the count and the
/// last-seen time rather than filling the queue with one row per attempt, so
/// the number in front of an operator is payments, not deliveries.
///
/// No payload. The reference the payment named and the reason it could not be
/// used are what an operator acts on.
pub async fn record_unresolved_payment(
    pool: &PgPool,
    provider: &str,
    event_id: &str,
    provider_account: Option<&str>,
    price_ref: Option<&str>,
    purchase_ref: Option<&str>,
    reason: &str,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO unresolved_payments \
             (provider, event_id, provider_account, price_ref, purchase_ref, reason) \
         VALUES ($1, $2, $3, $4, $5, $6) \
         ON CONFLICT (provider, event_id) DO UPDATE SET \
             attempts = unresolved_payments.attempts + 1, \
             last_seen = NOW(), \
             reason = EXCLUDED.reason, \
             price_ref = COALESCE(EXCLUDED.price_ref, unresolved_payments.price_ref)",
    )
    .bind(provider)
    .bind(event_id)
    .bind(provider_account)
    .bind(price_ref)
    .bind(purchase_ref)
    .bind(reason)
    .execute(pool)
    .await?;
    Ok(())
}

/// Close a queue entry once the same payment has been delivered.
///
/// Marked rather than deleted: "this took four attempts and three hours" is
/// the fact worth keeping after the fix, and a queue that empties itself
/// silently teaches nobody anything.
pub async fn clear_unresolved_payment(pool: &PgPool, provider: &str, event_id: &str) -> Result<()> {
    sqlx::query(
        "UPDATE unresolved_payments SET resolved_at = NOW() \
         WHERE provider = $1 AND event_id = $2 AND resolved_at IS NULL",
    )
    .bind(provider)
    .bind(event_id)
    .execute(pool)
    .await?;
    Ok(())
}

/// One row of [`list_unresolved_payments`].
///
/// Named because nine anonymous fields in a signature say nothing about which
/// is which — and because the compiler will not tell you when two of the five
/// `Option<String>`s are read in the wrong order.
type UnresolvedPaymentRow = (
    String,                        // provider
    String,                        // event_id
    Option<String>,                // provider_account
    Option<String>,                // price_ref
    Option<String>,                // purchase_ref
    String,                        // reason
    i32,                           // attempts
    chrono::DateTime<chrono::Utc>, // first_seen
    chrono::DateTime<chrono::Utc>, // last_seen
);

/// Payments still waiting on a mapping, oldest trouble first.
pub async fn list_unresolved_payments(pool: &PgPool, limit: i64) -> Result<Vec<serde_json::Value>> {
    let rows: Vec<UnresolvedPaymentRow> = sqlx::query_as(
        "SELECT provider, event_id, provider_account, price_ref, purchase_ref, \
                    reason, attempts, first_seen, last_seen \
               FROM unresolved_payments \
              WHERE resolved_at IS NULL \
              ORDER BY first_seen ASC LIMIT $1",
    )
    .bind(limit)
    .fetch_all(pool)
    .await?;

    Ok(rows
        .into_iter()
        .map(
            |(
                provider,
                event_id,
                account,
                price_ref,
                purchase_ref,
                reason,
                attempts,
                first,
                last,
            )| {
                serde_json::json!({
                    "provider": provider,
                    "event_id": event_id,
                    "provider_account": account,
                    "price_ref": price_ref,
                    "purchase_ref": purchase_ref,
                    "reason": reason,
                    "attempts": attempts,
                    "first_seen": first.to_rfc3339(),
                    "last_seen": last.to_rfc3339(),
                })
            },
        )
        .collect())
}

pub async fn record_unattributed_license<'e, E>(
    executor: E,
    license_id: Uuid,
    provider: &str,
    purchase_ref: Option<&str>,
) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(
        "INSERT INTO unattributed_licenses (license_id, provider, purchase_ref) \
         VALUES ($1, $2, $3) \
         ON CONFLICT (license_id) DO NOTHING",
    )
    .bind(license_id)
    .bind(provider)
    .bind(purchase_ref)
    .execute(executor)
    .await?;
    Ok(())
}

/// List purchases still awaiting attribution, newest first.
///
/// "Still awaiting" is DERIVED, not stored: a row drops off as soon as its
/// license stops being an active license of `default_tenant` — which is
/// exactly what claiming it does (`/licenses/{id}/transfer` revokes the source
/// and re-mints under the destination). There is no second write to forget,
/// so the queue cannot claim something is outstanding when it is not.
pub async fn list_unattributed_licenses(
    pool: &PgPool,
    default_tenant: &str,
    limit: i64,
) -> Result<Vec<UnattributedLicense>> {
    let rows = sqlx::query_as::<_, UnattributedLicense>(
        "SELECT u.license_id, u.provider, u.purchase_ref, u.created_at, l.product_id \
           FROM unattributed_licenses u \
           JOIN licenses l ON l.id = u.license_id \
          WHERE l.tenant_id = $1 AND l.status = 'active' \
          ORDER BY u.created_at DESC \
          LIMIT $2",
    )
    .bind(default_tenant)
    .bind(limit)
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Purge dead-letter rows older than `retention_days`.
///
/// `failed_webhook_events` holds the raw provider payload (encrypted at rest
/// since the PII-minimisation change; legacy rows may still be plaintext) for
/// operator inspection/replay. That payload contains customer PII, so rows
/// must not accumulate indefinitely — past the retention window the encrypted
/// blob has no operational value left and is deleted outright. Returns the
/// number of rows purged.
pub async fn purge_expired_failed_webhook_events(
    pool: &PgPool,
    retention_days: i64,
) -> Result<u64> {
    let res = sqlx::query(
        "DELETE FROM failed_webhook_events
          WHERE created_at < NOW() - make_interval(days => $1)",
    )
    .bind(retention_days.max(0) as i32)
    .execute(pool)
    .await?;
    Ok(res.rows_affected())
}

/// Mark a webhook event `succeeded` on the SAME connection/transaction that
/// makes the license durable (C1), so there is no crash window in which a
/// license exists but the event is still re-claimable.
pub async fn succeed_webhook_event_in_tx<'e, E>(executor: E, id: Uuid) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(
        "UPDATE webhook_event_logs SET status = 'succeeded', processed = true, last_error = NULL WHERE id = $1",
    )
    .bind(id)
    .execute(executor)
    .await?;
    Ok(())
}

// ── Subscription lifecycle: linkage + the billing kill-switch ───────────────

/// Link a minted license to the provider subscription that paid for it.
///
/// Generic over the executor so it commits in the SAME transaction as the
/// license: a license whose subscription is unrecorded can never be cut off
/// when that subscription ends, which is the exact failure this linkage exists
/// to prevent. One-time purchases have no subscription and are simply not
/// recorded here.
pub async fn record_license_subscription<'e, E>(
    executor: E,
    license_id: Uuid,
    provider: &str,
    provider_account: &str,
    subscription_ref: &str,
) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(
        "INSERT INTO license_subscriptions \
           (license_id, provider, provider_account, subscription_ref) \
         VALUES ($1, $2, $4, $3) \
         ON CONFLICT (license_id) DO NOTHING",
    )
    .bind(license_id)
    .bind(provider)
    .bind(subscription_ref)
    .bind(provider_account)
    .execute(executor)
    .await?;
    Ok(())
}

/// A license reached by a subscription that just ended, with what the caller
/// needs to decide the consequences — without a second round-trip per license.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct SubscribedLicense {
    pub license_id: Uuid,
    pub tenant_id: String,
    /// WHICH product this licence is for.
    ///
    /// Carried because one payment can fund several — a bundle is one price and
    /// one licence per product — and a renewal must compare each licence
    /// against the plan of ITS OWN product. Without it the renewal applied one
    /// plan to every licence of the subscription, which on a bundle dragged the
    /// other members onto the first member's plan.
    pub product_id: Uuid,
    pub product_slug: String,
    pub status: String,
    /// Where the paid term stands now. A renewal records it before moving
    /// it, so a reversal of that renewal can put it back.
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// The activation ceiling as it stands. A plan change on an invoice that
    /// states no quantity reconstructs the seat count from it when the link
    /// carries none — see `seats`.
    pub max_activations: i32,
    /// How many seats the subscription pays for, as the last payment stated
    /// it. `None` on a link written before the column existed.
    pub seats: Option<i32>,
    /// The plan the license is currently on.
    ///
    /// Carried so a renewal can notice that the invoice is for a DIFFERENT plan
    /// than the license holds — which is what an upgrade looks like on the
    /// wire. Without it the renewal path extended the expiry and left the plan
    /// alone, so a customer who moved from a €0 tier to a €449 one paid the new
    /// price and kept the old entitlements.
    pub plan_id: Option<Uuid>,
}

/// Every license paid for by `subscription_ref` on `provider`.
/// Remember which PAYMENT bought this licence.
///
/// The counterpart of [`record_license_subscription`], and written for every
/// licence rather than only the subscribed ones. Without it a refund cannot
/// reach what it paid for — see the table's own note in `migrations.rs`.
///
/// `ON CONFLICT DO NOTHING`: a redelivered webhook must not fail here, and the
/// first answer is the right one.
pub async fn record_license_purchase<'e, E>(
    executor: E,
    license_id: Uuid,
    provider: &str,
    provider_account: &str,
    purchase_ref: &str,
) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(
        "INSERT INTO license_purchases \
           (license_id, provider, provider_account, purchase_ref) \
         VALUES ($1, $2, $4, $3) \
         ON CONFLICT (license_id) DO NOTHING",
    )
    .bind(license_id)
    .bind(provider)
    .bind(purchase_ref)
    .bind(provider_account)
    .execute(executor)
    .await?;
    Ok(())
}

/// The licences a given payment bought.
///
/// Plural on purpose: one payment can mint several licences, and a reversal has
/// to reach all of them.
/// What paid for `source` pays for `replacement`, in the caller's transaction.
///
/// A replacement is a NEW row — reissue mints one beside the source, transfer
/// mints one and revokes the source — and the subscription and purchase that
/// funded the source are keyed on the source's id. Left there, a renewal
/// extends a licence nobody uses, a cancellation suspends it, and a refund
/// revokes a key that was already revoked while the replacement runs on,
/// paid by nothing. Reissue copied the rows from the day it existed; transfer
/// did not, and a transferred subscription licence was cut loose from its
/// billing for good.
///
/// Both tables key on the licence, so a replacement that somehow already
/// carries funding keeps what it has.
pub async fn copy_license_funding_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    source: Uuid,
    replacement: Uuid,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO license_subscriptions \
            (license_id, provider, provider_account, subscription_ref, seats) \
         SELECT $1, provider, provider_account, subscription_ref, seats \
           FROM license_subscriptions \
          WHERE license_id = $2 \
         ON CONFLICT (license_id) DO NOTHING",
    )
    .bind(replacement)
    .bind(source)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO license_purchases (license_id, provider, provider_account, purchase_ref) \
         SELECT $1, provider, provider_account, purchase_ref FROM license_purchases \
          WHERE license_id = $2 \
         ON CONFLICT (license_id) DO NOTHING",
    )
    .bind(replacement)
    .bind(source)
    .execute(&mut **tx)
    .await?;
    // And every payment's terms, so the replacement is owed exactly what the
    // source was: a renewal refunded after the transfer takes its month back
    // from the key that now holds it, and a refunded upgrade its plan. Without
    // this a replacement started from a clean ledger and kept whatever the
    // reversed payments had bought.
    sqlx::query(
        "INSERT INTO payment_terms \
            (provider, provider_account, purchase_ref, subscription_ref, grant_kind, grant_id, \
             created_grant, expires_before, expires_after, plan_before, plan_after, \
             seats_before, seats_after, max_activations_before, max_activations_after, \
             recorded_at) \
         SELECT provider, provider_account, purchase_ref, subscription_ref, grant_kind, $1, \
                created_grant, expires_before, expires_after, plan_before, plan_after, \
                seats_before, seats_after, max_activations_before, max_activations_after, \
                recorded_at \
           FROM payment_terms \
          WHERE grant_kind = $3 AND grant_id = $2 \
         ON CONFLICT (provider, provider_account, purchase_ref, grant_kind, grant_id) DO NOTHING",
    )
    .bind(replacement)
    .bind(source)
    .bind(TERMS_FOR_LICENSE)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub async fn licenses_for_purchase<'e, E>(
    executor: E,
    provider: &str,
    // The account asking, exactly. A reference belongs to one account, and
    // matching on it alone reaches another ISV's customer.
    //
    // **No legacy wildcard**, for the reason spelled out on
    // [`licenses_for_subscription`]: read from the other side, a wildcard is an
    // ISV able to REVOKE another ISV's customer by quoting a payment reference.
    provider_account: &str,
    purchase_ref: &str,
) -> Result<Vec<SubscribedLicense>>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let rows = sqlx::query_as::<_, SubscribedLicense>(
        "SELECT l.id AS license_id, l.tenant_id, l.product_id, \
                p.slug AS product_slug, l.status, l.expires_at, l.max_activations, \
                ls.seats, l.plan_id \
           FROM license_purchases s \
           JOIN licenses l ON l.id = s.license_id \
           JOIN products p ON p.id = l.product_id \
           LEFT JOIN license_subscriptions ls ON ls.license_id = l.id \
          WHERE s.provider = $1 AND s.purchase_ref = $2 \
            AND s.provider_account = $3",
    )
    .bind(provider)
    .bind(purchase_ref)
    .bind(provider_account)
    .fetch_all(executor)
    .await?;
    Ok(rows)
}

pub async fn licenses_for_subscription<'e, E>(
    executor: E,
    provider: &str,
    // The account asking, exactly. A reference belongs to one account, and
    // matching on it alone reaches another ISV's customer.
    //
    // **No legacy wildcard.** Rows written before accounts were recorded used
    // to answer whatever account asked, so an old cancellation would still cut
    // something off. Read the other way round, that is an ISV able to suspend
    // or revoke another ISV's customer by quoting a subscription reference —
    // and a reference is the attacker's own to choose. The legacy rows are
    // given a real account by the backfill in `migrations.rs` instead.
    provider_account: &str,
    subscription_ref: &str,
) -> Result<Vec<SubscribedLicense>>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let rows = sqlx::query_as::<_, SubscribedLicense>(
        "SELECT l.id AS license_id, l.tenant_id, l.product_id, \
                p.slug AS product_slug, l.status, l.expires_at, l.max_activations, \
                s.seats, l.plan_id \
           FROM license_subscriptions s \
           JOIN licenses l ON l.id = s.license_id \
           JOIN products p ON p.id = l.product_id \
          WHERE s.provider = $1 AND s.subscription_ref = $2 \
            AND s.provider_account = $3 \
          ORDER BY l.created_at, l.id",
    )
    .bind(provider)
    .bind(subscription_ref)
    .bind(provider_account)
    .fetch_all(executor)
    .await?;
    Ok(rows)
}

/// Remember how many seats a subscription pays for, beside its link.
///
/// Written at delivery and again whenever a payment states a different
/// count, so a plan change that states none — every provider but Stripe and
/// Paddle — can size the new ceiling from what was bought.
pub async fn set_subscription_seats<'e, E>(executor: E, license_id: Uuid, seats: i32) -> Result<()>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query("UPDATE license_subscriptions SET seats = $2 WHERE license_id = $1")
        .bind(license_id)
        .bind(seats)
        .execute(executor)
        .await?;
    Ok(())
}

/// Push a license's expiry out to `paid_through`, for a renewal payment.
///
/// A subscription license is created with a fixed lifetime and NOTHING used to
/// extend it: every renewal invoice carried the same business idempotency key
/// as the original purchase (the subscription id), so it was discarded as a
/// duplicate. A customer paying monthly was therefore locked out on day 366,
/// having paid twelve times.
///
/// Only moves the expiry FORWARD (`expires_at < $2`), so a replayed or
/// out-of-order webhook can never shorten a license. Only touches an `active`
/// one: a revoked license must not be revived by a late renewal, and a
/// suspended one is resurrected by the kill-switch's own path, not here.
///
/// Returns whether a row moved.
pub async fn extend_license_expiry<'e, E>(
    executor: E,
    license_id: Uuid,
    paid_through: chrono::DateTime<chrono::Utc>,
) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE licenses SET expires_at = $2, updated_at = NOW() \
         WHERE id = $1 AND status IN ('active', 'pending_activation') AND expires_at < $2",
    )
    .bind(license_id)
    .bind(paid_through)
    .execute(executor)
    .await?;

    Ok(result.rows_affected() > 0)
}

/// Pull a license's expiry back to `paid_through` — the renewal grace, withdrawn.
///
/// **Why a licence is ever shortened.** A subscription licence is created with
/// a few days of slack past its paid-through date, so a renewal webhook delayed
/// by an outage cannot lock out somebody who has paid. That slack is a
/// tolerance for OUR plumbing, not an entitlement — and the moment a
/// subscription is known to be ending there is no renewal to wait for, so the
/// slack stops protecting anyone and becomes days of service nobody bought.
///
/// It only matters when the provider's own cut-off notification goes missing:
/// normally the licence is suspended at period end regardless of expiry. But
/// that is exactly when the expiry is the only guard left, and it should not be
/// generous.
///
/// The mirror of [`extend_license_expiry`], and deliberately as narrow: only
/// moves the expiry BACKWARD (`expires_at > $2`), so a replayed or out-of-order
/// webhook can never lengthen a licence through this path. Only touches an
/// `active` one.
///
/// **Never cuts into paid time**: `paid_through` is what the provider says the
/// customer is covered until, so trimming to it removes only the slack.
///
/// Returns whether a row moved.
pub async fn shorten_license_expiry(
    pool: &PgPool,
    license_id: Uuid,
    paid_through: chrono::DateTime<chrono::Utc>,
) -> Result<bool> {
    let result = sqlx::query(
        "UPDATE licenses SET expires_at = $2, updated_at = NOW() \
         WHERE id = $1 AND status IN ('active', 'pending_activation') AND expires_at > $2",
    )
    .bind(license_id)
    .bind(paid_through)
    .execute(pool)
    .await?;

    Ok(result.rows_affected() > 0)
}

/// Move a license onto a different plan, with the entitlements that plan grants.
///
/// **What an upgrade actually is, on the wire.** A provider does not announce
/// "upgrade". It sends the same invoice event as a renewal, for a price that
/// happens to map to another plan. The renewal path extended the expiry and
/// never looked at the plan, so the whole of a plan change was silently
/// dropped: the customer was charged €449 and kept a €0 tier's entitlements,
/// and nothing anywhere said so.
///
/// `max_activations` moves with the plan because it is derived from it (seats
/// bought x machines per seat). A downgrade can therefore land BELOW what the
/// customer currently has activated. That is deliberate and it does not
/// deactivate anything: the cap governs the next activation, so the customer
/// keeps working and simply cannot add a machine until they are back under it.
/// Kicking a machine off a running install to satisfy an accounting change is
/// the worse failure.
///
/// Only touches an `active` license — a revoked one must not be revived by a
/// plan change — and only when the plan actually differs, so a provider retry
/// is a no-op. Returns whether this call is what changed it.
pub async fn apply_plan_change(
    pool: &PgPool,
    license_id: Uuid,
    new_plan_id: Uuid,
    new_max_activations: i32,
) -> Result<bool> {
    let mut tx = pool.begin().await?;
    let changed =
        apply_plan_change_in_tx(&mut tx, license_id, new_plan_id, new_max_activations).await?;
    tx.commit().await?;
    Ok(changed)
}

/// The same, inside a transaction the caller owns — the renewal path's, which
/// holds the payment's lock across every change one invoice brings.
pub async fn apply_plan_change_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    license_id: Uuid,
    new_plan_id: Uuid,
    new_max_activations: i32,
) -> Result<bool> {
    let result = sqlx::query(
        // `over_cap_since` in the same statement, so the two can never disagree:
        // a downgrade that lands below what is already activated starts the
        // grace clock (COALESCE keeps an earlier one running rather than
        // restarting it on every invoice), and any change that brings the
        // licence back within its ceiling clears it.
        "UPDATE licenses SET plan_id = $2, max_activations = $3, updated_at = NOW(), \
                over_cap_since = CASE WHEN current_activations > $3 \
                                      THEN COALESCE(over_cap_since, NOW()) \
                                      ELSE NULL END \
         WHERE id = $1 AND status IN ('active', 'pending_activation') \
           AND plan_id IS DISTINCT FROM $2",
    )
    .bind(license_id)
    .bind(new_plan_id)
    .bind(new_max_activations)
    .execute(&mut **tx)
    .await?;

    let changed = result.rows_affected() > 0;
    if changed {
        let license =
            crate::db::repositories::LicenseRepository::get_by_id_for_update(tx, license_id)
                .await?
                .ok_or_else(|| crate::error::Error::LicenseNotFound(license_id.to_string()))?;
        crate::webhooks::enqueue_license_event_in_tx(
            tx,
            crate::models::WebhookEventType::LicensePlanChanged,
            &license,
            None,
            None,
            None,
            None,
        )
        .await?;
    }
    Ok(changed)
}

/// How long a licence may stay over its ceiling after a downgrade.
///
/// The grace exists for two things and neither takes a week: not cutting a
/// machine somebody is working on at the moment they change plan, and letting
/// someone undo a downgrade they made by mistake. Three days covers a Friday
/// change discovered on Monday, which is the longest realistic gap.
///
/// Seven was the first value here and it was too generous — a full week of "3
/// machines for the price of 2", for a customer who has already decided to pay
/// less. Overridable with `SAWABONA_OVER_CAP_GRACE_DAYS` so a product can be
/// kinder without a release; `0` enforces at the next validation.
pub const OVER_CAP_GRACE_DAYS: i64 = 3;

/// The configured grace, or [`OVER_CAP_GRACE_DAYS`].
///
/// Read here rather than at each call site so one bad value cannot mean two
/// different things in two paths. A negative or unparseable value falls back
/// to the default: enforcing early because of a typo would cut machines off.
/// Set a licence's activation ceiling, for a seat count that changed on the
/// SAME plan.
///
/// `apply_plan_change` only writes when the plan moved, so a team going from
/// three seats to five on the plan they already had kept a ceiling sized for
/// three. Same statement shape as the plan change, for the same reason:
/// `over_cap_since` is decided in the row that moves the ceiling, so the two
/// can never disagree. Returns whether a row moved — `false` when the ceiling
/// already stood there or the licence is not live.
pub async fn apply_activation_cap<'e, E>(
    executor: E,
    license_id: Uuid,
    new_max_activations: i32,
) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE licenses SET max_activations = $2, updated_at = NOW(), \
                over_cap_since = CASE WHEN current_activations > $2 \
                                      THEN COALESCE(over_cap_since, NOW()) \
                                      ELSE NULL END \
         WHERE id = $1 AND status IN ('active', 'pending_activation') \
           AND max_activations IS DISTINCT FROM $2",
    )
    .bind(license_id)
    .bind(new_max_activations)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() > 0)
}

pub fn over_cap_grace_days() -> i64 {
    crate::secret_env::var("SAWABONA_OVER_CAP_GRACE_DAYS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v >= 0)
        .unwrap_or(OVER_CAP_GRACE_DAYS)
}

/// Release the machines a downgraded licence is no longer paying for.
///
/// **Why this is not immediate.** The cap governs new activations, so before
/// this a downgrade cut nothing at all — 3 machines stayed on a 2-machine plan
/// forever. The opposite, cutting instantly inside the webhook, deactivates a
/// machine somebody is working on to satisfy an accounting change they made
/// thirty seconds earlier. Neither is acceptable, so the licence is allowed to
/// run over for [`OVER_CAP_GRACE_DAYS`] and is then brought back to its
/// ceiling.
///
/// **Which machines go.** The ones with the OLDEST `last_seen_at` — the ones
/// least likely to be in daily use. The caller runs this BEFORE stamping the
/// requesting device's `last_seen_at`, so a machine actually being used ranks
/// fresh and survives, and the dormant one is what gets released. That also
/// makes the outcome stable rather than a rotation: `over_cap_since` is cleared
/// here, so this is a one-shot correction, not a check that fires forever.
///
/// Returns the device ids released — empty when the licence is within its
/// ceiling, or still inside the grace.
pub async fn release_devices_over_cap(
    pool: &PgPool,
    license_id: Uuid,
    grace_days: i64,
) -> Result<Vec<Uuid>> {
    let mut tx = pool.begin().await?;

    // Under a row lock: two devices validating at once must not both compute
    // "who is excess" from the same starting state and release twice as many.
    let row: Option<(i32, i32, Option<chrono::DateTime<chrono::Utc>>)> = sqlx::query_as(
        "SELECT max_activations, current_activations, over_cap_since \
           FROM licenses WHERE id = $1 AND status = 'active' FOR UPDATE",
    )
    .bind(license_id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some((max_activations, _current, Some(since))) = row else {
        tx.rollback().await.ok();
        return Ok(vec![]);
    };
    if chrono::Utc::now() < since + chrono::Duration::days(grace_days) {
        tx.rollback().await.ok();
        return Ok(vec![]);
    }

    // Rank by last_seen_at, nulls treated as oldest: a device that never
    // reported is the safest to release.
    let excess: Vec<(Uuid,)> = sqlx::query_as(
        "SELECT id FROM devices \
          WHERE license_id = $1 AND is_active = true \
          ORDER BY last_seen_at ASC NULLS FIRST \
          OFFSET 0 LIMIT GREATEST(( \
              SELECT COUNT(*) FROM devices \
               WHERE license_id = $1 AND is_active = true) - $2, 0)",
    )
    .bind(license_id)
    .bind(max_activations as i64)
    .fetch_all(&mut *tx)
    .await?;

    let ids: Vec<Uuid> = excess.into_iter().map(|(id,)| id).collect();
    if !ids.is_empty() {
        sqlx::query("UPDATE devices SET is_active = false, updated_at = NOW() WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&mut *tx)
            .await?;
    }

    // Recount rather than subtract: the counter and the device rows can drift,
    // and a downgrade is exactly when a wrong count locks a customer out of a
    // machine they still pay for.
    sqlx::query(
        "UPDATE licenses SET over_cap_since = NULL, updated_at = NOW(), \
                current_activations = (SELECT COUNT(*) FROM devices \
                                        WHERE license_id = $1 AND is_active = true) \
          WHERE id = $1",
    )
    .bind(license_id)
    .execute(&mut *tx)
    .await?;

    tx.commit().await?;
    Ok(ids)
}

/// Suspend a license because the subscription funding it ended.
///
/// Only an `active` or `pending_activation` license is touched: a revoked one
/// must stay revoked (a cancellation must never resurrect it into a milder
/// state), and a suspension replayed by a provider retry must be a no-op.
/// Returns whether this call is what changed it.
///
/// **A pending replacement is funded by the same subscription** — reissue
/// copies the link — and it used to escape this write because it was not yet
/// `active`. The subscription ended, the old key was suspended, and the
/// replacement was then activated as if nothing had happened: a working
/// licence paid for by a subscription that no longer exists. Suspended before
/// activation, it is refused by `activate` like any other suspended key, and
/// the subscription's return reactivates it through the same path as the rest.
pub async fn suspend_license_for_billing<'e, E>(executor: E, license_id: Uuid) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE licenses SET status = 'suspended', updated_at = NOW() \
          WHERE id = $1 AND status IN ('active', 'pending_activation')",
    )
    .bind(license_id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// Lift the billing suspension of a licence whose subscription its owner paid
/// to bring back — the reverse of [`suspend_license_for_billing`].
///
/// **Only a SUSPENDED licence moves, and only to `active`.** A revoked one stays
/// revoked: a revocation is the vendor's act or money going back, and no
/// payment undoes it.
///
/// **Suspended means suspended FOR BILLING, by construction.** The licence row
/// records no reason, and adding one is a migration; what makes the status
/// sufficient is that [`suspend_license_for_billing`] is the only writer of
/// `status = 'suspended'` in the engine — there is no operator suspension
/// (`License::suspend` has no caller). A test reads the source to keep it so:
/// the day an operator can suspend a licence, that suspension needs a
/// recorded reason before this function may stay as it is.
///
/// Called from the renewal path only, for a payment the provider CONFIRMED,
/// inside the renewal's transaction. Returns whether this call changed it.
pub async fn lift_billing_suspension<'e, E>(executor: E, license_id: Uuid) -> Result<bool>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE licenses SET status = 'active', updated_at = NOW() \
          WHERE id = $1 AND status = 'suspended'",
    )
    .bind(license_id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected() > 0)
}

/// THE KILL-SWITCH. Deactivate every product owned by `tenant_id` because that
/// tenant's platform subscription lapsed.
///
/// License validation refuses any license whose product is inactive, so this
/// single write stops every online license of every product that tenant ships —
/// the guarantee that an ISV who stops paying stops being able to sell
/// protection. Offline signed tokens already issued still live to their expiry;
/// that is inherent to offline validation, not a gap in this switch.
///
/// `deactivated_by_billing` records WHY, so a later reactivation can restore
/// exactly these and leave a deliberately retired product retired. Products
/// already inactive are left alone — including their existing reason.
pub async fn deactivate_tenant_products_for_billing<'e, E>(
    executor: E,
    tenant_id: &str,
) -> Result<u64>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let result = sqlx::query(
        "UPDATE products SET is_active = FALSE, deactivated_by_billing = TRUE, updated_at = NOW() \
          WHERE tenant_id = $1 AND is_active = TRUE",
    )
    .bind(tenant_id)
    .execute(executor)
    .await?;
    Ok(result.rows_affected())
}

/// Undo the kill-switch for `tenant_id` after they pay again.
///
/// Restores ONLY products this switch turned off; anything an operator
/// deactivated by hand keeps its state.
pub async fn reactivate_tenant_products_for_billing(pool: &PgPool, tenant_id: &str) -> Result<u64> {
    let result = sqlx::query(
        "UPDATE products SET is_active = TRUE, deactivated_by_billing = FALSE, updated_at = NOW() \
          WHERE tenant_id = $1 AND deactivated_by_billing = TRUE",
    )
    .bind(tenant_id)
    .execute(pool)
    .await?;
    Ok(result.rows_affected())
}

/// The digest a buyer is remembered under: SHA-256 of the trimmed, lowercased
/// email, hex. The engine keeps no customer data — this answers "the same
/// buyer again?" and nothing else.
pub fn buyer_digest(email: &str) -> Option<String> {
    use sha2::{Digest, Sha256};
    let normalised = email.trim().to_lowercase();
    if normalised.is_empty() {
        return None;
    }
    Some(hex::encode(Sha256::digest(normalised.as_bytes())))
}

/// The provider customer remembered for this buyer on this collecting account.
pub async fn provider_customer_for(
    pool: &PgPool,
    provider: &str,
    provider_account: &str,
    buyer_email: &str,
) -> Result<Option<String>> {
    let Some(digest) = buyer_digest(buyer_email) else {
        return Ok(None);
    };
    Ok(sqlx::query_scalar::<_, String>(
        "SELECT customer_ref FROM provider_customers \
          WHERE provider = $1 AND provider_account = $2 AND buyer_digest = $3",
    )
    .bind(provider)
    .bind(provider_account)
    .bind(digest)
    .fetch_optional(pool)
    .await?)
}

/// Remember (or replace) the provider customer for this buyer on this account.
pub async fn remember_provider_customer(
    pool: &PgPool,
    provider: &str,
    provider_account: &str,
    buyer_email: &str,
    customer_ref: &str,
) -> Result<()> {
    let Some(digest) = buyer_digest(buyer_email) else {
        return Ok(());
    };
    sqlx::query(
        "INSERT INTO provider_customers \
           (provider, provider_account, buyer_digest, customer_ref) \
         VALUES ($1, $2, $3, $4) \
         ON CONFLICT (provider, provider_account, buyer_digest) \
         DO UPDATE SET customer_ref = EXCLUDED.customer_ref, updated_at = NOW()",
    )
    .bind(provider)
    .bind(provider_account)
    .bind(digest)
    .bind(customer_ref)
    .execute(pool)
    .await?;
    Ok(())
}
