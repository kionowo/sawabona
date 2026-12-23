//! Payment provider configuration handlers
//!
//! **Note:** This handler is now provider-agnostic and works with any registered payment provider.
//! Providers are registered at runtime via the plugin architecture.

use actix_web::http::StatusCode;
use actix_web::{web, HttpRequest, HttpResponse};
use chrono::Utc;
use sawabona_core::crypto::{encode_encrypted_secret, encrypt_at_rest, load_encryption_key};
use sawabona_core::db::repositories::{
    current_offers_for_product_via, current_price_for, get_flutterwave_config, get_mollie_config,
    get_paddle_config, get_pawapay_config, get_paypal_config, get_product_by_provider_price_id,
    get_stripe_config, insert_provider_price_mapping, list_unattributed_licenses,
    reprice_prepaid_mapping, supersede_price_mapping_for, update_flutterwave_config,
    update_mollie_config, update_paddle_config, update_pawapay_config, update_paypal_config,
    update_stripe_config, PlanRepository, ProductRepository,
};
use sawabona_core::error::Result;
use sawabona_core::models::{
    FlutterwaveConfig, MollieConfig, PaddleConfig, PawaPayConfig, PayPalConfig, StripeConfig,
};
use sawabona_core::services::{
    get_provider_registry, initialize_payments, PaymentProvider, PaymentProviderFactory,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use crate::error::{refusal, refusal_with, ApiError};
use crate::middleware::auth::require_admin;
use crate::middleware::tenant::enforce_tenant_ownership;
use crate::state::AppState;

#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateProviderConfigRequest {
    pub enabled: Option<bool>,
    pub api_key: Option<String>,
    pub webhook_secret: Option<String>,
    /// Providers that must be told where to call back, or whose signature
    /// covers the URL as well as the body. Not a secret.
    pub notification_url: Option<String>,
    /// Providers that key their host off it: `sandbox` or `production`.
    pub environment: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ProviderStatusResponse {
    pub provider: String,
    /// Whether a configuration row exists for this provider at all. Unconfigured
    /// providers are still listed (so the admin UI can initialize them).
    pub configured: bool,
    pub enabled: bool,
    pub healthy: bool,
    pub message: String,
    /// Configured webhook destination URL, for providers that take one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notification_url: Option<String>,
    /// `sandbox` / `production`, for providers that key their host off it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    /// Whether this provider must be told its callback URL. The console needs
    /// this BEFORE the provider is configured, which is why it is a property of
    /// the provider type rather than of a configured instance.
    pub needs_notification_url: bool,
    /// Whether the stored credential is a TEST one. `null` where the provider
    /// cannot tell from its own key.
    ///
    /// Here because it is otherwise unknowable without decrypting the key, and
    /// it decides something an operator cares about: a test credential on the
    /// engine that takes real money opens a checkout a buyer pays with play
    /// money, and the licence it mints is stamped `test`. Read even for a
    /// disabled account — somebody about to switch one on needs to know which
    /// account it is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_credentials: Option<bool>,
}

/// Generic provider config response
#[derive(Debug, Serialize)]
struct GenericProviderConfig {
    pub enabled: bool,
    pub webhook_secret: Option<String>,
    /// Webhook destination URL (not secret), for providers that take one.
    pub notification_url: Option<String>,
    /// `sandbox` / `production`, for providers that key their host off it.
    pub environment: Option<String>,
    pub created_at: chrono::DateTime<chrono::Utc>,
    pub updated_at: chrono::DateTime<chrono::Utc>,
}

/// Helper function to get config for any provider
async fn get_provider_config(
    pool: &sqlx::PgPool,
    provider: PaymentProvider,
) -> Result<Option<GenericProviderConfig>> {
    match provider {
        PaymentProvider::Stripe => get_stripe_config(pool).await.map(|opt| {
            opt.map(|c| GenericProviderConfig {
                enabled: c.enabled,
                webhook_secret: c.webhook_secret,
                notification_url: None,
                environment: None,
                created_at: c.created_at,
                updated_at: c.updated_at,
            })
        }),
        PaymentProvider::Paddle => get_paddle_config(pool).await.map(|opt| {
            opt.map(|c| GenericProviderConfig {
                enabled: c.enabled,
                webhook_secret: c.webhook_secret,
                notification_url: None,
                environment: None,
                created_at: c.created_at,
                updated_at: c.updated_at,
            })
        }),
        PaymentProvider::Flutterwave => get_flutterwave_config(pool).await.map(|opt| {
            opt.map(|c| GenericProviderConfig {
                enabled: c.enabled,
                webhook_secret: c.webhook_secret,
                notification_url: None,
                environment: None,
                created_at: c.created_at,
                updated_at: c.updated_at,
            })
        }),
        PaymentProvider::PayPal => get_paypal_config(pool).await.map(|opt| {
            opt.map(|c| GenericProviderConfig {
                enabled: c.enabled,
                webhook_secret: c.webhook_secret,
                notification_url: None,
                environment: None,
                created_at: c.created_at,
                updated_at: c.updated_at,
            })
        }),
        PaymentProvider::Mollie => {
            get_mollie_config(pool).await.map(|opt| {
                opt.map(|c| GenericProviderConfig {
                    enabled: c.enabled,
                    // Mollie signs nothing: its webhooks carry an identifier
                    // and are verified by reading the payment back.
                    webhook_secret: None,
                    notification_url: c.notification_url,
                    environment: None,
                    created_at: c.created_at,
                    updated_at: c.updated_at,
                })
            })
        }
        PaymentProvider::PawaPay => {
            get_pawapay_config(pool).await.map(|opt| {
                opt.map(|c| GenericProviderConfig {
                    enabled: c.enabled,
                    // pawaPay signs its callbacks with ITS key and publishes
                    // the matching public one from its API, so there is no
                    // shared secret to hold here. Absent is the honest answer:
                    // a console rendering a field for it would ask an operator
                    // to paste something that does not exist.
                    webhook_secret: None,
                    // Its callback address is configured once in its dashboard,
                    // not passed on each payment.
                    notification_url: None,
                    environment: None,
                    created_at: c.created_at,
                    updated_at: c.updated_at,
                })
            })
        }
    }
}

/// List registered payment providers with their enabled/health status (admin).
#[utoipa::path(
    get,
    path = "/api/v1/admin/payments/providers",
    responses(
        (status = 200, description = "Payment providers and their status"),
        (status = 403, description = "Admin-tier API key required"),
    ),
    tag = "payments-admin",
)]
pub async fn list_providers(
    http_req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse> {
    if crate::middleware::auth::require_operator(&http_req).is_err() {
        return Ok(refusal(
            StatusCode::FORBIDDEN,
            None,
            "Admin-tier API key required",
        ));
    }
    debug!("Listing payment providers");

    initialize_payments();
    let factory = PaymentProviderFactory::new(state.db.as_ref().clone());
    // Which providers are registered, read once and the guard released. Held
    // across the awaits below it would keep every other caller of the registry
    // waiting on a health check over the network.
    let registered: Vec<PaymentProvider> = {
        let registry = get_provider_registry();
        PaymentProvider::ALL
            .iter()
            .filter(|p| registry.is_registered(**p))
            .copied()
            .collect()
    };

    let mut providers = vec![];

    // **From the enum, like `registered` four lines above.** This was a
    // hand-typed vec of five sitting directly under a correct derivation, so
    // the sixth provider was registered, healthy and invisible: the console
    // listed five and an operator had no way to see the one they had just
    // configured.
    for provider_type in PaymentProvider::ALL.iter().copied() {
        // Try to get config for this provider
        match get_provider_config(state.db.as_ref(), provider_type).await {
            Ok(Some(config)) => {
                let health = if config.enabled {
                    // Check if provider is registered
                    if !registered.contains(&provider_type) {
                        warn!("Provider {:?} is enabled but not registered", provider_type);
                        (false, "Provider not registered".to_string())
                    } else {
                        // Try to get health status
                        match factory.get_provider(provider_type).await {
                            Ok(provider) => match provider.get_health().await {
                                Ok(h) => (h.healthy, h.message),
                                Err(e) => (false, format!("Health check failed: {}", e)),
                            },
                            Err(e) => (false, format!("Provider error: {}", e)),
                        }
                    }
                } else {
                    // **Says what disabling does, because "disabled" reads as
                    // "off" and is not.** A disabled account refuses every NEW
                    // payment (`get_provider_for`) and still answers for money
                    // already taken (`get_provider_for_settlement`) — so a buyer
                    // charged two minutes before the switch still receives their
                    // licence. An operator who reads "disabled" and expects
                    // deliveries to stop goes looking for a fault that is not
                    // there; one who expects the opposite strands a customer who
                    // has paid. The prose is free to be reworded; `enabled` is
                    // the field a client branches on.
                    (
                        false,
                        "Disabled: no new payments are accepted. Payments \
                         already taken are still settled, so a licence bought \
                         before you switched this off is still delivered. To \
                         stop deliveries as well, remove the webhook endpoint \
                         in the provider's own dashboard."
                            .to_string(),
                    )
                };

                // Asked of the provider, because only it knows how its own
                // environments are told apart — pawaPay by the host, Paddle
                // and Mollie by a prefix on the key, Stripe by another. A rule
                // written here would have to name every provider and would be
                // wrong about the next one.
                let test_credentials = match factory
                    .get_provider_for_maintenance(provider_type, None)
                    .await
                {
                    Ok(p) => p.is_test_mode(),
                    Err(_) => None,
                };

                providers.push(ProviderStatusResponse {
                    provider: provider_type.to_string(),
                    configured: true,
                    enabled: config.enabled,
                    healthy: health.0,
                    message: health.1,
                    notification_url: config.notification_url,
                    environment: config.environment,
                    needs_notification_url: provider_type.needs_notification_url(),
                    test_credentials,
                });
            }
            Ok(None) => {
                // Unconfigured providers are STILL listed (with configured=false)
                // so the admin console can surface and initialize them, rather
                // than silently hiding everything but Stripe.
                debug!("No config found for provider: {:?}", provider_type);
                providers.push(ProviderStatusResponse {
                    provider: provider_type.to_string(),
                    configured: false,
                    enabled: false,
                    healthy: false,
                    message: "Not configured".to_string(),
                    notification_url: None,
                    environment: None,
                    needs_notification_url: provider_type.needs_notification_url(),
                    test_credentials: None,
                });
            }
            Err(e) => {
                warn!(
                    "Error loading config for provider {:?}: {}",
                    provider_type, e
                );
                providers.push(ProviderStatusResponse {
                    provider: provider_type.to_string(),
                    configured: false,
                    enabled: false,
                    healthy: false,
                    message: format!("Error loading config: {}", e),
                    notification_url: None,
                    environment: None,
                    needs_notification_url: provider_type.needs_notification_url(),
                    test_credentials: None,
                });
            }
        }
    }

    Ok(HttpResponse::Ok().json(providers))
}

/// Get a single payment provider's configuration (admin). Secrets are redacted.
#[utoipa::path(
    get,
    path = "/api/v1/admin/payments/providers/{provider}",
    params(("provider" = String, Path, description = "Payment provider slug")),
    responses(
        (status = 200, description = "Provider configuration"),
        (status = 404, description = "Unknown or unconfigured provider"),
        (status = 403, description = "Admin-tier API key required"),
    ),
    tag = "payments-admin",
)]
pub async fn get_provider(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
) -> Result<HttpResponse> {
    if crate::middleware::auth::require_operator(&http_req).is_err() {
        return Ok(refusal(
            StatusCode::FORBIDDEN,
            None,
            "Admin-tier API key required",
        ));
    }
    let provider_name = path.into_inner();
    debug!("Getting provider config: {}", provider_name);

    // Parsed by the enum — see the same repair in the webhook intake.
    let provider_type: PaymentProvider = match provider_name.parse() {
        Ok(p) => p,
        Err(_) => {
            return Ok(refusal(StatusCode::BAD_REQUEST, None, "Unknown provider"));
        }
    };

    // Get config for the provider
    match get_provider_config(state.db.as_ref(), provider_type).await? {
        Some(config) => {
            // Generic provider info, plus the notification URL and
            // environment where the provider has them (neither is secret) so
            // the admin console can render and edit them.
            Ok(HttpResponse::Ok().json(json!({
                "provider": provider_type.to_string(),
                "enabled": config.enabled,
                "webhook_configured": config.webhook_secret.is_some(),
                "notification_url": config.notification_url,
                "environment": config.environment,
                "created_at": config.created_at,
                "updated_at": config.updated_at,
            })))
        }
        None => Ok(refusal(
            StatusCode::NOT_FOUND,
            None,
            "Provider not configured",
        )),
    }
}

/// Update (or initialize) a payment provider's configuration (admin):
/// enable/disable, rotate API key / webhook secret, and — where the provider
/// has them — set the notification URL / environment. If no configuration row exists yet for the
/// provider, one is created — so any supported provider can be bootstrapped
/// from this endpoint. Secrets are encrypted at rest.
#[utoipa::path(
    put,
    path = "/api/v1/admin/payments/providers/{provider}",
    params(("provider" = String, Path, description = "Payment provider slug")),
    request_body = UpdateProviderConfigRequest,
    responses(
        (status = 200, description = "Updated (or newly initialized) provider configuration"),
        (status = 400, description = "Unknown provider"),
        (status = 403, description = "Admin-tier API key required"),
    ),
    tag = "payments-admin",
)]
pub async fn update_provider(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
    req: web::Json<UpdateProviderConfigRequest>,
) -> Result<HttpResponse> {
    if crate::middleware::auth::require_operator(&http_req).is_err() {
        return Ok(refusal(
            StatusCode::FORBIDDEN,
            None,
            "Admin-tier API key required",
        ));
    }
    let provider_name = path.into_inner();
    debug!("Updating provider config: {}", provider_name);

    // Single source of truth: same env var the factory reads on the load path.
    // No hard-coded fallback — reject the update if the key is missing or invalid.
    // Guard: refuse to persist a provider secret if no encryption key is
    // configured. `encrypt_at_rest` (below) loads the keyring from env and
    // stamps the current key version onto each ciphertext.
    load_encryption_key().map_err(|e| {
        sawabona_core::error::Error::InternalError(format!(
            "Refusing to persist provider secret: encryption key unavailable ({})",
            e
        ))
    })?;

    match provider_name.to_lowercase().as_str() {
        "stripe" => {
            // Create an initial config row when none exists yet, so a provider
            // can be bootstrapped entirely from this admin endpoint.
            let mut config = match get_stripe_config(state.db.as_ref()).await? {
                Some(c) => c,
                None => {
                    let now = Utc::now();
                    StripeConfig {
                        id: Uuid::new_v4(),
                        enabled: false,
                        secret_key_encrypted: String::new(),
                        webhook_secret: None,
                        created_at: now,
                        updated_at: now,
                    }
                }
            };

            if let Some(enabled) = req.enabled {
                config.enabled = enabled;
            }
            if let Some(api_key) = &req.api_key {
                let cipher = encrypt_at_rest(api_key.as_bytes(), None).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encryption failed: {}", e))
                })?;
                config.secret_key_encrypted = encode_encrypted_secret(&cipher).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encode failed: {}", e))
                })?;
            }
            if let Some(webhook_secret) = &req.webhook_secret {
                let cipher = encrypt_at_rest(webhook_secret.as_bytes(), None).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encryption failed: {}", e))
                })?;
                config.webhook_secret = Some(encode_encrypted_secret(&cipher).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encode failed: {}", e))
                })?);
            }
            config.updated_at = Utc::now();

            // An enabled provider must have a usable secret; a blank-secret row
            // would pass `enabled` but fail to load at the factory. Disabled
            // draft rows (partial config saved before activation) are allowed.
            if config.enabled && config.secret_key_encrypted.is_empty() {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    "An API key is required to enable this provider",
                ));
            }

            update_stripe_config(state.db.as_ref(), &config).await?;
            info!("Updated Stripe provider configuration");

            Ok(HttpResponse::Ok().json(json!({
                "provider": "stripe",
                "enabled": config.enabled,
                "updated_at": config.updated_at,
            })))
        }
        "paddle" => {
            let mut config = match get_paddle_config(state.db.as_ref()).await? {
                Some(c) => c,
                None => {
                    let now = Utc::now();
                    PaddleConfig {
                        id: Uuid::new_v4(),
                        enabled: false,
                        secret_key_encrypted: String::new(),
                        webhook_secret: None,
                        created_at: now,
                        updated_at: now,
                    }
                }
            };

            if let Some(enabled) = req.enabled {
                config.enabled = enabled;
            }
            if let Some(api_key) = &req.api_key {
                let cipher = encrypt_at_rest(api_key.as_bytes(), None).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encryption failed: {}", e))
                })?;
                config.secret_key_encrypted = encode_encrypted_secret(&cipher).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encode failed: {}", e))
                })?;
            }
            if let Some(webhook_secret) = &req.webhook_secret {
                let cipher = encrypt_at_rest(webhook_secret.as_bytes(), None).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encryption failed: {}", e))
                })?;
                config.webhook_secret = Some(encode_encrypted_secret(&cipher).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encode failed: {}", e))
                })?);
            }
            config.updated_at = Utc::now();

            if config.enabled && config.secret_key_encrypted.is_empty() {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    "An API key is required to enable this provider",
                ));
            }

            update_paddle_config(state.db.as_ref(), &config).await?;
            info!("Updated Paddle provider configuration");

            Ok(HttpResponse::Ok().json(json!({
                "provider": "paddle",
                "enabled": config.enabled,
                "updated_at": config.updated_at,
            })))
        }
        "flutterwave" => {
            let mut config = match get_flutterwave_config(state.db.as_ref()).await? {
                Some(c) => c,
                None => {
                    let now = Utc::now();
                    FlutterwaveConfig {
                        id: Uuid::new_v4(),
                        enabled: false,
                        secret_key_encrypted: String::new(),
                        webhook_secret: None,
                        created_at: now,
                        updated_at: now,
                    }
                }
            };

            if let Some(enabled) = req.enabled {
                config.enabled = enabled;
            }
            if let Some(api_key) = &req.api_key {
                let cipher = encrypt_at_rest(api_key.as_bytes(), None).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encryption failed: {}", e))
                })?;
                config.secret_key_encrypted = encode_encrypted_secret(&cipher).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encode failed: {}", e))
                })?;
            }
            if let Some(webhook_secret) = &req.webhook_secret {
                let cipher = encrypt_at_rest(webhook_secret.as_bytes(), None).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encryption failed: {}", e))
                })?;
                config.webhook_secret = Some(encode_encrypted_secret(&cipher).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encode failed: {}", e))
                })?);
            }
            config.updated_at = Utc::now();

            if config.enabled && config.secret_key_encrypted.is_empty() {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    "An API key is required to enable this provider",
                ));
            }

            update_flutterwave_config(state.db.as_ref(), &config).await?;
            info!("Updated Flutterwave provider configuration");

            Ok(HttpResponse::Ok().json(json!({
                "provider": "flutterwave",
                "enabled": config.enabled,
                "updated_at": config.updated_at,
            })))
        }
        "paypal" => {
            let mut config = match get_paypal_config(state.db.as_ref()).await? {
                Some(c) => c,
                None => {
                    let now = Utc::now();
                    PayPalConfig {
                        id: Uuid::new_v4(),
                        enabled: false,
                        public_key: None,
                        secret_key_encrypted: String::new(),
                        webhook_secret: None,
                        created_at: now,
                        updated_at: now,
                    }
                }
            };

            if let Some(enabled) = req.enabled {
                config.enabled = enabled;
            }
            if let Some(api_key) = &req.api_key {
                let cipher = encrypt_at_rest(api_key.as_bytes(), None).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encryption failed: {}", e))
                })?;
                config.secret_key_encrypted = encode_encrypted_secret(&cipher).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encode failed: {}", e))
                })?;
            }
            if let Some(webhook_secret) = &req.webhook_secret {
                let cipher = encrypt_at_rest(webhook_secret.as_bytes(), None).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encryption failed: {}", e))
                })?;
                config.webhook_secret = Some(encode_encrypted_secret(&cipher).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encode failed: {}", e))
                })?);
            }
            config.updated_at = Utc::now();

            if config.enabled && config.secret_key_encrypted.is_empty() {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    "An API key is required to enable this provider",
                ));
            }

            update_paypal_config(state.db.as_ref(), &config).await?;
            info!("Updated PayPal provider configuration");

            Ok(HttpResponse::Ok().json(json!({
                "provider": "paypal",
                "enabled": config.enabled,
                "updated_at": config.updated_at,
            })))
        }
        "mollie" => {
            let mut config = match get_mollie_config(state.db.as_ref()).await? {
                Some(c) => c,
                None => {
                    let now = Utc::now();
                    MollieConfig {
                        id: Uuid::new_v4(),
                        enabled: false,
                        secret_key_encrypted: String::new(),
                        notification_url: None,
                        created_at: now,
                        updated_at: now,
                    }
                }
            };

            if let Some(enabled) = req.enabled {
                config.enabled = enabled;
            }
            if let Some(api_key) = &req.api_key {
                let cipher = encrypt_at_rest(api_key.as_bytes(), None).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encryption failed: {}", e))
                })?;
                config.secret_key_encrypted = encode_encrypted_secret(&cipher).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encode failed: {}", e))
                })?;
            }
            // Non-secret, persisted verbatim. There is no webhook secret to
            // rotate here — Mollie does not sign.
            if let Some(notification_url) = &req.notification_url {
                config.notification_url = Some(notification_url.clone());
            }
            config.updated_at = Utc::now();

            if config.enabled {
                if config.secret_key_encrypted.is_empty() {
                    return Ok(refusal(
                        StatusCode::BAD_REQUEST,
                        None,
                        "An API key is required to enable Mollie",
                    ));
                }
                // Mollie is told where to call back on EVERY payment rather
                // than learning it from a dashboard. Enabled without one, it
                // would take money and never report it — so this is refused
                // here rather than discovered after the first sale.
                if config
                    .notification_url
                    .as_deref()
                    .map(|s| s.trim().is_empty())
                    .unwrap_or(true)
                {
                    return Ok(refusal(
                        StatusCode::BAD_REQUEST,
                        None,
                        "A notification_url is required to enable Mollie: \
                                  it is passed on every payment, and without it a \
                                  payment succeeds and no licence is issued",
                    ));
                }
            }

            update_mollie_config(state.db.as_ref(), &config).await?;
            info!("Updated Mollie provider configuration");

            Ok(HttpResponse::Ok().json(json!({
                "provider": "mollie",
                "enabled": config.enabled,
                "notification_url": config.notification_url,
                "updated_at": config.updated_at,
            })))
        }
        "pawapay" => {
            // The shortest arm here, because pawaPay holds the least: one
            // credential. No webhook secret — it signs with its own key and
            // publishes the public half — and no notification URL, which it
            // learns from its dashboard rather than being told per payment.
            let mut config = match get_pawapay_config(state.db.as_ref()).await? {
                Some(c) => c,
                None => {
                    let now = Utc::now();
                    PawaPayConfig {
                        id: Uuid::new_v4(),
                        enabled: false,
                        secret_key_encrypted: String::new(),
                        created_at: now,
                        updated_at: now,
                    }
                }
            };

            if let Some(enabled) = req.enabled {
                config.enabled = enabled;
            }
            if let Some(api_key) = &req.api_key {
                let cipher = encrypt_at_rest(api_key.as_bytes(), None).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encryption failed: {}", e))
                })?;
                config.secret_key_encrypted = encode_encrypted_secret(&cipher).map_err(|e| {
                    sawabona_core::error::Error::InternalError(format!("Encode failed: {}", e))
                })?;
            }
            config.updated_at = Utc::now();

            if config.enabled && config.secret_key_encrypted.is_empty() {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    "An API token is required to enable pawaPay",
                ));
            }

            update_pawapay_config(state.db.as_ref(), &config).await?;
            info!("Updated pawaPay provider configuration");

            Ok(HttpResponse::Ok().json(json!({
                "provider": "pawapay",
                "enabled": config.enabled,
                "updated_at": config.updated_at,
            })))
        }
        _ => Ok(refusal(StatusCode::BAD_REQUEST, None, "Unknown provider")),
    }
}

/// Probe a payment provider's connectivity/credentials (admin).
#[utoipa::path(
    post,
    path = "/api/v1/admin/payments/providers/{provider}/test",
    params(("provider" = String, Path, description = "Payment provider slug")),
    responses(
        (status = 200, description = "Health probe result", body = ProviderStatusResponse),
        (status = 404, description = "Unknown provider"),
        (status = 403, description = "Admin-tier API key required"),
    ),
    tag = "payments-admin",
)]
pub async fn test_provider_health(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
) -> Result<HttpResponse> {
    if crate::middleware::auth::require_operator(&http_req).is_err() {
        return Ok(refusal(
            StatusCode::FORBIDDEN,
            None,
            "Admin-tier API key required",
        ));
    }
    let provider_name = path.into_inner();
    debug!("Testing provider health: {}", provider_name);

    initialize_payments();
    let factory = PaymentProviderFactory::new(state.db.as_ref().clone());

    let provider = match provider_name.to_lowercase().as_str() {
        "stripe" => {
            let config = get_stripe_config(state.db.as_ref()).await?.ok_or_else(|| {
                sawabona_core::error::Error::NotFound("Provider not configured".to_string())
            })?;
            if !config.enabled {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    "Provider is disabled",
                ));
            }
            factory.get_provider(PaymentProvider::Stripe).await?
        }
        "paddle" => {
            let config = get_paddle_config(state.db.as_ref()).await?.ok_or_else(|| {
                sawabona_core::error::Error::NotFound("Provider not configured".to_string())
            })?;
            if !config.enabled {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    "Provider is disabled",
                ));
            }
            factory.get_provider(PaymentProvider::Paddle).await?
        }
        "flutterwave" => {
            let config = get_flutterwave_config(state.db.as_ref())
                .await?
                .ok_or_else(|| {
                    sawabona_core::error::Error::NotFound("Provider not configured".to_string())
                })?;
            if !config.enabled {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    "Provider is disabled",
                ));
            }
            factory.get_provider(PaymentProvider::Flutterwave).await?
        }
        "paypal" => {
            let config = get_paypal_config(state.db.as_ref()).await?.ok_or_else(|| {
                sawabona_core::error::Error::NotFound("Provider not configured".to_string())
            })?;
            if !config.enabled {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    "Provider is disabled",
                ));
            }
            factory.get_provider(PaymentProvider::PayPal).await?
        }
        "mollie" => {
            let config = get_mollie_config(state.db.as_ref()).await?.ok_or_else(|| {
                sawabona_core::error::Error::NotFound("Provider not configured".to_string())
            })?;
            if !config.enabled {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    "Provider is disabled",
                ));
            }
            factory.get_provider(PaymentProvider::Mollie).await?
        }
        "pawapay" => {
            let config = get_pawapay_config(state.db.as_ref())
                .await?
                .ok_or_else(|| {
                    sawabona_core::error::Error::NotFound("Provider not configured".to_string())
                })?;
            if !config.enabled {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    "Provider is disabled",
                ));
            }
            factory.get_provider(PaymentProvider::PawaPay).await?
        }
        _ => {
            return Ok(refusal(StatusCode::BAD_REQUEST, None, "Unknown provider"));
        }
    };

    match provider.get_health().await {
        Ok(health) => {
            info!("Health check for {}: {}", provider_name, health.message);
            Ok(HttpResponse::Ok().json(json!({
                "provider": provider_name,
                "healthy": health.healthy,
                "message": health.message,
                "checked_at": health.checked_at,
            })))
        }
        Err(e) => {
            error!("Health check failed for {}: {}", provider_name, e);
            Ok(refusal_with(
                StatusCode::INTERNAL_SERVER_ERROR,
                None,
                format!("Health check failed: {}", e),
                &[
                    ("provider", json!(provider_name)),
                    ("healthy", json!(false)),
                ],
            ))
        }
    }
}

/// List paid purchases that could not be routed to a tenant (admin).
///
/// These are licenses minted from a payment whose checkout carried no signed
/// tenant reference: refusing them would have lost a purchase the customer
/// already paid for, so they were minted under the default tenant, where the
/// buyer cannot see them. Each entry gives the provider and the purchase
/// handle to match against the PSP dashboard; claiming one is
/// `POST /api/v1/licenses/{id}/transfer` to the right tenant, after which it
/// Page through purchases that were paid for and never delivered.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct RefundQueueQuery {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
}

/// Everything paid for and never delivered.
///
/// **This is a debt list, not a refund.** The engine receives a provider's
/// refund webhooks; it has no outbound call to ask for one. Each row carries
/// what a person needs to issue the refund by hand: which provider and session
/// took the money, how much and in what currency, whose tenant it was, and why
/// it could not be delivered.
///
/// A purchase lands here when it was paid and cannot be fulfilled — an expired
/// checkout paid afterwards, a session that could not be attached, a delivery
/// that failed for a reason no retry will fix. Answering the provider 503
/// forever instead would mean it retries forever and nobody is told.
/// Whose rows this caller may see.
///
/// Admin says what a key may DO; the tenant scope says what it may do it TO.
/// An ISV reselling through this engine holds an admin key bound to its own
/// tenant: without this it reads every other ISV's outstanding debts — what
/// they sold, to whom, for how much — and can mark their debts refunded.
///
/// `None` is the engine operator's own key, which is deliberately bound to no
/// tenant because it answers for all of them.
fn caller_tenant(req: &HttpRequest) -> Option<String> {
    use actix_web::HttpMessage;
    req.extensions()
        .get::<crate::middleware::tenant::RequestTenantScope>()
        .and_then(|s| s.0.clone())
}

#[utoipa::path(
    get,
    path = "/api/v1/admin/refund-queue",
    responses((status = 200, description = "Paid and undelivered purchases")),
    tag = "payments",
)]
pub async fn list_refund_queue(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<RefundQueueQuery>,
) -> Result<HttpResponse> {
    if require_admin(&http_req).is_err() {
        return Ok(refusal(
            StatusCode::FORBIDDEN,
            None,
            "Admin-tier API key required",
        ));
    }
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let offset = query.offset.unwrap_or(0).max(0);

    let rows = sawabona_core::db::repositories::paid_unfulfilled_page(
        state.db.as_ref(),
        limit,
        offset,
        caller_tenant(&http_req).as_deref(),
    )
    .await?;

    let items: Vec<_> = rows
        .iter()
        .map(|i| {
            json!({
                "intent_id": i.id,
                "provider": i.provider,
                "session_id": i.session_id,
                "tenant_id": i.tenant_id,
                "tenant_slug": i.tenant_slug,
                "amount_minor": i.amount_minor,
                "currency": i.currency,
                "seats": i.seats,
                "one_off": i.one_off,
                "billing_interval": i.billing_interval,
                "duration_days": i.duration_days,
                "members": i.members.iter().map(|(p, pl)| json!({
                    "product_id": p, "plan_id": pl
                })).collect::<Vec<_>>(),
                "reason": i.unfulfillable_reason,
                "settled_at": i.settled_at,
            })
        })
        .collect();

    // Payments the engine took and could not attribute to anything it sold —
    // an unknown checkout reference, one belonging to another provider. They
    // have no tenant, because nothing here says whose they are, so only a key
    // that answers for every tenant is shown them.
    let incidents = match caller_tenant(&http_req) {
        Some(_) => vec![],
        None => {
            sawabona_core::db::repositories::open_payment_incidents(
                state.db.as_ref(),
                limit,
                offset,
            )
            .await?
        }
    };

    let unexplained: Vec<_> = incidents
        .iter()
        .map(|i| {
            json!({
                "incident_id": i.id,
                "provider": i.provider,
                // Whose payment account it came from: an ISV's tenant, or the
                // engine owner's own endpoint.
                "provider_account": i.provider_account,
                "event_id": i.event_id,
                // Every event that reported this same payment. One payment is
                // one debt, however many times a provider described it.
                "event_ids": i.event_ids,
                "payment_key": i.payment_key,
                // The provider named no identifier for the money, so this row
                // was merged with nothing. Two rows like it may be one payment
                // or two, and only the provider's dashboard can say.
                "needs_manual_verification": i.needs_manual_verification(),
                "session_reference": i.session_reference,
                "attempted_intent_id": i.attempted_intent_id,
                "reason": i.reason,
                "created_at": i.created_at,
            })
        })
        .collect();

    Ok(HttpResponse::Ok().json(json!({
        "items": items,
        "unexplained_payments": unexplained,
        "limit": limit,
        "offset": offset,
        "note": "The engine cannot issue refunds. Each row is a debt to settle \
                 with the provider by hand.",
    })))
}

/// Close an unexplained payment: a person looked at it and dealt with it.
/// The error envelope, built by hand.
///
/// These two handlers answer `Result<HttpResponse>` rather than returning an
/// `ApiError`, so they cannot lean on `ResponseError` for the shape. They used
/// to write a body of their own — `{"error": <the Display of a Rust error>,
/// "reason": …}` — which is neither the envelope a client parses nor something
/// to show a person. This builds the real one.
fn refusal_envelope(
    status: StatusCode,
    kind: &str,
    message: &str,
    reason: Option<&str>,
) -> HttpResponse {
    HttpResponse::build(status).json(crate::error::ErrorResponse {
        error: kind.to_string(),
        message: message.to_string(),
        status: status.as_u16(),
        reason: reason.map(str::to_string),
        resets_at: None,
    })
}

#[utoipa::path(
    post,
    path = "/api/v1/admin/refund-queue/incidents/{incident_id}/resolved",
    params(("incident_id" = String, Path, description = "The incident that was dealt with")),
    request_body = RefundRecorded,
    responses(
        (status = 200, description = "Incident closed"),
        (status = 400, description = "Not an open incident"),
        (status = 500, description = "The write did not complete; the request was fine and may be retried"),
        (status = 403, description = "Engine-operator key required"),
    ),
    tag = "payments",
)]
pub async fn resolve_payment_incident(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    body: web::Json<RefundRecorded>,
) -> Result<HttpResponse> {
    if crate::middleware::auth::require_operator(&http_req).is_err() {
        return Ok(refusal(
            StatusCode::FORBIDDEN,
            None,
            "Engine-operator API key required",
        ));
    }
    let reference = body.refund_reference.trim();
    if reference.is_empty() {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("refund_reference_missing"),
            "A reference for what was done is required",
        ));
    }
    let incident_id = path.into_inner();
    match sawabona_core::db::repositories::resolve_payment_incident(
        state.db.as_ref(),
        incident_id,
        reference,
    )
    .await
    {
        Ok(()) => {
            info!("Payment incident {} closed with {}", incident_id, reference);
            Ok(HttpResponse::Ok().json(json!({
                "status": "resolved",
                "incident_id": incident_id,
                "reference": reference
            })))
        }
        // `ValidationError` is the repository saying the row was not open:
        // the caller's request, refused on its contents. Anything else is the
        // database not answering, which is not the caller's fault and must not
        // read like it — a 400 told an operator to fix a request that was
        // correct, and the retry they did not make was the right move.
        Err(sawabona_core::error::Error::ValidationError(message)) => Ok(refusal_envelope(
            StatusCode::BAD_REQUEST,
            "bad_request",
            &message,
            Some("not_an_open_incident"),
        )),
        Err(e) => {
            tracing::error!(
                incident_id = %incident_id,
                error = %e,
                "closing a payment incident failed in storage"
            );
            Ok(refusal_envelope(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_server_error",
                "the incident could not be closed; the engine's storage did not complete the write",
                None,
            ))
        }
    }
}

/// What the person who refunded is telling the engine.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct RefundRecorded {
    /// The provider's own reference for the refund (`re_…` at Stripe, the
    /// adjustment id at Paddle). Required, because "it was refunded" with
    /// nothing to check against is a claim, not a record.
    pub refund_reference: String,
}

/// Record that an outstanding debt has been refunded.
///
/// The engine never moves money. A person refunds at the provider, then says so
/// here with the provider's reference; the row leaves the queue and keeps its
/// history. Recording the same refund twice is refused — a second reference on
/// one debt means one of the two is wrong, and overwriting hides which.
#[utoipa::path(
    post,
    path = "/api/v1/admin/refund-queue/{intent_id}/refunded",
    params(("intent_id" = String, Path, description = "The intent that was refunded")),
    request_body = RefundRecorded,
    responses(
        (status = 200, description = "Refund recorded"),
        (status = 400, description = "Not an outstanding debt"),
        (status = 500, description = "The write did not complete; the request was fine and may be retried"),
        (status = 403, description = "Admin-tier API key required"),
    ),
    tag = "payments",
)]
pub async fn record_refund_completed(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    body: web::Json<RefundRecorded>,
) -> Result<HttpResponse> {
    if require_admin(&http_req).is_err() {
        return Ok(refusal(
            StatusCode::FORBIDDEN,
            None,
            "Admin-tier API key required",
        ));
    }
    let reference = body.refund_reference.trim();
    if reference.is_empty() {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("refund_reference_missing"),
            "A refund reference from the provider is required",
        ));
    }
    let intent_id = path.into_inner();
    match sawabona_core::db::repositories::record_refund(
        state.db.as_ref(),
        intent_id,
        reference,
        caller_tenant(&http_req).as_deref(),
    )
    .await
    {
        Ok(()) => {
            info!("Refund {} recorded against intent {}", reference, intent_id);
            Ok(HttpResponse::Ok().json(json!({
                "status": "refunded",
                "intent_id": intent_id,
                "refund_reference": reference
            })))
        }
        Err(sawabona_core::error::Error::ValidationError(message)) => Ok(refusal_envelope(
            StatusCode::BAD_REQUEST,
            "bad_request",
            &message,
            Some("not_an_outstanding_debt"),
        )),
        Err(e) => {
            tracing::error!(
                intent_id = %intent_id,
                error = %e,
                "recording a refund failed in storage"
            );
            Ok(refusal_envelope(
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_server_error",
                "the refund could not be recorded; the engine's storage did not complete the write",
                None,
            ))
        }
    }
}

/// leaves this list on its own.
#[utoipa::path(
    get,
    path = "/api/v1/admin/unattributed-licenses",
    params(
        ("limit" = Option<i64>, Query, description = "Max rows to return (default 100, max 1000)"),
    ),
    responses(
        (status = 200, description = "Purchases awaiting attribution, newest first"),
        (status = 403, description = "Admin-tier API key required"),
    ),
    tag = "payments-admin",
)]
pub async fn list_unattributed(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<UnattributedQuery>,
) -> Result<HttpResponse> {
    if crate::middleware::auth::require_operator(&http_req).is_err() {
        return Ok(refusal(
            StatusCode::FORBIDDEN,
            None,
            "Admin-tier API key required",
        ));
    }
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let rows = list_unattributed_licenses(
        state.db.as_ref(),
        &state.config().tenancy.default_tenant,
        limit,
    )
    .await?;
    Ok(HttpResponse::Ok().json(json!({
        "items": rows,
        "count": rows.len(),
    })))
}

/// `GET /api/v1/admin/unresolved-payments`
///
/// **Paid, and the engine does not know what for.** A payment whose price
/// reference cannot be resolved is answered 503 so the provider retries — but
/// a retry only helps if somebody fixes the mapping in the meantime, and until
/// this existed nobody was told there was anything to fix.
#[utoipa::path(
    get,
    path = "/api/v1/admin/unresolved-payments",
    params(
        ("limit" = Option<i64>, Query, description = "Max rows to return (default 100, max 1000)"),
    ),
    responses(
        (status = 200, description = "Payments the engine could not resolve, oldest first"),
        (status = 403, description = "Admin-tier API key required"),
    ),
    tag = "payments-admin",
)]
pub async fn list_unresolved(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<UnattributedQuery>,
) -> Result<HttpResponse> {
    if crate::middleware::auth::require_operator(&http_req).is_err() {
        return Ok(refusal(
            StatusCode::FORBIDDEN,
            None,
            "Admin-tier API key required",
        ));
    }
    let limit = query.limit.unwrap_or(100).clamp(1, 1000);
    let rows =
        sawabona_core::db::repositories::list_unresolved_payments(state.db.as_ref(), limit).await?;
    Ok(HttpResponse::Ok().json(json!({
        "items": rows,
        "count": rows.len(),
    })))
}

/// Query string for [`list_unattributed`].
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct UnattributedQuery {
    pub limit: Option<i64>,
}

// ── An ISV's own payment account ────────────────────────────────────────────

// The events a fulfilment intake must receive, listed rather than "all": an
// endpoint subscribed to everything delivers hundreds of events nobody reads,
// and the two that matter get lost in a delivery log full of noise.
//
// This documented a constant that no longer exists, so it documented the next
// item instead. The events an ISV's account is subscribed to now come from
// `webhooks::fulfilment_events`, in that provider's OWN vocabulary. This
// constant was Stripe's four names handed to all five providers, which is why
// a Paddle account could never be registered.

/// Give an ISV their own Stripe credentials, so their customers pay THEM.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct TenantProviderConfigRequest {
    /// The ISV's secret key. Encrypted before it is stored and never returned.
    pub api_key: String,
    /// Only when the ISV registered the endpoint themselves. Normally omitted:
    /// the engine registers it on their account and keeps the secret the
    /// provider returns, so there is no URL for anyone to get wrong.
    pub webhook_secret: Option<String>,
    /// Public base of this engine, e.g. `https://api.sawabona.dev`. Used to
    /// build the intake URL registered on the ISV's account; defaults to
    /// `SAWABONA_PUBLIC_URL`.
    pub public_url: Option<String>,
    /// Where the provider should call back, for the ones that are TOLD it on
    /// every payment rather than learning it from their own dashboard. Ignored
    /// by the others. Left out, the engine's own intake URL is used.
    #[serde(default)]
    pub notification_url: Option<String>,
    /// pawaPay only: the callback URL the operator set in the provider's
    /// dashboard — it must be the `webhook_url` this call answers. Its callback
    /// and its signing are configured by hand and cannot be read back, so the
    /// account stays disabled until this is confirmed, together with
    /// `signed_callbacks_enabled`. Stored, so later saves need not repeat it.
    #[serde(default)]
    pub callback_confirmed_url: Option<String>,
    /// pawaPay only: the operator confirms signed callbacks are switched on.
    /// Required with `callback_confirmed_url`.
    #[serde(default)]
    pub signed_callbacks_enabled: Option<bool>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

/// Refuse a tenant-bound key acting on somebody else's tenant.
///
/// **`require_admin` alone was not enough here.** It answers "is this an
/// admin-tier key", and the tenant comes from the PATH — so the anti-spoofing in
/// the tenant middleware, which compares the key against `X-Tenant-Id`, never
/// saw it. An admin key bound to one ISV could write another ISV's payment
/// credentials, which is their whole account.
///
/// An UNBOUND key still reaches every tenant: that is the engine owner's master
/// key and the trusted gateway, which legitimately act for everyone. What
/// changes is that a key issued to an ISV can be bound to them and safely handed
/// over — which is what makes self-service possible at all.
pub(crate) fn require_own_tenant(
    req: &HttpRequest,
    tenant: &str,
) -> std::result::Result<(), ApiError> {
    use actix_web::HttpMessage;
    let bound = req
        .extensions()
        .get::<crate::middleware::tenant::RequestTenantScope>()
        .and_then(|s| s.0.clone());
    match bound {
        Some(scope) if scope != tenant => Err(ApiError::Forbidden(format!(
            "this API key is bound to tenant {scope:?} and cannot act for {tenant:?}"
        ))),
        _ => Ok(()),
    }
}

/// `PUT /api/v1/admin/payments/tenants/{tenant}/stripe`
///
/// **What this changes.** Without it every purchase made through this engine
/// settles into one account — ours. That is right while we are the only vendor
/// and wrong the moment an ISV protects their own application: their customers'
/// money would arrive with us. With their own credentials stored, the checkout,
/// the billing portal and the webhook intake for THEIR products all run on
/// THEIR account, and no funds ever pass through us.
///
/// Which is also why this needs none of Stripe Connect's onboarding: each ISV
/// brings an account they already have, and we take no cut of their sales. The
/// platform subscription they owe us is billed separately — that is what the
/// kill-switch on `products.is_active` already enforces.
#[utoipa::path(
    put,
    path = "/api/v1/admin/payments/tenants/{tenant}/{provider}",
    request_body = TenantProviderConfigRequest,
    responses(
        (status = 200, description = "Stored"),
        (status = 400, description = "Empty tenant or key"),
        (status = 403, description = "Admin key required"),
    ),
    tag = "payments",
)]
pub async fn set_tenant_provider_config(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<(String, String)>,
    req: web::Json<TenantProviderConfigRequest>,
) -> std::result::Result<HttpResponse, ApiError> {
    let (tenant, provider_slug) = path.into_inner();
    crate::middleware::require_tenant_admin(&http_req, &tenant)?;
    require_own_tenant(&http_req, &tenant)?;
    let provider: PaymentProvider = provider_slug
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("unknown provider {provider_slug:?}")))?;
    // ── The owner is the NULL row, and only the NULL row ─────────────────
    //
    // A per-tenant configuration is looked up by `tenant_id = $1` and falls
    // back to `tenant_id IS NULL`, which is where the engine owner's own
    // credentials live — the column was added later and NULL is the row every
    // deployment already had. Nothing stopped a second row from being written
    // under the default tenant's own name, and the lookup prefers the explicit
    // one: the same party would then have two sets of credentials, and which
    // card gets charged would depend on which row somebody edited last.
    //
    // So the owner's identity is refused here. Their credentials are changed
    // through the provider endpoint, which writes the NULL row.
    if tenant.trim() == state.config().tenancy.default_tenant {
        return Err(ApiError::BadRequest(format!(
            "{tenant:?} is this engine's own tenant, whose credentials are the \
             NULL row. Writing them here would leave two configurations for one \
             party and the lookup would silently prefer this one. Use PUT \
             /api/v1/admin/payments/providers/{provider_slug} instead."
        )));
    }
    if tenant.trim().is_empty() || req.api_key.trim().is_empty() {
        return Err(ApiError::BadRequest(
            "tenant and api_key must not be empty".to_string(),
        ));
    }

    // ── Prove the key works, before anything is stored ──────────────────
    //
    // A key that is wrong, revoked or from the wrong mode is a thing an
    // operator can fix in the minute they paste it, and cannot fix at all once
    // a customer is standing at a checkout that will not open.
    initialize_payments();

    // Our intake on THEIR account, computed FIRST because a provider that is
    // told its callback per payment needs it to exist before it can be probed
    // — Mollie's checkout refuses without one, so probing with an empty
    // configuration would report a broken key that is perfectly fine.
    // **The engine's own address, not a console's.** This fell back to
    // `https://admin.sawabona.dev`, which is the OPERATOR console's nginx
    // reverse-proxying to us. Two things were wrong with that and only one was
    // cosmetic: a vendor pasted our administration host into their own payment
    // dashboard, and a UI container sat in the money path for every vendor at
    // once — if it was redeploying, nobody's payments were confirmed.
    let base = req
        .public_url
        .clone()
        .or_else(|| sawabona_core::secret_env::var("SAWABONA_PUBLIC_URL").ok())
        .unwrap_or_else(|| "https://api.sawabona.dev".to_string());
    let intake = format!(
        "{}/api/v1/webhooks/{}/t/{}",
        base.trim_end_matches('/'),
        provider,
        tenant
    );
    // The ISV should not have to know our URL scheme. Supplied, theirs wins —
    // a deployment behind its own domain has a reason to differ.
    let callback = req
        .notification_url
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| intake.clone());

    // ── A confirmation is of THIS callback, with signing on ──────────────
    //
    // Checked before anything is probed or registered: a confirmation of
    // another address, or of unsigned callbacks, is a mistake to fix now.
    use sawabona_core::services::payments::CallbackReadiness;
    let confirming = req
        .callback_confirmed_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(confirmed) = confirming {
        if provider.callback_readiness() != CallbackReadiness::OperatorConfirmed {
            return Err(ApiError::BadRequest(format!(
                "{provider} does not take a callback confirmation; its callbacks are \
                 checked by the engine"
            )));
        }
        if confirmed != callback {
            return Err(ApiError::BadRequest(format!(
                "The confirmed callback {confirmed:?} is not this account's webhook_url \
                 {callback:?}. Set {callback:?} in the {provider} dashboard and confirm \
                 that address."
            )));
        }
        if req.signed_callbacks_enabled != Some(true) {
            return Err(ApiError::BadRequest(format!(
                "Confirm signed callbacks are switched on in the {provider} dashboard \
                 (signed_callbacks_enabled: true): an unsigned callback cannot be verified \
                 and mints nothing."
            )));
        }
    }

    // Built from the key in hand rather than from the database: the point is to
    // test THIS key before anything is written, and a provider loaded from the
    // database would test the one already stored.
    let probe: Box<dyn sawabona_core::services::PaymentProviderTrait> = {
        let cfg = sawabona_core::services::ProviderConfig {
            enabled: true,
            api_key: req.api_key.clone(),
            webhook_secret: None,
            // Only used to decide a base URL for providers that key one off
            // it; each provider reads the mode from the key itself in
            // `is_test_mode`, which is the source that cannot be misconfigured.
            test_mode: req.api_key.starts_with("sk_test"),
            notification_url: Some(callback.clone()),
            // The same provider address every other call uses. Left out, the
            // probe and the endpoint registration went to the provider's public
            // host even where `SAWABONA_PAYMENT__<PROVIDER>__BASE_URL` points
            // elsewhere — a sandbox, a proxy, or a test double.
            base_url: sawabona_core::services::payments::factory::PaymentProviderFactory::base_url_override(provider),
            ..Default::default()
        };
        match get_provider_registry().get_factory(provider) {
            Some(f) => f.create(cfg),
            None => {
                return Err(ApiError::BadRequest(format!(
                    "{provider} is not compiled into this engine. Add it to the \
                     cargo features and to SAWABONA_PAYMENT_PROVIDERS."
                )))
            }
        }
    };
    // Only where the probe means something. `verify_credentials` defaults to an
    // ERROR rather than `Ok` — deliberately, so nothing reads "no complaint" as
    // "checked" — which made this reject every key from a provider that has not
    // implemented it. Ask first, and store unproven rather than refuse a key
    // that is probably fine.
    let key_proven = if probe.can_verify_credentials() {
        if let Err(e) = probe.verify_credentials().await {
            return Err(ApiError::BadRequest(format!("{e}")));
        }
        true
    } else {
        warn!(
            "{} cannot prove a key before it is stored; tenant {}'s credentials are \
             taken on trust and will fail at the first checkout if they are wrong",
            provider, tenant
        );
        false
    };

    // ── One setup at a time per tenant and provider ─────────────────────
    //
    // Two saves running together could each create an endpoint, or one could
    // remove the endpoint the other had just created and stored. The lock is
    // held on its own transaction until this handler returns; dropping it
    // releases it, on every path.
    let mut setup_lock = state.db().begin().await.map_err(|e| {
        ApiError::ServiceUnavailable(format!(
            "Could not start the payment setup ({e}); nothing was changed. Retry."
        ))
    })?;
    sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
        .bind(format!("provider-setup:{provider}:{tenant}"))
        .execute(&mut *setup_lock)
        .await
        .map_err(|e| {
            ApiError::ServiceUnavailable(format!(
                "Could not start the payment setup ({e}); nothing was changed. Retry."
            ))
        })?;

    // Whether a signature could be checked at all after this save, worked out
    // BEFORE the endpoint is touched: either the ISV typed a secret, or we
    // already hold one for this tenant. A match guard cannot await, and this
    // has to be known inside one.
    //
    // **A failed read stops here.** It was `unwrap_or_default()`, so a database
    // error read as "no secret stored": a WORKING account's endpoint was then
    // deleted and recreated, and if the save below failed too — likely, with
    // the database down — the new secret was lost and the stored one belonged
    // to a deleted endpoint. Every payment after that failed its signature.
    let stored = sawabona_core::db::repositories::list_tenant_provider_configs(state.db(), &tenant)
        .await
        .map_err(|e| {
            ApiError::ServiceUnavailable(format!(
                "Could not read the stored payment configuration ({e}); nothing was \
                 changed on the {provider} account. Retry."
            ))
        })?;
    let secret_stored = stored
        .iter()
        .any(|row| row.provider == provider.to_string() && row.has_webhook_secret);
    let stored_confirmation = sawabona_core::db::repositories::stored_callback_confirmation(
        state.db(),
        provider,
        &tenant,
    )
    .await
    .map_err(|e| {
        ApiError::ServiceUnavailable(format!(
            "Could not read the stored payment configuration ({e}); nothing was \
             changed on the {provider} account. Retry."
        ))
    })?;
    let secret_in_hand = req
        .webhook_secret
        .as_deref()
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false)
        || secret_stored;

    // ── Register our intake on THEIR account ────────────────────────────
    //
    // So nobody has to be told to. Pointing their provider at the shared URL
    // fails silently — customer pays them, we check the signature against the
    // engine owner's secret, reject it, mint no licence.
    use sawabona_core::services::WebhookEndpointState;
    let (discovered, registered) = match probe
        // Defaulted on the trait: a provider that cannot register an endpoint
        // for us answers "not supported", and the response then tells the ISV
        // to add `webhook_url` themselves. That is one human step, said at the
        // moment they can act on it — not a silent gap.
        .ensure_webhook_endpoint(
            &intake,
            crate::handlers::webhooks::fulfilment_events(provider),
        )
        .await
    {
        // Created just now — keep the secret, it is readable only here.
        Ok(WebhookEndpointState::Created(secret)) => (Some(secret), true),
        // Already there. Registered, nothing to store, and NOT the same as a
        // failure — reporting it as one sent an ISV to create a duplicate that
        // would deliver every event twice.
        //
        // **Unless we hold no secret for it.** A provider reveals a signing
        // secret once, at creation. So an endpoint that already exists while
        // our side has nothing stored is a dead intake: every delivery fails
        // its signature check, for good, and the setup reports success. It is
        // reached the ordinary way — set a provider up, remove it, set it up
        // again — because removing used to leave the endpoint behind.
        //
        // The only way back to a usable secret is a new endpoint, so the stale
        // one is taken off their account and a fresh one created. Not done
        // when a secret is already in hand: replacing a working endpoint would
        // drop deliveries in flight for no reason.
        // Only for a provider that signs with a secret: Mollie's endpoint is its
        // per-payment callback and has none to lose, so replacing it can only fail.
        Ok(WebhookEndpointState::AlreadyPresent)
            if !secret_in_hand && provider.stores_webhook_secret() =>
        {
            warn!(
                "Tenant {}'s {} intake exists with no signing secret on our side — \
                  replacing it, because a provider only reveals one at creation",
                tenant, provider
            );
            match probe.remove_webhook_endpoint(&intake).await {
                Ok(_) => match probe
                    .ensure_webhook_endpoint(
                        &intake,
                        crate::handlers::webhooks::fulfilment_events(provider),
                    )
                    .await
                {
                    Ok(WebhookEndpointState::Created(secret)) => (Some(secret), true),
                    // Still no secret after a replacement: storing the
                    // credentials would promise a fulfilment that cannot
                    // happen. Refusing is the honest answer, and it says what
                    // to do.
                    other => {
                        return Err(ApiError::BadRequest(format!(
                            "Your {provider} account already has an endpoint at \
                              {intake} whose signing secret we do not hold, and it \
                              could not be replaced ({other:?}). Delete it in your \
                              {provider} dashboard and save again — until then no \
                              payment can be confirmed."
                        )))
                    }
                },
                Err(e) => {
                    return Err(ApiError::BadRequest(format!(
                        "Your {provider} account already has an endpoint at {intake} \
                          whose signing secret we do not hold, and it could not be \
                          removed ({e}). Delete it in your {provider} dashboard and \
                          save again — until then no payment can be confirmed."
                    )))
                }
            }
        }
        Ok(WebhookEndpointState::AlreadyPresent) => (None, true),
        Err(e) => {
            // Not fatal: an ISV whose key cannot create endpoints (a restricted
            // key) can still register it by hand. Say exactly what to register,
            // because that is the moment they can act on it.
            warn!(
                "Could not register the intake endpoint on tenant {}'s account: {} \
                 — they must add {} themselves{}",
                tenant,
                e,
                callback,
                probe
                    .webhook_setup_url()
                    .map(|u| format!(" at {u}"))
                    .unwrap_or_default()
            );
            (None, false)
        }
    };

    // Encrypted here, exactly as the owner path does it: the repository never
    // sees a plaintext key and cannot leak one into a log or an error.
    let encrypted = encode_encrypted_secret(
        &encrypt_at_rest(req.api_key.as_bytes(), None)
            .map_err(|e| ApiError::InternalServerError(format!("encrypt: {e}")))?,
    )
    .map_err(|e| ApiError::InternalServerError(format!("encode: {e}")))?;

    // What we just created wins over what was supplied: a secret typed by hand
    // beside an endpoint we registered ourselves belongs to a different
    // endpoint, and would fail every signature.
    let supplied = discovered.as_deref().or(req.webhook_secret.as_deref());
    let webhook = match supplied.filter(|s| !s.trim().is_empty()) {
        Some(raw) => Some(
            encode_encrypted_secret(
                &encrypt_at_rest(raw.as_bytes(), None)
                    .map_err(|e| ApiError::InternalServerError(format!("encrypt: {e}")))?,
            )
            .map_err(|e| ApiError::InternalServerError(format!("encode: {e}")))?,
        ),
        None => None,
    };

    // ── Enabled means verifiable, and nothing else does ──────────────────
    //
    // A configuration with no signing secret cannot verify a single
    // notification, so every payment it collects is confirmed by nothing and
    // mints no licence: the money arrives and the customer waits. That is the
    // worst failure this engine has, and it used to be reachable by a warning
    // in a log — the endpoint registration failed, the row was written
    // `enabled = true` anyway, and the gap was invisible until a real customer
    // paid. One such row was found on 2026-09-04: an ISV's Flutterwave
    // credentials, enabled, with no secret, sitting there since 20 August.
    //
    // So the row is stored disabled instead, with the reason in the response.
    // The ISV can still register the endpoint by hand — a restricted key that
    // cannot create one is a legitimate case — and enabling it is the same
    // call again once the secret is in hand. What is no longer possible is
    // collecting money through a door that cannot answer.
    // A secret already stored counts: the save below keeps it. Counting only
    // the one in this request disabled every working account that was saved
    // again — a rotated key, a flipped flag — because its endpoint already
    // existed and returned no new secret.
    //
    // **Mollie and pawaPay hold no shared secret** — Mollie is verified by
    // reading the payment back over this key, pawaPay by its own published
    // signing key — so "a secret is stored" can never be true for them, and
    // they were stored disabled on every save. For them verifiable means the
    // key was proven, and, where the provider is told its callback per payment,
    // that callback is this engine's intake.
    //
    // pawaPay is neither: its callback URL and signed callbacks are set in its
    // dashboard and cannot be read back, so it is ready only once an operator
    // has confirmed both for THIS callback URL — now, or on an earlier save.
    let callback_confirmed =
        confirming.or(stored_confirmation.as_deref().map(str::trim)) == Some(callback.as_str());
    let verifiable = match provider.callback_readiness() {
        CallbackReadiness::StoredSigningSecret => webhook.is_some() || secret_stored,
        CallbackReadiness::ToldPerPayment => key_proven && registered,
        CallbackReadiness::OperatorConfirmed => key_proven && callback_confirmed,
    };
    let enabled = req.enabled && verifiable;

    // An endpoint created by THIS call, whose secret exists nowhere but here.
    let created_now = discovered.is_some();
    if let Err(e) = sawabona_core::db::repositories::upsert_tenant_provider_config_confirmed(
        state.db(),
        provider,
        &tenant,
        enabled,
        &encrypted,
        webhook.as_deref(),
        Some(callback.as_str()),
        confirming,
    )
    .await
    {
        // **Compensation.** The provider shows a signing secret once, at
        // creation. An endpoint created above whose secret could not be stored
        // is a dead intake, so it is removed now and the next attempt creates
        // a fresh one. If the removal fails too, the next attempt still
        // recovers: it finds an endpoint with no stored secret and replaces it.
        // An endpoint that already existed is left alone — a working account
        // keeps its endpoint and its stored secret.
        if created_now {
            match probe.remove_webhook_endpoint(&intake).await {
                Ok(_) => warn!(
                    "Tenant {}'s {} setup could not be saved ({}); the endpoint created \
                     for it was removed so a retry starts clean",
                    tenant, provider, e
                ),
                Err(remove_err) => warn!(
                    "Tenant {}'s {} setup could not be saved ({}) and the endpoint created \
                     for it could not be removed ({}); a retry replaces it",
                    tenant, provider, e, remove_err
                ),
            }
        }
        return Err(ApiError::ServiceUnavailable(format!(
            "The {provider} credentials could not be saved ({e}). Retry: nothing \
             half-configured was kept."
        )));
    }
    if req.enabled && !verifiable {
        warn!(
            "Tenant {}'s {} credentials are stored DISABLED: no signing secret, \
              so no notification of theirs could be verified and no licence \
              minted. Register {} on their account, then repeat this call.",
            tenant, provider, callback
        );
    }

    let _ = setup_lock.rollback().await;
    info!(
        "Stored {} credentials for tenant {} (intake {})",
        provider, tenant, intake
    );
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "tenant": tenant,
        "provider": provider.to_string(),
        "enabled": enabled,
        // Set when `enabled` was asked for and refused. A configuration with no
        // signing secret verifies nothing, so leaving it on would collect money
        // it could never confirm.
        "disabled_reason": (!enabled && req.enabled).then_some(match provider.callback_readiness() {
            CallbackReadiness::StoredSigningSecret => {
                "no signing secret: register webhook_url on the account, then repeat this call"
            }
            CallbackReadiness::ToldPerPayment => {
                "the key could not be proven, or the callback is not this engine's intake"
            }
            CallbackReadiness::OperatorConfirmed => {
                "set webhook_url as the callback and switch on signed callbacks at \
                 webhook_setup_url, then repeat this call with callback_confirmed_url and \
                 signed_callbacks_enabled"
            }
        }),
        // true while an operator still has to confirm, in the provider's
        // dashboard, that callbacks go to webhook_url and are signed.
        "callback_confirmation_required": provider.callback_readiness()
            == CallbackReadiness::OperatorConfirmed
            && !callback_confirmed,
        "webhook_url": callback,
        // false means the ISV has to register `webhook_url` themselves — the
        // one case where the runbook still applies, and the response says so
        // rather than leaving it to be discovered.
        // true means nothing is left to do — created now, or already there.
        // false means the ISV must add `webhook_url` on their account, and is
        // the only case where a human step survives.
        "webhook_registered": registered,
        // false means the key was stored WITHOUT being checked — this provider
        // offers no way to prove one. It will fail at the first checkout if it
        // is wrong, so say so now rather than let that be the discovery.
        "key_verified": key_proven,
        // Where to paste `webhook_url` by hand, for the providers that keep
        // registration in their dashboard and offer no API for it. Absent means
        // there is nothing left to do. "Not supported" is not an instruction —
        // this is the moment the ISV can act on it.
        "webhook_setup_url": probe.webhook_setup_url(),
    })))
}

/// `DELETE /api/v1/admin/payments/tenants/{tenant}/stripe`
///
/// Their products settle into the engine owner's account again — the only other
/// account there is. An offboarding step, not a cleanup.
#[utoipa::path(
    delete,
    path = "/api/v1/admin/payments/tenants/{tenant}/{provider}",
    responses(
        (status = 200, description = "Removed (or was already absent)"),
        (status = 403, description = "Admin key required"),
    ),
    tag = "payments",
)]
pub async fn clear_tenant_provider_config(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<(String, String)>,
) -> std::result::Result<HttpResponse, ApiError> {
    let (tenant, provider_slug) = path.into_inner();
    crate::middleware::require_tenant_admin(&http_req, &tenant)?;
    require_own_tenant(&http_req, &tenant)?;
    let provider: PaymentProvider = provider_slug
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("unknown provider {provider_slug:?}")))?;
    // Take our intake off their account FIRST, while their credentials are
    // still readable — after the row is gone there is nothing left to
    // authenticate the removal with.
    //
    // An endpoint that outlives its credentials retries a delivery nobody can
    // verify for days, fills their dashboard with failures, and makes the NEXT
    // setup permanently broken: providers reveal a signing secret only at
    // creation, so a second setup that reuses the endpoint stores none and
    // every payment then fails its signature check.
    //
    // Not fatal, and it does not hold up the removal. An ISV asking to
    // disconnect gets disconnected; a provider we could not reach leaves an
    // endpoint the next setup now replaces on its own.
    initialize_payments();
    let base = sawabona_core::secret_env::var("SAWABONA_PUBLIC_URL")
        .unwrap_or_else(|_| "https://api.sawabona.dev".to_string());
    let intake = format!(
        "{}/api/v1/webhooks/{}/t/{}",
        base.trim_end_matches('/'),
        provider,
        tenant
    );
    // Maintenance: the tenant's own account, enabled or not — a disabled
    // account's endpoint is exactly the one worth removing.
    let endpoint_removed = match PaymentProviderFactory::new(state.db.as_ref().clone())
        .get_provider_for_maintenance(provider, Some(&tenant))
        .await
    {
        Ok(instance) => match instance.remove_webhook_endpoint(&intake).await {
            Ok(removed) => removed,
            Err(e) => {
                warn!(
                    "Cleared {} for tenant {} but could not take {} off their \
                      account: {} — it will keep retrying until they delete it",
                    provider, tenant, intake, e
                );
                false
            }
        },
        Err(e) => {
            warn!(
                "Cleared {} for tenant {} but could not reach their account to \
                  remove {}: {}",
                provider, tenant, intake, e
            );
            false
        }
    };

    let removed = sawabona_core::db::repositories::delete_tenant_provider_config(
        state.db(),
        provider,
        &tenant,
    )
    .await?;
    info!(
        "Cleared {} credentials for tenant {} ({}), intake removed: {}",
        provider, tenant, removed, endpoint_removed
    );
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "tenant": tenant,
        "provider": provider.to_string(),
        "removed": removed,
        // False means our URL is still registered on their account. Said out
        // loud: it is the difference between "disconnected" and "disconnected
        // and still being called".
        "endpoint_removed": endpoint_removed,
    })))
}

/// One provider an ISV may choose, described before anything is configured.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SelectableProvider {
    pub provider: String,
    /// Whether this one must be TOLD its callback address. The console needs
    /// the answer while drawing an empty form, so it cannot come from a
    /// configured instance.
    pub needs_notification_url: bool,
}

/// `GET /api/v1/payment-providers` — the choice, for a caller who owns none.
///
/// **The list an ISV console could not obtain.** Which providers exist was only
/// answerable through `/admin/payments/providers`, which reports the ENGINE
/// OWNER's own configuration and is therefore closed to an ISV. So a console
/// that let an ISV set up their own account had no way to draw the menu, and
/// the alternative — a list typed into the console — goes stale the day a sixth
/// provider is added, in a repository nobody edits for that reason.
///
/// Registered, not merely spelled: `PaymentProvider::ALL` names what the engine
/// knows how to write down, while registration takes a cargo feature and a
/// runtime allow-list. Offering a provider this deployment cannot run would
/// send an ISV to paste credentials that can never work.
///
/// Nothing here is specific to a tenant and nothing is secret, so there is no
/// `require_admin`: it is the same public shape as `/payment-capabilities`.
#[utoipa::path(
    get,
    path = "/api/v1/payment-providers",
    responses((status = 200, description = "Providers this engine can run")),
    tag = "payments",
)]
pub async fn list_selectable_providers() -> std::result::Result<HttpResponse, ApiError> {
    initialize_payments();
    let registry = get_provider_registry();
    let providers: Vec<SelectableProvider> = PaymentProvider::ALL
        .iter()
        .filter(|provider| registry.is_registered(**provider))
        .map(|provider| SelectableProvider {
            provider: provider.to_string(),
            needs_notification_url: provider.needs_notification_url(),
        })
        .collect();
    Ok(HttpResponse::Ok().json(json!({ "providers": providers })))
}

/// `GET /api/v1/admin/payments/tenants/{tenant}` — which providers are set up.
///
/// **The read that was missing.** An ISV console could store a provider and
/// forget one, and had no way to show which were in use; nothing could count
/// them either, so no plan limit could be applied to something nobody could
/// measure. Secrets are not returned, encrypted or otherwise: the question is
/// what is configured, and a caller allowed to ask that is not a caller allowed
/// to read a key.
#[utoipa::path(
    get,
    path = "/api/v1/admin/payments/tenants/{tenant}",
    params(("tenant" = String, Path, description = "Tenant whose provider configuration to read")),
    responses(
        (status = 200, description = "This tenant's provider configuration"),
        (status = 403, description = "Admin-tier API key required"),
    ),
    tag = "payments-admin",
)]
pub async fn list_tenant_provider_configs(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
) -> std::result::Result<HttpResponse, ApiError> {
    let tenant = path.into_inner();
    crate::middleware::require_tenant_admin(&http_req, &tenant)?;
    require_own_tenant(&http_req, &tenant)?;
    let providers =
        sawabona_core::db::repositories::list_tenant_provider_configs(state.db(), &tenant).await?;
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "tenant": tenant,
        "providers": providers,
    })))
}

/// `GET /api/v1/admin/payments/tenants/{tenant}/{provider}` — one provider, redacted.
///
/// The read the ISV console's edit form needs. It could store a provider and
/// list which were set up, but not read one back, so opening the form for a
/// stored account had nothing to fill it from — and a form saved half-empty
/// clears a callback URL. Answers which provider, whether it is on, whether a
/// key and a signing secret are stored, and the provider's public fields. No
/// secret is returned, encrypted or otherwise.
///
/// Admin-only, like every tenant route (see `require_tenant_admin`): a product
/// key does not read it, even redacted. A caller restricted to another tenant
/// is refused. 404 when the tenant has no
/// configuration for that provider — never the engine owner's own.
#[utoipa::path(
    get,
    path = "/api/v1/admin/payments/tenants/{tenant}/{provider}",
    params(
        ("tenant" = String, Path, description = "Tenant whose configuration to read"),
        ("provider" = String, Path, description = "Payment provider slug"),
    ),
    responses(
        (status = 200, description = "This tenant's configuration for the provider, secrets reduced to whether they are set"),
        (status = 400, description = "Unknown provider"),
        (status = 403, description = "Admin-tier API key required, and a key restricted to another tenant is refused"),
        (status = 404, description = "This tenant has not configured the provider"),
    ),
    tag = "payments-admin",
)]
pub async fn get_tenant_provider_config(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<(String, String)>,
) -> std::result::Result<HttpResponse, ApiError> {
    let (tenant, provider_slug) = path.into_inner();
    crate::middleware::require_tenant_admin(&http_req, &tenant)?;
    require_own_tenant(&http_req, &tenant)?;
    let provider: PaymentProvider = provider_slug
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("unknown provider {provider_slug:?}")))?;
    match sawabona_core::db::repositories::get_tenant_provider_view(state.db(), provider, &tenant)
        .await?
    {
        Some(view) => Ok(HttpResponse::Ok().json(serde_json::json!({
            "tenant": tenant,
            "provider": view.provider,
            "enabled": view.enabled,
            "has_secret_key": view.has_secret_key,
            "webhook_configured": view.webhook_configured,
            "notification_url": view.notification_url,
            "callback_confirmed_url": view.callback_confirmed_url,
            "created_at": view.created_at,
            "updated_at": view.updated_at,
        }))),
        None => Err(ApiError::NotFound(format!(
            "Tenant {tenant} has not configured {provider}"
        ))),
    }
}

// ── Whose name is on what an ISV's customers see ────────────────────────────

/// `GET /api/v1/admin/branding/tenants/{tenant}` — this ISV's own identity.
///
/// An empty answer is the normal state and means "the engine's defaults", not
/// "not found": a caller made to tell those apart gets it wrong on the path
/// that mints a key.
#[utoipa::path(
    get,
    path = "/api/v1/admin/branding/tenants/{tenant}",
    params(("tenant" = String, Path, description = "Tenant whose branding to read")),
    responses(
        (status = 200, description = "This ISV's branding; an empty answer means the engine's defaults, NOT not-found"),
        (status = 403, description = "Admin-tier API key required"),
    ),
    tag = "payments-admin",
)]
pub async fn get_tenant_branding(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
) -> std::result::Result<HttpResponse, ApiError> {
    let tenant = path.into_inner();
    crate::middleware::require_tenant_admin(&http_req, &tenant)?;
    require_own_tenant(&http_req, &tenant)?;
    let branding =
        sawabona_core::db::repositories::get_tenant_branding(state.db(), &tenant).await?;
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "tenant": tenant,
        "branding": branding,
    })))
}

/// `PUT /api/v1/admin/branding/tenants/{tenant}` — replace it.
///
/// A REPLACEMENT, not a merge: "remove my logo" has to be expressible, and a
/// merge cannot express it.
///
/// **The engine stores and applies; it does not decide who may have this.**
/// Whether a plan includes white-labelling is commercial policy and belongs to
/// the gateway in front. A self-hosted engine has no gateway and no condition.
#[utoipa::path(
    put,
    path = "/api/v1/admin/branding/tenants/{tenant}",
    params(("tenant" = String, Path, description = "Tenant whose branding to set")),
    responses(
        (status = 200, description = "Branding stored"),
        (status = 403, description = "Admin-tier API key required"),
    ),
    tag = "payments-admin",
)]
pub async fn set_tenant_branding(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
    req: web::Json<sawabona_core::db::repositories::TenantBranding>,
) -> std::result::Result<HttpResponse, ApiError> {
    let tenant = path.into_inner();
    crate::middleware::require_tenant_admin(&http_req, &tenant)?;
    require_own_tenant(&http_req, &tenant)?;
    let branding = req.into_inner();
    sawabona_core::db::repositories::set_tenant_branding(state.db(), &tenant, &branding)
        .await
        .map_err(|e| match e {
            sawabona_core::Error::ValidationError(m) => ApiError::BadRequest(m),
            other => ApiError::InternalServerError(format!("{other}")),
        })?;
    info!(
        "Tenant {} branding updated (key prefix {:?})",
        tenant, branding.key_prefix
    );
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "tenant": tenant,
        "branding": branding,
    })))
}

/// `DELETE /api/v1/admin/branding/tenants/{tenant}` — back to the engine's own.
#[utoipa::path(
    delete,
    path = "/api/v1/admin/branding/tenants/{tenant}",
    params(("tenant" = String, Path, description = "Tenant whose branding to clear")),
    responses(
        (status = 204, description = "Branding cleared; the engine's defaults apply again"),
        (status = 403, description = "Admin-tier API key required"),
    ),
    tag = "payments-admin",
)]
pub async fn clear_tenant_branding(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
) -> std::result::Result<HttpResponse, ApiError> {
    let tenant = path.into_inner();
    crate::middleware::require_tenant_admin(&http_req, &tenant)?;
    require_own_tenant(&http_req, &tenant)?;
    let removed =
        sawabona_core::db::repositories::clear_tenant_branding(state.db(), &tenant).await?;
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "tenant": tenant, "removed": removed,
    })))
}

// ── Price mappings ──────────────────────────────────────────────────────────

/// Map one provider price to one plan.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct MapPriceRequest {
    /// The plan's slug within this product, e.g. `alchemy`.
    pub plan: String,
    /// The provider price identifier, e.g. `price_1Abc…`.
    pub price_id: String,
    /// `"month"` / `"year"` for a subscription. Omit for a prepaid period.
    #[serde(default)]
    pub billing_interval: Option<String>,
    /// A period paid once that does not renew.
    #[serde(default)]
    pub one_off: bool,
    /// How long a prepaid period lasts, in days. Required when `one_off`,
    /// because nothing else says how long the licence lives — a subscription's
    /// expiry is restated by the provider at every renewal, and a prepaid
    /// licence is never renewed at all.
    #[serde(default)]
    pub duration_days: Option<i32>,
    /// Which provider issued this price. Required.
    ///
    /// **It used to default to `stripe`.** A caller who omitted the field had
    /// their price filed under a provider they may not even use, and a price id
    /// filed under the wrong provider is a payment that cannot be resolved back
    /// to a plan — a checkout that takes money and delivers nothing. There is
    /// no provider this engine privileges, so there is none to default to.
    pub provider: String,
    /// What to charge, in minor units — for a provider that is TOLD an amount
    /// rather than given a price id.
    ///
    /// Leave it unset on a provider that owns the figure. Filling it there
    /// would be a second copy of a price the provider already holds, which is
    /// how a page comes to advertise what a checkout will not charge.
    #[serde(default)]
    pub amount_minor: Option<i64>,
    /// ISO 4217, required alongside `amount_minor`: a bare number is not a price.
    #[serde(default)]
    pub currency: Option<String>,
}

/// `PATCH /api/v1/admin/products/{product}/prices?provider=…[&price_id=…]`
///
/// Take a price off sale. **This is what "we no longer sell through this
/// provider" means**, and until it existed there was no way to say it: a
/// current mapping refused deletion with `price_still_sellable`, and the only
/// supported way to retire one was to map a REPLACEMENT at the same provider —
/// absurd when the point is to stop using that provider at all.
///
/// Without `price_id`, every current mapping this provider holds for the
/// product is withdrawn, which is the operation an operator actually performs.
///
/// **The rows are kept, not deleted.** A renewal resolves through the price it
/// was BOUGHT at, so a subscriber keeps renewing on a withdrawn row; `DELETE`
/// is the separate act, and it refuses while anyone still renews.
///
/// The answer says what current prices the product has left, per provider — a
/// plan with none cannot be bought, and that is a thing to be told rather than
/// to find on a page.
#[utoipa::path(
    patch,
    path = "/api/v1/admin/products/{product}/prices",
    params(
        ("product" = String, Path, description = "Product slug"),
        ("provider" = String, Query, description = "Whose prices to withdraw"),
        ("price_id" = Option<String>, Query, description = "One price, or all of that provider's"),
    ),
    responses(
        (status = 200, description = "Withdrawn, with what is left on sale"),
        (status = 400, description = "Unknown provider, or provider missing"),
        (status = 404, description = "No such product, or nothing current to withdraw"),
    ),
    tag = "payments",
)]
pub async fn retire_product_prices(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
    query: web::Query<std::collections::HashMap<String, String>>,
) -> std::result::Result<HttpResponse, ApiError> {
    crate::middleware::require_admin_or_confined(&http_req)?;
    let slug = path.into_inner();
    let provider = query
        .get("provider")
        .map(|s| s.as_str())
        .ok_or_else(|| ApiError::BadRequest("provider is required".to_string()))?;
    let price_id = query.get("price_id").map(|s| s.as_str());

    let product = sawabona_core::db::ProductRepository::get_by_slug(state.db(), &slug)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product {slug} not found")))?;
    enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    crate::middleware::require_admin_or_product_slug(&http_req, &product.slug)?;

    let payment_provider: sawabona_core::services::PaymentProvider = provider
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("unknown payment provider: {provider}")))?;
    let provider_account = sawabona_core::db::repositories::payment_account_for_product(
        state.db(),
        payment_provider,
        product.id,
        &state.config().tenancy.default_tenant,
    )
    .await
    .map_err(|e| ApiError::BadRequest(format!("{e}")))?;

    let retired = sawabona_core::db::repositories::payment_repository::retire_price_mappings(
        state.db(),
        provider,
        &provider_account,
        product.id,
        price_id,
    )
    .await
    .map_err(|e| ApiError::BadRequest(format!("{e}")))?;

    if retired == 0 {
        return Err(ApiError::NotFound(match price_id {
            Some(p) => format!("{provider} price {p} is not on sale on {slug}"),
            None => format!("{provider} sells nothing on {slug}"),
        }));
    }

    let remaining = sawabona_core::db::repositories::payment_repository::current_price_counts(
        state.db(),
        &provider_account,
        product.id,
    )
    .await
    .map_err(|e| ApiError::InternalServerError(format!("{e}")))?;

    tracing::warn!(
        "{} price(s) withdrawn from {} at {}; still on sale: {:?}",
        retired,
        slug,
        provider,
        remaining
    );
    Ok(HttpResponse::Ok().json(json!({
        "status": "withdrawn",
        "provider": provider,
        "retired": retired,
        // Kept, because a renewal resolves through the price it was bought at.
        // `DELETE` removes them, and refuses while anyone still renews.
        "rows_kept": true,
        "still_on_sale": remaining
            .into_iter()
            .map(|(p, n)| json!({"provider": p, "prices": n}))
            .collect::<Vec<_>>(),
    })))
}

/// `DELETE /api/v1/admin/products/{product}/prices?provider=…&price_id=…`
///
/// **A price could be retired and never removed.** Retiring is what keeps a
/// grandfathered subscriber renewing, so the row has to stay while anyone is
/// still on it — but once nobody is, nothing removed it, and a vendor who
/// changed payment provider kept every one of the old provider's prices in the
/// catalogue's history for ever.
///
/// Two refusals, both about somebody else's money:
///
/// * the mapping is still CURRENT — deleting it takes an offer off the page
///   with nothing in its place. Replacing a tariff is `PUT`, which installs
///   the new price and retires the old in one transaction.
/// * somebody still subscribes through this provider on this product. A
///   renewal resolves through the price it was BOUGHT at, so deleting a retired
///   row stops their licence being extended — with no error anywhere, just an
///   expiry nobody caused.
#[utoipa::path(
    delete,
    path = "/api/v1/admin/products/{product}/prices",
    params(
        ("product" = String, Path, description = "Product slug"),
        ("provider" = String, Query, description = "Which provider issued the price"),
        ("price_id" = String, Query, description = "The provider's own price identifier"),
    ),
    responses(
        (status = 204, description = "Removed"),
        (status = 400, description = "Unknown provider, or a parameter is missing"),
        (status = 404, description = "No such product, or no such mapping"),
        (status = 409, description = "Still sellable, or still renewing"),
    ),
    tag = "payments",
)]
pub async fn unmap_product_price(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
    query: web::Query<std::collections::HashMap<String, String>>,
) -> std::result::Result<HttpResponse, ApiError> {
    crate::middleware::require_admin_or_confined(&http_req)?;
    let slug = path.into_inner();
    let provider = query
        .get("provider")
        .map(|s| s.as_str())
        .ok_or_else(|| ApiError::BadRequest("provider is required".to_string()))?;
    let price_id = query
        .get("price_id")
        .map(|s| s.as_str())
        .ok_or_else(|| ApiError::BadRequest("price_id is required".to_string()))?;

    let product = sawabona_core::db::ProductRepository::get_by_slug(state.db(), &slug)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product {slug} not found")))?;
    // The same two checks the other product-scoped routes here make: the
    // tenant must own it, and a product-scoped key must name it.
    enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    crate::middleware::require_admin_or_product_slug(&http_req, &product.slug)?;

    let payment_provider: sawabona_core::services::PaymentProvider = provider
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("unknown payment provider: {provider}")))?;
    let provider_account = sawabona_core::db::repositories::payment_account_for_product(
        state.db(),
        payment_provider,
        product.id,
        &state.config().tenancy.default_tenant,
    )
    .await
    .map_err(|e| ApiError::BadRequest(format!("{e}")))?;

    let state_of_it = sawabona_core::db::repositories::payment_repository::price_mapping_state(
        state.db(),
        provider,
        &provider_account,
        product.id,
        price_id,
    )
    .await?;

    if !state_of_it.found {
        return Err(ApiError::NotFound(format!(
            "{provider} price {price_id} is not mapped on {slug}"
        )));
    }
    if state_of_it.is_current {
        return Err(ApiError::Refused {
            reason: sawabona_core::catalog::refusals::PRICE_STILL_SELLABLE,
            status: actix_web::http::StatusCode::CONFLICT,
            message: format!(
                "{provider} price {price_id} is what a new buyer of {slug} is \
                 offered. PUT the plan's new price to this same endpoint — that \
                 installs it and retires this one in one transaction — and \
                 delete this row once nobody renews through it."
            ),
            resets_at: None,
        });
    }
    if state_of_it.live_subscriptions > 0 {
        return Err(ApiError::Refused {
            reason: sawabona_core::catalog::refusals::PRICE_STILL_RENEWING,
            status: actix_web::http::StatusCode::CONFLICT,
            message: format!(
                "{} licence(s) on {slug} still renew through {provider}. A \
                 renewal resolves through the price it was bought at, so \
                 removing a retired price now would stop those licences being \
                 extended.",
                state_of_it.live_subscriptions
            ),
            resets_at: None,
        });
    }

    let removed = sawabona_core::db::repositories::payment_repository::delete_price_mapping(
        state.db(),
        provider,
        &provider_account,
        product.id,
        price_id,
    )
    .await?;
    tracing::warn!(
        "{} price {} unmapped from {} ({} row(s))",
        provider,
        price_id,
        slug,
        removed
    );
    Ok(HttpResponse::NoContent().finish())
}

/// `PUT /api/v1/admin/products/{product}/prices`
///
/// **Why this endpoint exists.** Until it did, putting a price on sale meant an
/// `INSERT` into the engine's own database. That is fine for whoever runs the
/// engine and impossible for anyone else: an ISV holds an API key, not a
/// Postgres role. So the one step between "I created a price at my provider"
/// and "my customers can buy it" was the one step they could not take.
///
/// It is also the step that carries `duration_days`. A prepaid period cannot be
/// sold without it, so a prepaid offer was unreachable through any supported
/// interface.
///
/// Refuses rather than overwrites. A plan already sold at a price keeps it, and
/// the answer says so — replacing a tariff retires a price customers may be
/// subscribed at, and that is a deliberate act, not a re-run of a setup script.
#[utoipa::path(
    put,
    path = "/api/v1/admin/products/{product}/prices",
    request_body = MapPriceRequest,
    responses(
        (status = 200, description = "Mapped, or already mapped"),
        (status = 400, description = "Unusable mapping"),
        (status = 403, description = "Admin key required"),
        (status = 404, description = "Unknown product or plan"),
    ),
    tag = "payments",
)]
pub async fn map_product_price(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
    req: web::Json<MapPriceRequest>,
) -> std::result::Result<HttpResponse, ApiError> {
    crate::middleware::require_admin_or_confined(&http_req)?;
    let product_slug = path.into_inner();

    let product = ProductRepository::get_by_slug(state.db(), &product_slug)
        .await
        .map_err(|e| ApiError::InternalServerError(format!("{e}")))?
        .ok_or_else(|| ApiError::NotFound(format!("Unknown product: {product_slug}")))?;

    // **Whose product.** `require_admin` answers "is this admin-tier", not
    // "whose" — and the gateway's key is deliberately unbound so it can act for
    // every tenant. Without this, a vendor's own console could put a price on
    // somebody else's product. The sibling routes in `handlers/products.rs`
    // have carried this since ISV keys existed; these two were missed, and it
    // is why the ISV console's pricing page could not be allowed to reach them.
    enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    crate::middleware::require_admin_or_product_slug(&http_req, &product.slug)?;

    let plan = PlanRepository::get_by_product_and_slug(state.db(), product.id, &req.plan)
        .await
        .map_err(|e| ApiError::InternalServerError(format!("{e}")))?
        .ok_or_else(|| ApiError::NotFound(format!("{product_slug} has no plan {:?}", req.plan)))?;

    // Said here rather than left to the repository's generic message: the
    // caller is a human pasting a price id, and "which field is missing" is
    // the whole of what they need back.
    if req.one_off && req.duration_days.is_none() {
        return Err(ApiError::BadRequest(
            "a prepaid price needs duration_days: nothing else says how long \
             the licence lasts, and without it the buyer would get the flat \
             default instead of the period they paid for"
                .to_string(),
        ));
    }

    // Already mapped is not an error, and must not read as one — a setup script
    // re-run is the normal case. But it must not silently look like a change.
    //
    // Scoped to THIS product. One price buying several products is a BUNDLE —
    // "naZelo Trust" is one payment and three licences — so a price already
    // mapped elsewhere is not a reason to refuse it here; only a second mapping
    // of the same price to the SAME product is a repeat.
    // Whose account issues this price: the account that collects for the
    // product it is being mapped to. Derived, not stated — an operator mapping
    // a price cannot label it with somebody else's account by mistake.
    let payment_provider: sawabona_core::services::PaymentProvider = req
        .provider
        .parse()
        .map_err(|_| ApiError::BadRequest(format!("unknown payment provider: {}", req.provider)))?;
    let provider_account = sawabona_core::db::repositories::payment_account_for_product(
        state.db(),
        payment_provider,
        product.id,
        &state.config().tenancy.default_tenant,
    )
    .await
    .map_err(|e| ApiError::BadRequest(format!("{e}")))?;

    let existing_here = sawabona_core::db::repositories::provider_price_mappings(
        state.db(),
        &req.provider,
        &provider_account,
        &req.price_id,
    )
    .await
    .map_err(|e| ApiError::BadRequest(format!("{e}")))?
    .into_iter()
    .find(|m| m.product_id == product.id);
    if let Some(existing) = existing_here {
        // …unless the caller is correcting the amount on a PREPAID row whose
        // figure we hold. Nothing renews at it, so no customer is charged again
        // at either price; editing changes what the NEXT buyer pays. Without
        // this an operator who typed a wrong amount could never fix it.
        if let (true, Some(amount)) = (req.one_off, req.amount_minor) {
            let Some(currency) = req.currency.as_deref() else {
                return Err(ApiError::BadRequest(
                    "an amount needs a currency: a bare number is not a price".to_string(),
                ));
            };
            let changed = reprice_prepaid_mapping(
                state.db(),
                &req.provider,
                // The same derived account the mapping was read under. Without
                // it this UPDATE matched the price id alone, so correcting an
                // amount here rewrote what the OTHER account's next buyer pays.
                &provider_account,
                &req.price_id,
                amount,
                currency,
                req.duration_days,
            )
            .await
            .map_err(|e| ApiError::BadRequest(format!("{e}")))?;
            if changed {
                info!(
                    "Repriced {} on {} to {} {}",
                    req.price_id, req.provider, amount, currency
                );
                return Ok(HttpResponse::Ok().json(json!({
                    "status": "repriced",
                    "price_id": req.price_id,
                    "amount_minor": amount,
                    "currency": currency,
                })));
            }
        }
        return Ok(HttpResponse::Ok().json(json!({
            "status": "already_mapped",
            "price_id": req.price_id,
            "plan_id": existing.plan_id,
            "billing_interval": existing.billing_interval,
            "duration_days": existing.duration_days,
        })));
    }

    insert_provider_price_mapping(
        state.db(),
        &req.provider,
        &provider_account,
        // The operator endpoint maps ONE product, so the offer is that product.
        // A bundle is provisioned by the catalogue sync, which names the
        // container as the offer for every member.
        product.id,
        product.id,
        plan.id,
        &req.price_id,
        req.billing_interval.as_deref(),
        req.one_off,
        req.duration_days,
        req.amount_minor,
        req.currency.as_deref(),
    )
    .await
    .map_err(|e| ApiError::BadRequest(format!("{e}")))?;

    // The insert is ON CONFLICT DO NOTHING, so "no error" is not "mapped". Read
    // it back: a plan that already sells at this shape swallows the new price
    // silently, and an operator would otherwise walk away believing a tariff
    // they cannot see is live.
    let confirmed = get_product_by_provider_price_id(
        state.db(),
        &req.provider,
        &provider_account,
        &req.price_id,
    )
    .await
    .map_err(|e| ApiError::InternalServerError(format!("{e}")))?;
    let Some(confirmed) = confirmed else {
        // **A plan already selling at this shape is a REPRICE, not a mistake.**
        //
        // The insert was swallowed because a current row exists for this plan
        // and this cadence, and the caller sent a different price id — which is
        // what changing a tariff looks like at a provider whose prices are
        // immutable. This refused, and told the operator to "retire that price
        // before mapping another": no route retired one. So a subscription
        // tariff could not be changed through the API at all, by us or by an
        // ISV, and the only path was an INSERT into the engine's own database.
        // `repriced` was already a published outcome of this endpoint; it just
        // never happened for a subscription.
        //
        // One transaction retires the old row and installs the new, so the plan
        // is never without a price and never has two. A subscriber on the old
        // tariff keeps renewing through it, which is what retiring rather than
        // deleting is for.
        if let (false, Some(interval)) = (req.one_off, req.billing_interval.as_deref()) {
            let retired = current_price_for(
                state.db(),
                &req.provider,
                &provider_account,
                product.id,
                plan.id,
                interval,
                false,
            )
            .await
            .map_err(|e| ApiError::InternalServerError(format!("{e}")))?;

            supersede_price_mapping_for(
                state.db(),
                &req.provider,
                &provider_account,
                product.id,
                plan.id,
                &req.price_id,
                interval,
                false,
            )
            .await
            .map_err(|e| ApiError::BadRequest(format!("{e}")))?;

            info!(
                "Repriced {} {} on {}: {} replaces {}",
                product.slug,
                req.plan,
                req.provider,
                req.price_id,
                retired.as_deref().unwrap_or("nothing current")
            );
            return Ok(HttpResponse::Ok().json(json!({
                "status": "repriced",
                "price_id": req.price_id,
                "plan_id": plan.id,
                "billing_interval": interval,
                // The price a grandfathered subscriber still renews through.
                // Named, because it is the one an operator must not delete yet.
                "retired_price_id": retired,
            })));
        }
        return Err(ApiError::BadRequest(format!(
            "{} already sells a prepaid period of this length; a prepaid price \
             carries its own amount, so correct that amount on the existing \
             price rather than mapping a second one",
            req.plan,
        )));
    };

    info!(
        "Mapped {} on {} to {}/{} ({}, {:?} days)",
        req.price_id,
        req.provider,
        product_slug,
        req.plan,
        if req.one_off {
            "one-off"
        } else {
            "subscription"
        },
        req.duration_days,
    );
    // The billing portal's plan list is built from these mappings and then
    // remembered. A price put on sale that the portal never shows is a plan
    // change a customer cannot make.
    if let Err(e) =
        sawabona_core::db::repositories::clear_product_portal_configuration(state.db(), product.id)
            .await
    {
        warn!(
            "Price mapped for product {} but its portal configuration could not \
             be forgotten ({e}) — the portal may still show the old plan list",
            product.id
        );
    }
    Ok(HttpResponse::Ok().json(json!({
        "status": "mapped",
        "price_id": req.price_id,
        "plan_id": confirmed.plan_id,
        "billing_interval": confirmed.billing_interval,
        "duration_days": confirmed.duration_days,
    })))
}

/// `GET /api/v1/admin/products/{product}/prices` — what is mapped today.
///
/// The read half of the pair. Unlike the public offers route this does not ask
/// the provider for amounts: an operator checking their wiring wants to know
/// what is mapped, and a provider outage must not hide that.
#[utoipa::path(
    get,
    path = "/api/v1/admin/products/{product}/prices",
    responses(
        (status = 200, description = "Current mappings"),
        (status = 403, description = "Admin key required"),
        (status = 404, description = "Unknown product"),
    ),
    tag = "payments",
)]
pub async fn list_product_prices(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
    query: web::Query<std::collections::HashMap<String, String>>,
) -> std::result::Result<HttpResponse, ApiError> {
    crate::middleware::require_admin_or_confined(&http_req)?;
    let product_slug = path.into_inner();
    // Which provider's mappings to list. An operator who configured a second
    // provider and saw only the first's prices would reasonably conclude their
    // mapping had not been saved.
    let provider = query
        .get("provider")
        .cloned()
        .unwrap_or_else(|| "stripe".to_string());

    let product = ProductRepository::get_by_slug(state.db(), &product_slug)
        .await
        .map_err(|e| ApiError::InternalServerError(format!("{e}")))?
        .ok_or_else(|| ApiError::NotFound(format!("Unknown product: {product_slug}")))?;

    // **Whose product.** `require_admin` answers "is this admin-tier", not
    // "whose" — and the gateway's key is deliberately unbound so it can act for
    // every tenant. Without this, a vendor's own console could put a price on
    // somebody else's product. The sibling routes in `handlers/products.rs`
    // have carried this since ISV keys existed; these two were missed, and it
    // is why the ISV console's pricing page could not be allowed to reach them.
    enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    crate::middleware::require_admin_or_product_slug(&http_req, &product.slug)?;

    let offers = current_offers_for_product_via(state.db(), &provider, product.id)
        .await
        .map_err(|e| ApiError::BadRequest(format!("{e}")))?;

    Ok(HttpResponse::Ok().json(json!({
        "product": product_slug,
        "provider": provider,
        "mappings": offers,
    })))
}
