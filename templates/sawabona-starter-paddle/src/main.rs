//! Paddle payment provider — starter template.
//!
//! Registers the Paddle plugin with `sawabona-core`, reports what it can and
//! cannot collect, and confirms the credentials reach Paddle. It stops there:
//! opening a real checkout needs a Price you own in your own Paddle account,
//! and a template that invents one fails for a reason that has nothing to
//! teach.

use sawabona_core::services::payments::{
    get_provider_registry_mut, PaymentProvider, PaymentProviderTrait, ProviderConfig,
};
use sawabona_payment_paddle::PaddleProviderFactory;
use std::sync::Arc;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    dotenvy::dotenv().ok();

    let api_key = std::env::var("PADDLE_API_KEY")
        .expect("PADDLE_API_KEY is not set — copy .env.example to .env and fill it");

    let config = ProviderConfig {
        enabled: true,
        api_key,
        webhook_secret: std::env::var("PADDLE_WEBHOOK_SECRET").ok(),
        // Not read from here: the key decides, and the provider reads it back
        // below. A flag set here would be a second, contradictable copy.
        test_mode: true,
        merchant_account: None,
        // Sandbox is a separate host on Paddle, unlike providers that serve
        // both from one URL. Unset means production.
        base_url: std::env::var("PADDLE_BASE_URL").ok(),
        notification_url: None,
    };

    let mut registry = get_provider_registry_mut();
    registry.register(Arc::new(PaddleProviderFactory));

    let factory = registry
        .get_factory(PaymentProvider::Paddle)
        .expect("Paddle factory was just registered");
    let provider: Box<dyn PaymentProviderTrait> = factory.create(config);

    match provider.is_test_mode() {
        Some(true) => info!("Paddle is in SANDBOX mode"),
        Some(false) => info!("Paddle is in LIVE mode — real money"),
        None => warn!(
            "Neither the key nor the base URL says sandbox or live. Fix the key \
             before selling anything."
        ),
    }

    // What Paddle can collect, from the provider itself rather than from a
    // README that can drift. Two differences worth knowing before you build a
    // gateway on it: Paddle hosts a customer billing portal, so you do not have
    // to build one; and it OWNS the prices, so an amount belongs in Paddle's
    // Price object, not in a mapping row beside it.
    let caps = provider.capabilities();
    info!(
        hosted_checkout = caps.hosted_checkout,
        one_off_checkout = caps.one_off_checkout,
        billing_portal = caps.billing_portal,
        owns_prices = caps.owns_prices,
        "Paddle capabilities"
    );

    // Reaches Paddle with the key. Failing here means the credential is wrong
    // or the network is closed — before anything is charged to anyone.
    let health = provider.get_health().await?;
    info!("Provider health: {:?}", health);

    Ok(())
}
