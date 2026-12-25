//! Mollie payment provider — starter template.
//!
//! Registers the Mollie plugin with `sawabona-core`, reports what it can and
//! cannot collect, and confirms the credentials reach Mollie. It deliberately
//! stops there: opening a real checkout needs a price you own, and a template
//! that invents one fails for a reason that has nothing to teach.

use sawabona_core::services::payments::{
    get_provider_registry_mut, PaymentProvider, PaymentProviderTrait, ProviderConfig,
};
use sawabona_payment_mollie::MollieProviderFactory;
use std::sync::Arc;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    dotenvy::dotenv().ok();

    let api_key = std::env::var("MOLLIE_API_KEY")
        .expect("MOLLIE_API_KEY is not set — copy .env.example to .env and fill it");

    let config = ProviderConfig {
        enabled: true,
        api_key,
        // Mollie signs no webhook: the engine reads each payment back from
        // Mollie with the API key instead, so there is no secret to set.
        webhook_secret: None,
        // Not read from here: Mollie serves test and live from the same base
        // URL, so the KEY decides, and the provider reads it back below. A flag
        // set here would be a second, contradictable copy of that answer.
        test_mode: true,
        merchant_account: None,
        // Defaults from the provider. Set base_url only to reach a sandbox
        // host, and notification_url only for a provider that is told where
        // to call back per payment.
        base_url: None,
        notification_url: None,
    };

    let mut registry = get_provider_registry_mut();
    registry.register(Arc::new(MollieProviderFactory));

    let factory = registry
        .get_factory(PaymentProvider::Mollie)
        .expect("Mollie factory was just registered");
    let provider: Box<dyn PaymentProviderTrait> = factory.create(config);

    match provider.is_test_mode() {
        Some(true) => info!("Mollie is in TEST mode (the key starts with `test_`)"),
        Some(false) => info!("Mollie is in LIVE mode (the key starts with `live_`) — real money"),
        None => warn!(
            "The key starts with neither `test_` nor `live_`, so test or live cannot be \
             told apart. Fix the key before selling anything."
        ),
    }

    // What Mollie can collect, from the provider itself rather than from a
    // README that can drift. Mollie hosts a checkout and takes a one-off
    // payment; it has no customer billing portal, so a gateway must offer its
    // own place for a customer to manage a subscription.
    let caps = provider.capabilities();
    info!(
        hosted_checkout = caps.hosted_checkout,
        one_off_checkout = caps.one_off_checkout,
        billing_portal = caps.billing_portal,
        owns_prices = caps.owns_prices,
        "Mollie capabilities"
    );

    // Reaches Mollie with the key. Failing here means the credential is wrong
    // or the network is closed — before anything is charged to anyone.
    let health = provider.get_health().await?;
    info!("Provider health: {:?}", health);

    Ok(())
}
