//! Flutterwave payment provider — starter template.
//!
//! Registers the Flutterwave plugin with `sawabona-core`, reports what it can and
//! cannot collect, and confirms the credentials reach Flutterwave.
//!
//! It then demonstrates a subscription **only if you name a real customer and a
//! real price in `.env`**. This template used to call `create_subscription`
//! with `cus_example123` and `price_example456` — identifiers that exist in
//! nobody's account. Running it ended in an error from Flutterwave about a customer
//! that does not exist, which teaches nothing about this library and looks like
//! the library is broken.

use sawabona_core::services::payments::{
    get_provider_registry_mut, PaymentProvider, PaymentProviderTrait, ProviderConfig,
};
use sawabona_payment_flutterwave::FlutterwaveProviderFactory;
use std::sync::Arc;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    dotenv::dotenv().ok();

    let api_key = std::env::var("FLUTTERWAVE_API_KEY")
        .expect("FLUTTERWAVE_API_KEY is not set — copy .env.example to .env and fill it");

    let config = ProviderConfig {
        enabled: true,
        api_key,
        webhook_secret: std::env::var("FLUTTERWAVE_WEBHOOK_SECRET").ok(),
        // Not read from here: the key decides, and the provider reads it back
        // below. A flag set here would be a second, contradictable copy.
        test_mode: true,
        merchant_account: None,
        // Set only to reach a sandbox host, and only for a provider that has
        // one at a separate address.
        base_url: std::env::var("FLUTTERWAVE_BASE_URL").ok(),
        notification_url: None,
    };

    let mut registry = get_provider_registry_mut();
    registry.register(Arc::new(FlutterwaveProviderFactory));

    let factory = registry
        .get_factory(PaymentProvider::Flutterwave)
        .expect("Flutterwave factory was just registered");
    let provider: Box<dyn PaymentProviderTrait> = factory.create(config);

    match provider.is_test_mode() {
        Some(true) => info!("Flutterwave is in TEST mode"),
        Some(false) => info!("Flutterwave is in LIVE mode — real money"),
        None => warn!(
            "Neither the key nor the base URL says test or live. Fix the key \
             before selling anything."
        ),
    }

    // What this provider can collect, read from the provider itself rather than
    // from a README that can drift.
    let caps = provider.capabilities();
    info!(
        hosted_checkout = caps.hosted_checkout,
        one_off_checkout = caps.one_off_checkout,
        billing_portal = caps.billing_portal,
        owns_prices = caps.owns_prices,
        changes_plan_in_place = caps.changes_plan_in_place,
        "Flutterwave capabilities"
    );

    // Reaches Flutterwave with the key. Failing here means the credential is wrong or
    // the network is closed — before anything is charged to anyone.
    let health = provider.get_health().await?;
    info!("Provider health: {:?}", health);

    // Flutterwave identifies a customer by email and a plan by a numeric id. Neither looks like Stripe's, and this template used to pass Stripe-shaped strings to it.
    let customer = std::env::var("FLUTTERWAVE_CUSTOMER_EMAIL").ok().filter(|s| !s.is_empty());
    let price = std::env::var("FLUTTERWAVE_PLAN_ID").ok().filter(|s| !s.is_empty());

    let (Some(customer), Some(price)) = (customer, price) else {
        info!(
            "Set FLUTTERWAVE_CUSTOMER_EMAIL and FLUTTERWAVE_PLAN_ID in .env to have this \
             template create a real subscription. Stopping here: a subscription \
             needs a customer and a price that exist in YOUR account."
        );
        return Ok(());
    };

    warn!("Creating a REAL subscription for {customer} on {price}");
    let subscription = provider
        .create_subscription(
            &customer,
            &price,
            Some(serde_json::json!({ "created_by": "sawabona-starter-flutterwave" })),
        )
        .await?;
    info!("Created subscription: {:?}", subscription);

    let verified = provider
        .verify_payment(&subscription.provider_subscription_id)
        .await?;
    info!("Verified payment: {:?}", verified);

    Ok(())
}
