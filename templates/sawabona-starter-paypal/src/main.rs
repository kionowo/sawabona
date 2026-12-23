//! PayPal payment provider — starter template.
//!
//! Registers the PayPal plugin with `sawabona-core`, reports what it can and
//! cannot collect, and confirms the credentials reach PayPal.
//!
//! It then demonstrates a subscription **only if you name a real customer and a
//! real price in `.env`**. This template used to call `create_subscription`
//! with `cus_example123` and `price_example456` — identifiers that exist in
//! nobody's account. Running it ended in an error from PayPal about a customer
//! that does not exist, which teaches nothing about this library and looks like
//! the library is broken.

use sawabona_core::services::payments::{
    get_provider_registry_mut, PaymentProvider, PaymentProviderTrait, ProviderConfig,
};
use sawabona_payment_paypal::PayPalProviderFactory;
use std::sync::Arc;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();
    dotenv::dotenv().ok();

    // PayPal is two credentials in one value: `client_id:client_secret`,
    // colon-separated. That is what `ProviderConfig::api_key` carries for this
    // provider, and the provider splits it (see payment-paypal's `credentials`)
    // — so a value with no colon fails at the first call with a message about
    // the shape rather than about the credential being wrong.
    let api_key = std::env::var("PAYPAL_API_KEY")
        .expect("PAYPAL_API_KEY is not set — copy .env.example to .env and fill it. \
                 Its value is `client_id:client_secret`, not the client id alone");

    let config = ProviderConfig {
        enabled: true,
        api_key,
        webhook_secret: std::env::var("PAYPAL_WEBHOOK_SECRET").ok(),
        // Not read from here: the key decides, and the provider reads it back
        // below. A flag set here would be a second, contradictable copy.
        test_mode: true,
        merchant_account: None,
        // Set only to reach a sandbox host, and only for a provider that has
        // one at a separate address.
        base_url: std::env::var("PAYPAL_BASE_URL").ok(),
        notification_url: None,
    };

    let mut registry = get_provider_registry_mut();
    registry.register(Arc::new(PayPalProviderFactory));

    let factory = registry
        .get_factory(PaymentProvider::PayPal)
        .expect("PayPal factory was just registered");
    let provider: Box<dyn PaymentProviderTrait> = factory.create(config);

    match provider.is_test_mode() {
        Some(true) => info!("PayPal is in TEST mode"),
        Some(false) => info!("PayPal is in LIVE mode — real money"),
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
        "PayPal capabilities"
    );

    // Reaches PayPal with the key. Failing here means the credential is wrong or
    // the network is closed — before anything is charged to anyone.
    let health = provider.get_health().await?;
    info!("Provider health: {:?}", health);

    // PayPal calls them a customer CODE and a PLAN code, not a customer id and a price id. The shapes differ from Stripe's and are not interchangeable.
    let customer = std::env::var("PAYPAL_CUSTOMER_CODE").ok().filter(|s| !s.is_empty());
    let price = std::env::var("PAYPAL_PLAN_CODE").ok().filter(|s| !s.is_empty());

    let (Some(customer), Some(price)) = (customer, price) else {
        info!(
            "Set PAYPAL_CUSTOMER_CODE and PAYPAL_PLAN_CODE in .env to have this \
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
            Some(serde_json::json!({ "created_by": "sawabona-starter-paypal" })),
        )
        .await?;
    info!("Created subscription: {:?}", subscription);

    let verified = provider
        .verify_payment(&subscription.provider_subscription_id)
        .await?;
    info!("Verified payment: {:?}", verified);

    Ok(())
}
