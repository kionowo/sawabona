//! Payment provider core tests
//!
//! **Note:** Concrete provider implementations are now in separate `sawabona-payment-*` crates.
//! These tests verify the core payment provider abstractions and registry.

#[cfg(test)]
mod payment_provider_tests {
    use sawabona_core::services::{PaymentProvider, ProviderConfig};

    #[test]
    fn every_provider_the_engine_knows_can_be_spelled_both_ways() {
        // Derived from `PaymentProvider::ALL`, not a second copy of it.
        //
        // This test used to hold its own list AND a hard-coded count. Removing
        // Square took the line out of the list and left the count at 5, so it
        // asserted 4 == 5 and main went red — the copy outlived the thing it
        // copied, which is the failure this enum keeps producing.
        //
        // What it checks now is the round trip: every provider prints a slug,
        // and that slug parses back to the same provider. A new variant with no
        // Display arm, or a slug two variants both answer to, fails here the
        // day it is written.
        assert!(!PaymentProvider::ALL.is_empty());
        for provider in PaymentProvider::ALL {
            let slug = provider.to_string();
            assert!(
                !slug.is_empty(),
                "{provider:?} prints nothing — it cannot be named in config or on a route"
            );
            assert_eq!(
                slug.parse::<PaymentProvider>().ok(),
                Some(*provider),
                "{slug:?} does not parse back to {provider:?}"
            );
        }
    }

    #[test]
    fn the_slugs_are_the_ones_config_and_routes_use() {
        // These strings are a published contract — `SAWABONA_PAYMENT_PROVIDERS`
        // names them, and so does `/api/v1/webhooks/{provider}`. Spelled out on
        // purpose: deriving them from the enum would assert nothing, and a
        // rename that broke every deployment's configuration would pass.
        assert_eq!(PaymentProvider::Stripe.to_string(), "stripe");
        assert_eq!(PaymentProvider::Paddle.to_string(), "paddle");
        assert_eq!(PaymentProvider::Mollie.to_string(), "mollie");
        // Lower case, one word. The company writes itself "pawaPay", and the
        // slug deliberately does not: it is typed into an environment variable
        // and matched on a route, where a capital is a support ticket.
        assert_eq!(PaymentProvider::PawaPay.to_string(), "pawapay");
        // And nothing is missing: every variant is pinned above.
        assert_eq!(PaymentProvider::ALL.len(), 4);
    }

    #[test]
    fn retired_provider_slugs_are_historical_only() {
        use sawabona_core::services::payments::factory::PaymentProviderFactory;
        for (provider, slug) in [
            (PaymentProvider::Flutterwave, "flutterwave"),
            (PaymentProvider::PayPal, "paypal"),
        ] {
            assert_eq!(provider.to_string(), slug);
            assert!(!PaymentProvider::ALL.contains(&provider));
            assert!(slug.parse::<PaymentProvider>().is_err());
            assert!(PaymentProviderFactory::base_url_override(provider).is_none());
        }
    }

    #[test]
    fn test_provider_config_creation() {
        let config = ProviderConfig {
            enabled: true,
            api_key: "test_key".to_string(),
            webhook_secret: Some("test_secret".to_string()),
            test_mode: true,
            ..Default::default()
        };

        assert!(config.enabled);
        assert_eq!(config.api_key, "test_key");
        assert_eq!(config.webhook_secret, Some("test_secret".to_string()));
        assert!(config.test_mode);
    }

    #[test]
    fn test_provider_config_default() {
        let config = ProviderConfig::default();

        assert!(!config.enabled);
        assert_eq!(config.api_key, "");
        assert_eq!(config.webhook_secret, None);
        assert!(!config.test_mode);
        assert_eq!(config.merchant_account, None);
        assert_eq!(config.base_url, None);
    }
}

#[cfg(test)]
mod provider_registry_tests {
    use sawabona_core::services::ProviderConfig;

    #[test]
    fn test_provider_config_with_merchant_account() {
        let config = ProviderConfig {
            enabled: true,
            api_key: "test_key".to_string(),
            webhook_secret: Some("test_secret".to_string()),
            test_mode: true,
            merchant_account: Some("merchant_123".to_string()),
            ..Default::default()
        };

        assert_eq!(config.merchant_account, Some("merchant_123".to_string()));
    }

    #[test]
    fn test_provider_config_without_merchant_account() {
        let config = ProviderConfig {
            enabled: true,
            api_key: "test_key".to_string(),
            webhook_secret: Some("test_secret".to_string()),
            test_mode: true,
            ..Default::default()
        };

        assert_eq!(config.merchant_account, None);
    }

    #[test]
    fn test_provider_config_disabled() {
        let config = ProviderConfig {
            enabled: false,
            api_key: "test_key".to_string(),
            ..Default::default()
        };

        assert!(!config.enabled);
        assert_eq!(config.webhook_secret, None);
    }
}
