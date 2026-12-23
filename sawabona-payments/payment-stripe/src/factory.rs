//! Stripe provider factory

use crate::StripeProvider;
use sawabona_core::services::payments::{
    PaymentProvider, PaymentProviderTrait, ProviderConfig, ProviderFactory,
};

/// Factory for creating Stripe provider instances
pub struct StripeProviderFactory;

impl ProviderFactory for StripeProviderFactory {
    fn provider_type(&self) -> PaymentProvider {
        PaymentProvider::Stripe
    }

    fn create(&self, config: ProviderConfig) -> Box<dyn PaymentProviderTrait> {
        Box::new(StripeProvider::new(config))
    }
}
