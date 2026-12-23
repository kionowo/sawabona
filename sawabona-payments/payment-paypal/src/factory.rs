//! PayPal provider factory

use crate::PayPalProvider;
use sawabona_core::services::payments::{
    PaymentProvider, PaymentProviderTrait, ProviderConfig, ProviderFactory,
};

/// Factory for creating PayPal provider instances
pub struct PayPalProviderFactory;

impl ProviderFactory for PayPalProviderFactory {
    fn provider_type(&self) -> PaymentProvider {
        PaymentProvider::PayPal
    }

    fn create(&self, config: ProviderConfig) -> Box<dyn PaymentProviderTrait> {
        Box::new(PayPalProvider::new(config))
    }
}
