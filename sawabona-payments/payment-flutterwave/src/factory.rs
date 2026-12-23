//! flutterwave provider factory

use crate::FlutterwaveProvider;
use sawabona_core::services::payments::{
    PaymentProvider, PaymentProviderTrait, ProviderConfig, ProviderFactory,
};

/// Factory for creating flutterwave provider instances
pub struct FlutterwaveProviderFactory;

impl ProviderFactory for FlutterwaveProviderFactory {
    fn provider_type(&self) -> PaymentProvider {
        PaymentProvider::Flutterwave
    }

    fn create(&self, config: ProviderConfig) -> Box<dyn PaymentProviderTrait> {
        Box::new(FlutterwaveProvider::new(config))
    }
}
