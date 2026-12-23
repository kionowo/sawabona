//! mollie provider factory

use crate::MollieProvider;
use sawabona_core::services::payments::{
    PaymentProvider, PaymentProviderTrait, ProviderConfig, ProviderFactory,
};

/// Factory for creating mollie provider instances
pub struct MollieProviderFactory;

impl ProviderFactory for MollieProviderFactory {
    fn provider_type(&self) -> PaymentProvider {
        PaymentProvider::Mollie
    }

    fn create(&self, config: ProviderConfig) -> Box<dyn PaymentProviderTrait> {
        Box::new(MollieProvider::new(config))
    }
}
