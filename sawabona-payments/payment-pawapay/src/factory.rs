//! pawaPay provider factory

use crate::PawaPayProvider;
use sawabona_core::services::payments::{
    PaymentProvider, PaymentProviderTrait, ProviderConfig, ProviderFactory,
};

/// Factory for creating pawaPay provider instances
pub struct PawaPayProviderFactory;

impl ProviderFactory for PawaPayProviderFactory {
    fn provider_type(&self) -> PaymentProvider {
        PaymentProvider::PawaPay
    }

    fn create(&self, config: ProviderConfig) -> Box<dyn PaymentProviderTrait> {
        Box::new(PawaPayProvider::new(config))
    }
}
