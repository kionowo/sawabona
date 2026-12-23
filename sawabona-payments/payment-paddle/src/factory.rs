//! paddle provider factory

use crate::PaddleProvider;
use sawabona_core::services::payments::{
    PaymentProvider, PaymentProviderTrait, ProviderConfig, ProviderFactory,
};

/// Factory for creating paddle provider instances
pub struct PaddleProviderFactory;

impl ProviderFactory for PaddleProviderFactory {
    fn provider_type(&self) -> PaymentProvider {
        PaymentProvider::Paddle
    }

    fn create(&self, config: ProviderConfig) -> Box<dyn PaymentProviderTrait> {
        Box::new(PaddleProvider::new(config))
    }
}
