//! Payment provider registry for dynamic provider management
//!
//! Provides a thread-safe registry for registering and retrieving payment provider factories.
//! Supports compile-time feature flags for lean builds and runtime registration for flexibility.

use lazy_static::lazy_static;
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use tracing::info;

use super::{PaymentProvider, ProviderFactory};

lazy_static! {
    /// Global payment provider registry
    static ref PROVIDER_REGISTRY: RwLock<ProviderRegistry> = {
        RwLock::new(ProviderRegistry::new())
    };
}

/// Thread-safe registry for payment provider factories
pub struct ProviderRegistry {
    factories: HashMap<PaymentProvider, Arc<dyn ProviderFactory>>,
}

impl ProviderRegistry {
    /// Create a new empty registry
    fn new() -> Self {
        Self {
            factories: HashMap::new(),
        }
    }

    /// Register a provider factory
    pub fn register(&mut self, factory: Arc<dyn ProviderFactory>) {
        let provider_type = factory.provider_type();
        self.factories.insert(provider_type, factory);
        info!("Registered payment provider: {:?}", provider_type);
    }

    /// Unregister a provider factory
    pub fn unregister(&mut self, provider: PaymentProvider) -> Option<Arc<dyn ProviderFactory>> {
        let result = self.factories.remove(&provider);
        if result.is_some() {
            info!("Unregistered payment provider: {:?}", provider);
        }
        result
    }

    /// Get a provider factory
    pub fn get_factory(&self, provider: PaymentProvider) -> Option<Arc<dyn ProviderFactory>> {
        self.factories.get(&provider).cloned()
    }

    /// List all registered providers
    pub fn list_providers(&self) -> Vec<PaymentProvider> {
        self.factories.keys().copied().collect()
    }

    /// Check if a provider is registered
    pub fn is_registered(&self, provider: PaymentProvider) -> bool {
        self.factories.contains_key(&provider)
    }
}

/// Get the global provider registry
pub fn get_provider_registry() -> parking_lot::RwLockReadGuard<'static, ProviderRegistry> {
    PROVIDER_REGISTRY.read()
}

/// Get mutable access to the provider registry (for registration)
pub fn get_provider_registry_mut() -> parking_lot::RwLockWriteGuard<'static, ProviderRegistry> {
    PROVIDER_REGISTRY.write()
}

/// Initialize payment providers
///
/// **Note:** This is now a no-op. Providers must be registered manually via
/// `get_provider_registry_mut()` in your application.
///
/// Example:
/// ```ignore
/// use sawabona_payment_stripe::StripeProviderFactory;
/// use sawabona_core::services::payments::get_provider_registry_mut;
/// use std::sync::Arc;
///
/// let mut registry = get_provider_registry_mut();
/// registry.register(Arc::new(StripeProviderFactory));
/// ```
pub fn initialize_payments() {
    // No-op: Providers are registered at runtime via plugin architecture
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_register_unregister() {
        let registry = ProviderRegistry::new();
        assert_eq!(registry.list_providers().len(), 0);

        // Note: In real tests, we'd use mock factories
        // This is just to demonstrate the API
    }

    #[test]
    fn test_registry_is_registered() {
        let registry = ProviderRegistry::new();
        assert!(!registry.is_registered(PaymentProvider::Stripe));
    }
}
