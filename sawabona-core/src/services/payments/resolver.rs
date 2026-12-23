//! Hybrid Payments Resolver
//!
//! Implements the tenant/product hybrid payment provider resolution pattern:
//! - Product.override_provider → Tenant.default_provider → system default fallback
//! - Uses the payment [`registry`](super::registry) for provider lookup
//! - Supports graceful degradation and offline mode

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tracing::{debug, info, warn};

use super::{registry::get_provider_registry, PaymentProvider};

/// Hybrid payments resolver configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HybridPaymentsConfig {
    /// Default provider for all tenants
    pub default_provider: Option<PaymentProvider>,
    /// Provider-specific configurations
    pub provider_configs: HashMap<String, serde_json::Value>,
    /// Enable offline mode fallback
    pub enable_offline_mode: bool,
    /// Maximum retry attempts for provider resolution
    pub max_retries: u32,
}

impl Default for HybridPaymentsConfig {
    fn default() -> Self {
        Self {
            default_provider: Some(PaymentProvider::Stripe),
            provider_configs: HashMap::new(),
            enable_offline_mode: true,
            max_retries: 3,
        }
    }
}

/// Hybrid payments resolver
///
/// Resolves payment providers using the fallback pattern:
/// 1. Try Product.override_provider (highest priority)
/// 2. Fall back to Tenant.default_provider
/// 3. Fall back to system default
/// 4. Use offline mode if enabled
#[derive(Debug, Clone)]
pub struct HybridPaymentsResolver {
    config: HybridPaymentsConfig,
}

impl HybridPaymentsResolver {
    /// Create a new hybrid payments resolver
    pub fn new(config: HybridPaymentsConfig) -> Self {
        info!(
            "Initializing HybridPaymentsResolver with config: {:?}",
            config
        );
        Self { config }
    }

    /// Check if a provider is registered in the payment registry
    fn is_provider_registered(&self, provider: PaymentProvider) -> bool {
        let registry = get_provider_registry();
        registry.is_registered(provider)
    }

    /// Resolve the payment provider for a tenant/product combination
    ///
    /// Validates resolved providers against the payment registry to ensure
    /// they are registered and available.
    ///
    /// # Arguments
    /// * `tenant_id` - The tenant identifier
    /// * `product_id` - The product identifier
    /// * `tenant_default_provider` - Tenant's default payment provider
    /// * `product_override_provider` - Product's override payment provider
    ///
    /// # Returns
    /// The resolved payment provider, or None if no provider is available
    pub fn resolve_provider(
        &self,
        tenant_id: &str,
        product_id: &str,
        tenant_default_provider: Option<&str>,
        product_override_provider: Option<&str>,
    ) -> Option<PaymentProvider> {
        debug!(
            "Resolving payment provider for tenant={}, product={}, tenant_default={:?}, product_override={:?}",
            tenant_id, product_id, tenant_default_provider, product_override_provider
        );

        // Priority 1: Product override provider
        if let Some(provider_str) = product_override_provider {
            if let Ok(provider) = provider_str.parse::<PaymentProvider>() {
                if self.is_provider_registered(provider) {
                    info!(
                        "Using product override provider: {} for tenant={}, product={}",
                        provider, tenant_id, product_id
                    );
                    return Some(provider);
                } else {
                    warn!(
                        "Product override provider {} is not registered in the payment registry for tenant={}, product={}",
                        provider, tenant_id, product_id
                    );
                }
            } else {
                warn!(
                    "Invalid product override provider: {} for tenant={}, product={}",
                    provider_str, tenant_id, product_id
                );
            }
        }

        // Priority 2: Tenant default provider
        if let Some(provider_str) = tenant_default_provider {
            if let Ok(provider) = provider_str.parse::<PaymentProvider>() {
                if self.is_provider_registered(provider) {
                    info!(
                        "Using tenant default provider: {} for tenant={}, product={}",
                        provider, tenant_id, product_id
                    );
                    return Some(provider);
                } else {
                    warn!(
                        "Tenant default provider {} is not registered in the payment registry for tenant={}",
                        provider, tenant_id
                    );
                }
            } else {
                warn!(
                    "Invalid tenant default provider: {} for tenant={}",
                    provider_str, tenant_id
                );
            }
        }

        // Priority 3: System default provider
        if let Some(provider) = self.config.default_provider {
            if self.is_provider_registered(provider) {
                info!(
                    "Using system default provider: {} for tenant={}, product={}",
                    provider, tenant_id, product_id
                );
                return Some(provider);
            } else {
                warn!(
                    "System default provider {} is not registered in the payment registry",
                    provider
                );
            }
        }

        // Priority 4: Offline mode
        if self.config.enable_offline_mode {
            warn!(
                "No payment provider available, using offline mode for tenant={}, product={}",
                tenant_id, product_id
            );
            return None;
        }

        warn!(
            "No payment provider available and offline mode disabled for tenant={}, product={}",
            tenant_id, product_id
        );
        None
    }

    /// Get the configuration for a specific provider
    ///
    /// First checks the local provider_configs, then falls back to the registry
    /// if the provider is registered.
    pub fn get_provider_config(&self, provider: PaymentProvider) -> Option<serde_json::Value> {
        // First check local config
        if let Some(config) = self
            .config
            .provider_configs
            .get(&provider.to_string())
            .cloned()
        {
            return Some(config);
        }

        // Fall back to registry if provider is registered
        if self.is_provider_registered(provider) {
            debug!(
                "Provider {} is registered in the payment registry",
                provider
            );
            return None;
        }

        None
    }

    /// Update the configuration for a specific provider
    pub fn set_provider_config(&mut self, provider: PaymentProvider, config: serde_json::Value) {
        self.config
            .provider_configs
            .insert(provider.to_string(), config);
        info!("Updated configuration for provider: {}", provider);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Result;
    use crate::services::payments::factory::ProviderFactory;
    use crate::services::payments::registry::get_provider_registry_mut;
    use crate::services::payments::{
        HealthStatus, PaymentProviderTrait, ProviderConfig, SubscriptionData, WebhookEvent,
    };
    use std::sync::Arc;

    struct MockProviderFactory {
        provider_type: PaymentProvider,
    }

    struct MockPaymentProvider;

    #[async_trait::async_trait]
    impl PaymentProviderTrait for MockPaymentProvider {
        async fn create_subscription(
            &self,
            _: &str,
            _: &str,
            _: Option<serde_json::Value>,
        ) -> Result<SubscriptionData> {
            unimplemented!()
        }
        async fn cancel_subscription(&self, _: &str) -> Result<SubscriptionData> {
            unimplemented!()
        }
        async fn update_subscription(
            &self,
            _: &str,
            _: Option<serde_json::Value>,
        ) -> Result<SubscriptionData> {
            unimplemented!()
        }
        async fn verify_webhook(&self, _: &[u8], _: &str) -> Result<bool> {
            unimplemented!()
        }
        async fn process_webhook(&self, _: serde_json::Value) -> Result<WebhookEvent> {
            unimplemented!()
        }
        async fn get_health(&self) -> Result<HealthStatus> {
            unimplemented!()
        }
        async fn sync_webhook(&self, _: &str) -> Result<WebhookEvent> {
            unimplemented!()
        }
        async fn verify_payment(&self, _: &str) -> Result<SubscriptionData> {
            unimplemented!()
        }
    }

    impl ProviderFactory for MockProviderFactory {
        fn provider_type(&self) -> PaymentProvider {
            self.provider_type
        }

        fn create(&self, _config: ProviderConfig) -> Box<dyn PaymentProviderTrait> {
            Box::new(MockPaymentProvider)
        }
    }

    fn register_test_providers(providers: &[PaymentProvider]) {
        let mut registry = get_provider_registry_mut();
        for &provider in providers {
            if !registry.is_registered(provider) {
                registry.register(Arc::new(MockProviderFactory {
                    provider_type: provider,
                }));
            }
        }
    }

    #[test]
    fn test_payment_provider_from_str() {
        assert_eq!(
            "stripe".parse::<PaymentProvider>().unwrap(),
            PaymentProvider::Stripe
        );
        assert_eq!(
            "paddle".parse::<PaymentProvider>().unwrap(),
            PaymentProvider::Paddle
        );
        assert!("invalid".parse::<PaymentProvider>().is_err());
    }

    #[test]
    fn test_resolve_provider_product_override() {
        register_test_providers(&[PaymentProvider::Stripe, PaymentProvider::Paddle]);
        let resolver = HybridPaymentsResolver::new(HybridPaymentsConfig::default());
        let provider =
            resolver.resolve_provider("tenant1", "product1", Some("stripe"), Some("paddle"));
        assert_eq!(provider, Some(PaymentProvider::Paddle));
    }

    #[test]
    fn test_resolve_provider_tenant_default() {
        register_test_providers(&[PaymentProvider::Stripe]);
        let resolver = HybridPaymentsResolver::new(HybridPaymentsConfig::default());
        let provider = resolver.resolve_provider("tenant1", "product1", Some("stripe"), None);
        assert_eq!(provider, Some(PaymentProvider::Stripe));
    }

    #[test]
    fn test_resolve_provider_system_default() {
        register_test_providers(&[PaymentProvider::Stripe]);
        let resolver = HybridPaymentsResolver::new(HybridPaymentsConfig::default());
        let provider = resolver.resolve_provider("tenant1", "product1", None, None);
        assert_eq!(provider, Some(PaymentProvider::Stripe));
    }
}
