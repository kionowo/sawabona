//! Services module for Sawabona Core
//!
//! Contains business logic services for licensing, validation, device management, and payment processing.

pub mod catalog;
pub mod license;
pub mod payments;
pub mod stores;

pub use catalog::{create_product, effective_key_slug, validate_key_slug, NewProduct};
pub use license::{
    product_ineligibility, LicenseClaims, LicenseService, MultiVersionValidator,
    ProductIneligibility, ValidationMode, ValidationResult,
};
pub use payments::{
    get_provider_registry, initialize_payments, AccountPolicy, CheckoutParams, CheckoutSession,
    HealthStatus, HybridPaymentsConfig, HybridPaymentsResolver, InvoicePayment, PaymentProvider,
    PaymentProviderFactory, PaymentProviderTrait, PlanOffer, Proration, ProviderCapabilities,
    ProviderConfig, ProviderFactory, SubscriptionData, SubscriptionStatus, WebhookEndpointState,
    WebhookEvent, TENANT_METADATA_KEY, TENANT_SLUG_METADATA_KEY,
};
