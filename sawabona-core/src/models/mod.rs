//! Domain models for Sawabona
//!
//! Core entities: Tenant, License, Product, Plan, Device, Payment Integration, Validation Log, and Quota

pub mod device;
pub mod license;
pub mod payment_integration;
pub mod plan;
pub mod plan_revision;
pub mod product;
pub mod product_plan_schema;
pub mod quota;
pub mod tenant;
pub mod usage_right;
pub mod validation_log;
pub mod webhook;

pub use device::Device;
pub use license::{License, LicenseListing, LicenseStatus};
pub use payment_integration::{
    FlutterwaveConfig, MollieConfig, PaddleConfig, PawaPayConfig, PayPalConfig, StripeConfig,
    WebhookEventLog, LEGACY_PAYMENT_ACCOUNT, OWNER_PAYMENT_ACCOUNT, UNRECONCILED_PAYMENT_ACCOUNT,
};
pub use plan::{EntitlementLimits, Entitlements, Plan};
pub use plan_revision::PlanRevision;
pub use product::Product;
pub use product_plan_schema::ProductPlanSchema;
pub use quota::{calendar_month_bounds, QuotaConsumptionEvent, QuotaDecision};
pub use tenant::Tenant;
pub use usage_right::UsageRight;
pub use validation_log::ValidationLog;
pub use webhook::{WebhookDelivery, WebhookEndpoint, WebhookEvent, WebhookEventType};
