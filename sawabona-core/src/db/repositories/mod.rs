//! Database repositories for domain models

pub mod branding_repository;
pub mod device_repository;
pub mod license_repository;
pub mod payment_repository;
pub mod pending_license_key_repository;
pub mod plan_repository;
pub mod plan_revision_repository;
pub mod product_plan_schema_repository;
pub mod product_repository;
pub mod quota_repository;
pub mod retention_repository;
pub mod revoked_key_repository;
pub mod signing_key_repository;
pub mod store_repository;
pub mod usage_right_repository;
pub mod webhook_repository;

pub use branding_repository::*;
pub use device_repository::DeviceRepository;
pub use license_repository::LicenseRepository;
pub use payment_repository::*;
pub use pending_license_key_repository::PendingLicenseKeyRepository;
pub use plan_repository::PlanRepository;
pub use plan_revision_repository::PlanRevisionRepository;
pub use product_plan_schema_repository::ProductPlanSchemaRepository;
pub use product_repository::ProductRepository;
pub use quota_repository::{QuotaOutcome, QuotaRepository};
pub use retention_repository::{
    count_rows, purge_license_audit_log, purge_quota_consumption_events,
};
pub use revoked_key_repository::RevokedKeyRepository;
pub use signing_key_repository::*;
pub use store_repository::{StoreProductMapping, StoreRepository};
pub use usage_right_repository::{SubscribedRight, UsageRightRepository};
pub use webhook_repository::{WebhookDeliveryRepository, WebhookEndpointRepository};
