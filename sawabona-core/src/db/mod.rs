//! Database layer for Sawabona
//!
//! Provides SQLx-based database access with PostgreSQL support.

pub mod connection;
pub mod migrations;
pub mod repositories;

pub use connection::{create_pool, Database};
pub use migrations::run_migrations;
pub use repositories::{
    DeviceRepository, LicenseRepository, PendingLicenseKeyRepository, PlanRepository,
    ProductRepository, QuotaOutcome, QuotaRepository, RevokedKeyRepository,
};
