//! Test data factories using real domain models
//!
//! Provides factory functions that construct real domain models and insert them
//! into the test database using sqlx.
#![allow(dead_code)]

use std::ops::{Deref, DerefMut};

use chrono::{Duration, Utc};
use fake::{Fake, Faker};
use sqlx::PgPool;
use uuid::Uuid;

use sawabona_core::models::{Device, License, LicenseStatus, Plan, Product};

/// Test wrapper that pairs a `License` row with the plaintext key the test
/// just generated for it. Post-FU2 the row holds only `key_hash`, but tests
/// still need the plaintext to exercise validate / activate flows. The
/// wrapper Derefs to `License` so existing call sites keep using
/// `license.id`, `license.expires_at`, etc. without changes; the new
/// `license.key` field resolves to the plaintext directly on the wrapper.
pub struct TestLicense {
    pub license: License,
    pub key: String,
}

impl Deref for TestLicense {
    type Target = License;
    fn deref(&self) -> &License {
        &self.license
    }
}

impl DerefMut for TestLicense {
    fn deref_mut(&mut self) -> &mut License {
        &mut self.license
    }
}

/// Create a test product with random data
pub fn create_test_product() -> Product {
    Product {
        // Every product carries one: the column is mandatory, and a fixture
        // that could leave it empty would be testing a state the schema no
        // longer allows.
        key_slug: "tst".to_string(),
        // A product sells a KEY or a RIGHT, and the fixtures here are the
        // licence side. Added by `a5e6366`, which did not reach this file —
        // so every integration test of this crate has failed to compile since.
        issues_key: true,
        portal_configuration_id: None,
        id: Uuid::new_v4(),
        tenant_id: "deftnt".to_string(),
        name: Faker.fake::<String>(),
        description: Some(Faker.fake::<String>()),
        slug: Faker.fake::<String>(),
        is_active: true,
        version: "1.0.0".to_string(),
        require_gpv: false,
        packages: Vec::new(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

/// Insert a product into the test database and return it
pub async fn insert_test_product(pool: &PgPool) -> Result<Product, sqlx::Error> {
    let product = create_test_product();

    // `key_slug` is NOT NULL and this fixture predates it: `Product::new`
    // derives it from the slug, and the raw INSERT here silently dropped it, so
    // every test seeding a product died on a constraint rather than on whatever
    // it meant to assert. The production repository has always written it.
    sqlx::query(
        "INSERT INTO products (id, name, description, slug, key_slug, is_active, version, require_gpv, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)"
    )
    .bind(product.id)
    .bind(&product.name)
    .bind(&product.description)
    .bind(&product.slug)
    .bind(&product.key_slug)
    .bind(product.is_active)
    .bind(&product.version)
    .bind(product.require_gpv)
    .bind(product.created_at)
    .bind(product.updated_at)
    .execute(pool)
    .await?;

    Ok(product)
}

/// Create a test plan for a product
pub fn create_test_plan(product_id: Uuid) -> Plan {
    Plan {
        id: Uuid::new_v4(),
        name: "Test Plan".to_string(),
        description: Some("A test plan".to_string()),
        product_id,
        slug: "starter".to_string(),
        tier: "starter".to_string(),
        price_monthly: 999,
        price_annual: Some(9990),
        max_devices: Some(5),
        max_api_calls: Some(10000),
        is_active: true,
        device_capped: true,
        metadata: serde_json::json!({}),
        features: vec!["test-feature".to_string()],
        lease_ttl_secs: None,
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

/// Insert a plan into the test database and return it.
///
/// Idempotent on (product_id, tier): callers that chain helpers (e.g.
/// `insert_test_license_active` + `_expired` + `_revoked` on the same product)
/// would otherwise create several `"starter"` plans. This helper pre-checks and
/// returns the existing plan for (product_id, "starter") instead of inserting a
/// second one — it does not rely on any DB uniqueness (the legacy
/// `idx_plans_product_tier` was dropped; `slug` is the canonical per-product key).
pub async fn insert_test_plan(pool: &PgPool, product_id: Uuid) -> Result<Plan, sqlx::Error> {
    // `SELECT *`, not a hand-written column list.
    //
    // A hand-written column list that omits a column `Plan` has (e.g.
    // `device_capped`) fails this reuse path with `ColumnNotFound(...)` the
    // moment a second licence is made for the same product. The first call
    // inserts and never reads, so the bug appears only on the second, and the
    // error names a column rather than the query that forgot it.
    //
    // A column added to `Plan` must not require remembering this line.
    if let Some(existing) =
        sqlx::query_as::<_, Plan>("SELECT * FROM plans WHERE product_id = $1 AND tier = $2")
            .bind(product_id)
            .bind("starter")
            .fetch_optional(pool)
            .await?
    {
        return Ok(existing);
    }

    let plan = create_test_plan(product_id);

    sqlx::query(
        "INSERT INTO plans (id, name, description, product_id, slug, tier, price_monthly, price_annual, max_devices, max_api_calls, is_active, metadata, features, lease_ttl_secs, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)"
    )
    .bind(plan.id)
    .bind(&plan.name)
    .bind(&plan.description)
    .bind(plan.product_id)
    .bind(&plan.slug)
    .bind(plan.tier.to_string())
    .bind(plan.price_monthly)
    .bind(plan.price_annual)
    .bind(plan.max_devices)
    .bind(plan.max_api_calls)
    .bind(plan.is_active)
    .bind(&plan.metadata)
    .bind(&plan.features)
    .bind(plan.lease_ttl_secs)
    .bind(plan.created_at)
    .bind(plan.updated_at)
    .execute(pool)
    .await?;

    Ok(plan)
}

fn make_test_plaintext_key() -> String {
    format!("TEST-{}", Uuid::new_v4())
}

/// Create an active test license bundled with its plaintext.
pub fn create_test_license_active(product_id: Uuid, plan_id: Uuid) -> TestLicense {
    let key = make_test_plaintext_key();
    let license = License {
        id: Uuid::new_v4(),
        tenant_id: "deftnt".to_string(),
        key_hash: License::hash_plaintext(&key),
        product_id,
        plan_id,
        status: LicenseStatus::Active,
        issued_at: Utc::now(),
        expires_at: Utc::now() + Duration::days(365),
        max_activations: 5,
        current_activations: 0,
        device_capped: true,
        scope: Vec::new(),
        metadata: Default::default(),
        quantity: None,
        environment: "live".to_string(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    };
    TestLicense { license, key }
}

/// Create an expired test license bundled with its plaintext.
pub fn create_test_license_expired(product_id: Uuid, plan_id: Uuid) -> TestLicense {
    let key = make_test_plaintext_key();
    let license = License {
        id: Uuid::new_v4(),
        tenant_id: "deftnt".to_string(),
        key_hash: License::hash_plaintext(&key),
        product_id,
        plan_id,
        status: LicenseStatus::Expired,
        issued_at: Utc::now() - Duration::days(400),
        expires_at: Utc::now() - Duration::days(35),
        max_activations: 5,
        current_activations: 0,
        device_capped: true,
        scope: Vec::new(),
        metadata: Default::default(),
        quantity: None,
        environment: "live".to_string(),
        created_at: Utc::now() - Duration::days(400),
        updated_at: Utc::now() - Duration::days(35),
    };
    TestLicense { license, key }
}

/// Create a revoked test license bundled with its plaintext.
pub fn create_test_license_revoked(product_id: Uuid, plan_id: Uuid) -> TestLicense {
    let key = make_test_plaintext_key();
    let license = License {
        id: Uuid::new_v4(),
        tenant_id: "deftnt".to_string(),
        key_hash: License::hash_plaintext(&key),
        product_id,
        plan_id,
        status: LicenseStatus::Revoked,
        issued_at: Utc::now() - Duration::days(100),
        expires_at: Utc::now() + Duration::days(265),
        max_activations: 5,
        current_activations: 0,
        device_capped: true,
        scope: Vec::new(),
        metadata: Default::default(),
        quantity: None,
        environment: "live".to_string(),
        created_at: Utc::now() - Duration::days(100),
        updated_at: Utc::now(),
    };
    TestLicense { license, key }
}

/// Insert an active license into the test database.
/// Automatically creates a plan for the product to satisfy FK constraints.
pub async fn insert_test_license_active(
    pool: &PgPool,
    product_id: Uuid,
) -> Result<TestLicense, sqlx::Error> {
    let plan = insert_test_plan(pool, product_id).await?;
    let test_license = create_test_license_active(product_id, plan.id);
    insert_license(pool, &test_license.license).await?;
    Ok(test_license)
}

/// Insert an expired license into the test database.
/// Automatically creates a plan for the product to satisfy FK constraints.
pub async fn insert_test_license_expired(
    pool: &PgPool,
    product_id: Uuid,
) -> Result<TestLicense, sqlx::Error> {
    let plan = insert_test_plan(pool, product_id).await?;
    let test_license = create_test_license_expired(product_id, plan.id);
    insert_license(pool, &test_license.license).await?;
    Ok(test_license)
}

/// Insert a revoked license into the test database.
/// Automatically creates a plan for the product to satisfy FK constraints.
pub async fn insert_test_license_revoked(
    pool: &PgPool,
    product_id: Uuid,
) -> Result<TestLicense, sqlx::Error> {
    let plan = insert_test_plan(pool, product_id).await?;
    let test_license = create_test_license_revoked(product_id, plan.id);
    insert_license(pool, &test_license.license).await?;
    Ok(test_license)
}

/// Helper to insert a license into the database
async fn insert_license(pool: &PgPool, license: &License) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO licenses (id, tenant_id, key_hash, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"
    )
    .bind(license.id)
    .bind(&license.tenant_id)
    .bind(&license.key_hash)
    .bind(license.product_id)
    .bind(license.plan_id)
    .bind(license.status.to_string())
    .bind(license.issued_at)
    .bind(license.expires_at)
    .bind(license.max_activations)
    .bind(license.current_activations)
    .bind(license.created_at)
    .bind(license.updated_at)
    .execute(pool)
    .await?;

    Ok(())
}

/// Create a test device
pub fn create_test_device(license_id: Uuid) -> Device {
    Device {
        id: Uuid::new_v4(),
        tenant_id: "deftnt".to_string(),
        license_id,
        name: Faker.fake::<String>(),
        fingerprint: format!("fingerprint-{}", Uuid::new_v4()),
        device_type: "desktop".to_string(),
        os: Some("Linux".to_string()),
        os_version: Some("5.10.0".to_string()),
        ip_address: Some("192.168.1.1".to_string()),
        is_active: true,
        last_seen_at: Utc::now(),
        created_at: Utc::now(),
        updated_at: Utc::now(),
    }
}

/// Insert a device into the test database
pub async fn insert_test_device(pool: &PgPool, license_id: Uuid) -> Result<Device, sqlx::Error> {
    let device = create_test_device(license_id);

    sqlx::query(
        "INSERT INTO devices (id, tenant_id, license_id, name, fingerprint, device_type, os, os_version, ip_address, is_active, last_seen_at, created_at, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)"
    )
    .bind(device.id)
    .bind(&device.tenant_id)
    .bind(device.license_id)
    .bind(&device.name)
    .bind(&device.fingerprint)
    .bind(&device.device_type)
    .bind(&device.os)
    .bind(&device.os_version)
    .bind(&device.ip_address)
    .bind(device.is_active)
    .bind(device.last_seen_at)
    .bind(device.created_at)
    .bind(device.updated_at)
    .execute(pool)
    .await?;

    Ok(device)
}
