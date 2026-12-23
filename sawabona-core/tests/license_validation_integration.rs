//! Integration tests for license validation against real database
//!
//! Tests the LicenseService with real domain models and database operations.
//! Covers active, expired, revoked, and device-bound licenses.
//! Uses production workflow: validate(key) with DB lookup and validation.

mod common;

use chrono::Utc;
use common::db::TestDatabase;
use common::fixtures::*;
use sawabona_core::services::license::LicenseService;
use serial_test::serial;

#[tokio::test]
#[serial]
async fn test_license_validation_active() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Create test data
    let product = insert_test_product(&pool)
        .await
        .expect("Failed to insert product");
    let license = insert_test_license_active(&pool, product.id)
        .await
        .expect("Failed to insert license");

    // Verify license was inserted
    let fetched: (String,) = sqlx::query_as("SELECT status FROM licenses WHERE id = $1")
        .bind(license.id)
        .fetch_one(&pool)
        .await
        .expect("Failed to fetch license");

    assert_eq!(fetched.0, "active");

    // Validate license using production workflow: validate(key)
    let service = LicenseService::new(pool).with_jwt_secret("test-jwt-secret".to_string());
    let result = service.validate(&license.key).await;

    // Assert validation succeeds for active license
    assert!(result.is_valid, "Active license should be valid");
    assert_eq!(result.license_id, Some(license.id));
    assert_eq!(result.message, "License is valid");

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_license_validation_expired() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Create test data
    let product = insert_test_product(&pool)
        .await
        .expect("Failed to insert product");
    let license = insert_test_license_expired(&pool, product.id)
        .await
        .expect("Failed to insert license");

    // Verify license status is expired
    let fetched: (String,) = sqlx::query_as("SELECT status FROM licenses WHERE id = $1")
        .bind(license.id)
        .fetch_one(&pool)
        .await
        .expect("Failed to fetch license");

    assert_eq!(fetched.0, "expired");
    assert!(license.expires_at < Utc::now());

    // Validate license using production workflow: validate(key)
    let service = LicenseService::new(pool).with_jwt_secret("test-jwt-secret".to_string());
    let result = service.validate(&license.key).await;

    // Assert validation fails for expired license
    assert!(!result.is_valid, "Expired license should be invalid");
    assert!(result.message.contains("expired") || result.message.contains("Expired"));

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_license_validation_revoked() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Create test data
    let product = insert_test_product(&pool)
        .await
        .expect("Failed to insert product");
    let license = insert_test_license_revoked(&pool, product.id)
        .await
        .expect("Failed to insert license");

    // Verify license status is revoked
    let fetched: (String,) = sqlx::query_as("SELECT status FROM licenses WHERE id = $1")
        .bind(license.id)
        .fetch_one(&pool)
        .await
        .expect("Failed to fetch license");

    assert_eq!(fetched.0, "revoked");

    // Validate license using production workflow: validate(key)
    let service = LicenseService::new(pool).with_jwt_secret("test-jwt-secret".to_string());
    let result = service.validate(&license.key).await;

    // Assert validation fails for revoked license
    assert!(!result.is_valid, "Revoked license should be invalid");
    assert!(result.message.contains("Revoked"));

    db.teardown().await;
}

// `test_license_validation_revoked_with_cache` stood here. It wrote
// `revoked:<id>` into Redis and expected `validate` to refuse a licence the
// database still called active — the one behaviour the Redis revocation cache
// provided. No HTTP route calls `validate`, nothing ever gave it a Redis
// handle, and the cache is gone; a test for it would now be a test of nothing.
// What refuses a revoked licence on the real path is its row status, which
// `test_license_validation_revoked` above covers, and the tombstone table,
// covered in `revoked_key_tombstone_tests.rs`.

#[tokio::test]
#[serial]
async fn test_license_validation_with_device_binding() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Create test data
    let product = insert_test_product(&pool)
        .await
        .expect("Failed to insert product");
    let license = insert_test_license_active(&pool, product.id)
        .await
        .expect("Failed to insert license");
    let device = insert_test_device(&pool, license.id)
        .await
        .expect("Failed to insert device");

    // Verify device was inserted and bound to license
    let fetched: (String,) = sqlx::query_as("SELECT fingerprint FROM devices WHERE id = $1")
        .bind(device.id)
        .fetch_one(&pool)
        .await
        .expect("Failed to fetch device");

    assert_eq!(fetched.0, device.fingerprint);

    // Validate license using production workflow: validate(key)
    let service = LicenseService::new(pool).with_jwt_secret("test-jwt-secret".to_string());
    let result = service.validate(&license.key).await;

    // Assert validation succeeds for active license with bound device
    assert!(
        result.is_valid,
        "Active license with bound device should be valid"
    );
    assert_eq!(result.license_id, Some(license.id));

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_license_validation_multiple_licenses() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Create test data
    let product = insert_test_product(&pool)
        .await
        .expect("Failed to insert product");

    // Insert multiple licenses with different statuses
    let active = insert_test_license_active(&pool, product.id)
        .await
        .expect("Failed to insert active license");
    let expired = insert_test_license_expired(&pool, product.id)
        .await
        .expect("Failed to insert expired license");
    let revoked = insert_test_license_revoked(&pool, product.id)
        .await
        .expect("Failed to insert revoked license");

    // Verify all licenses were inserted
    let count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM licenses WHERE product_id = $1")
        .bind(product.id)
        .fetch_one(&pool)
        .await
        .expect("Failed to count licenses");

    assert_eq!(count.0, 3);

    // Validate each license using production workflow: validate(key)
    let service = LicenseService::new(pool).with_jwt_secret("test-jwt-secret".to_string());

    // Active license should be valid
    let active_result = service.validate(&active.key).await;
    assert!(active_result.is_valid, "Active license should be valid");

    // Expired license should be invalid
    let expired_result = service.validate(&expired.key).await;
    assert!(
        !expired_result.is_valid,
        "Expired license should be invalid"
    );

    // Revoked license should be invalid
    let revoked_result = service.validate(&revoked.key).await;
    assert!(
        !revoked_result.is_valid,
        "Revoked license should be invalid"
    );

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_license_validation_concurrent_requests() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Create test data
    let product = insert_test_product(&pool)
        .await
        .expect("Failed to insert product");
    let license = insert_test_license_active(&pool, product.id)
        .await
        .expect("Failed to insert license");

    // Spawn multiple concurrent validation tasks using production workflow
    let mut handles = vec![];
    for _ in 0..5 {
        let license_key = license.key.clone();
        let pool_clone = pool.clone();
        let handle = tokio::spawn(async move {
            let service =
                LicenseService::new(pool_clone).with_jwt_secret("test-jwt-secret".to_string());
            service.validate(&license_key).await
        });
        handles.push(handle);
    }

    // Wait for all tasks to complete and verify consistency
    for handle in handles {
        let result = handle.await.expect("Task panicked");
        assert!(result.is_valid, "Concurrent validation should succeed");
        assert_eq!(result.license_id, Some(license.id));
    }

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_license_validation_product_mismatch() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Create test data
    let product1 = insert_test_product(&pool)
        .await
        .expect("Failed to insert product 1");
    let _product2 = insert_test_product(&pool)
        .await
        .expect("Failed to insert product 2");
    let license = insert_test_license_active(&pool, product1.id)
        .await
        .expect("Failed to insert license");

    // Validate license using production workflow: validate(key)
    // Note: validate(key) doesn't check product_id since it's a key-based lookup
    // The license will be valid as long as it's active and not expired
    let service = LicenseService::new(pool).with_jwt_secret("test-jwt-secret".to_string());
    let result = service.validate(&license.key).await;

    // Assert validation succeeds - product mismatch is not checked in validate(key)
    // Product mismatch would be checked at the application layer
    assert!(
        result.is_valid,
        "License should be valid when looked up by key"
    );
    assert_eq!(result.license_id, Some(license.id));

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_license_repository_pagination_and_count() {
    use chrono::Duration;
    use sawabona_core::db::repositories::LicenseRepository;
    use sawabona_core::models::License;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("insert product");
    // Direct sqlx seeding instead of insert_test_license_*. The
    // high-level fixtures create one tier="starter" plan per call,
    // which the (product_id, tier) UNIQUE index rejects after the
    // first row. We need many licenses against a single plan, so we
    // insert the plan once via the public fixture, then rows via raw
    // SQL. Active rows are stamped with newer created_at than revoked
    // ones to make list_paginated's `ORDER BY created_at DESC`
    // ranking deterministic in this test's assertions.
    let plan = insert_test_plan(&pool, product.id)
        .await
        .expect("insert plan");
    let now = Utc::now();
    for i in 0..2 {
        let id = uuid::Uuid::new_v4();
        let plaintext = format!("PAGINATION-REVOKED-{}", id);
        let key_hash = License::hash_plaintext(&plaintext);
        let created_at = now - Duration::seconds(1000 + i);
        sqlx::query(
            "INSERT INTO licenses (id, tenant_id, key_hash, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at) \
             VALUES ($1, 'deftnt', $2, $3, $4, 'revoked', $5, $6, 5, 0, $5, $5)"
        )
        .bind(id)
        .bind(&key_hash)
        .bind(product.id)
        .bind(plan.id)
        .bind(created_at)
        .bind(created_at + Duration::days(365))
        .execute(&pool)
        .await
        .expect("seed revoked");
    }
    for i in 0..5 {
        let id = uuid::Uuid::new_v4();
        let plaintext = format!("PAGINATION-ACTIVE-{}", id);
        let key_hash = License::hash_plaintext(&plaintext);
        let created_at = now - Duration::seconds(100 + i);
        sqlx::query(
            "INSERT INTO licenses (id, tenant_id, key_hash, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at) \
             VALUES ($1, 'deftnt', $2, $3, $4, 'active', $5, $6, 5, 0, $5, $5)"
        )
        .bind(id)
        .bind(&key_hash)
        .bind(product.id)
        .bind(plan.id)
        .bind(created_at)
        .bind(created_at + Duration::days(365))
        .execute(&pool)
        .await
        .expect("seed active");
    }

    // Total counts
    let total_unfiltered = LicenseRepository::count(&pool, "live", None, None, None)
        .await
        .unwrap();
    assert_eq!(total_unfiltered, 7);
    let total_active = LicenseRepository::count(&pool, "live", Some("active"), None, None)
        .await
        .unwrap();
    assert_eq!(total_active, 5);
    let total_revoked = LicenseRepository::count(&pool, "live", Some("revoked"), None, None)
        .await
        .unwrap();
    assert_eq!(total_revoked, 2);
    // Case-insensitive
    let total_active_caps = LicenseRepository::count(&pool, "live", Some("ACTIVE"), None, None)
        .await
        .unwrap();
    assert_eq!(total_active_caps, 5);
    // Unknown status → 0
    let total_unknown = LicenseRepository::count(&pool, "live", Some("nope"), None, None)
        .await
        .unwrap();
    assert_eq!(total_unknown, 0);

    // Cursor-based pagination over the 5 active rows with limit=3:
    //   page1 → 3 rows  (cursor=None)
    //   page2 → 2 rows  (cursor from last row of page1)
    //   page3 → 0 rows  (cursor from last row of page2 — listing drained)
    // Cursor tuple is (created_at, id) of the boundary row; rows
    // strictly after this in (created_at DESC, id DESC) order come next.
    let page1 =
        LicenseRepository::list_paginated(&pool, "live", Some("active"), None, None, 3, None)
            .await
            .unwrap();
    let cursor1 = page1.last().map(|l| (l.license.created_at, l.license.id));
    let page2 =
        LicenseRepository::list_paginated(&pool, "live", Some("active"), None, None, 3, cursor1)
            .await
            .unwrap();
    let cursor2 = page2.last().map(|l| (l.license.created_at, l.license.id));
    let page3 =
        LicenseRepository::list_paginated(&pool, "live", Some("active"), None, None, 3, cursor2)
            .await
            .unwrap();
    assert_eq!(page1.len(), 3);
    assert_eq!(page2.len(), 2);
    assert_eq!(page3.len(), 0);
    // All on the active pages must actually be active
    for l in page1.iter().chain(page2.iter()) {
        assert!(matches!(
            l.license.status,
            sawabona_core::models::LicenseStatus::Active
        ));
    }
    // Pages must not overlap
    let mut all_ids: Vec<_> = page1
        .iter()
        .chain(page2.iter())
        .map(|l| l.license.id)
        .collect();
    all_ids.sort();
    let unique = all_ids
        .iter()
        .collect::<std::collections::HashSet<_>>()
        .len();
    assert_eq!(unique, all_ids.len(), "paginated rows must not overlap");

    // Cursor stability under concurrent insert at the head: insert a
    // brand-new active row AFTER capturing cursor1. Walking from
    // cursor1 must still yield the original page2 — the rest of the
    // stream untouched. This is the property cursor pagination has
    // and offset pagination does not.
    let new_id = uuid::Uuid::new_v4();
    let new_plaintext = format!("PAGINATION-CONCURRENT-{}", new_id);
    let new_hash = License::hash_plaintext(&new_plaintext);
    let new_created = Utc::now();
    sqlx::query(
        "INSERT INTO licenses (id, tenant_id, key_hash, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at) \
         VALUES ($1, 'deftnt', $2, $3, $4, 'active', $5, $6, 5, 0, $5, $5)"
    )
    .bind(new_id)
    .bind(&new_hash)
    .bind(product.id)
    .bind(plan.id)
    .bind(new_created)
    .bind(new_created + Duration::days(365))
    .execute(&pool)
    .await
    .expect("seed concurrent insert");
    let page2_after_insert =
        LicenseRepository::list_paginated(&pool, "live", Some("active"), None, None, 3, cursor1)
            .await
            .unwrap();
    let page2_ids: std::collections::HashSet<_> = page2.iter().map(|l| l.license.id).collect();
    let page2_after_ids: std::collections::HashSet<_> =
        page2_after_insert.iter().map(|l| l.license.id).collect();
    assert_eq!(
        page2_ids, page2_after_ids,
        "cursor-paginated page2 must be stable across head-of-list inserts"
    );

    db.teardown().await;
}

/// The management plane (count + list) is scoped to a single environment:
/// a "test" license never leaks into a "live" listing and vice-versa. This
/// is the guarantee the `environment` column exists to provide — the key is
/// hash-only (FU2), so the environment can't be recovered from it and must be
/// stored explicitly.
#[tokio::test]
#[serial]
async fn test_license_repository_environment_scoping() {
    use sawabona_core::db::repositories::LicenseRepository;
    use sawabona_core::models::License;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("insert product");
    let plan = insert_test_plan(&pool, product.id)
        .await
        .expect("insert plan");
    let now = Utc::now();

    // Seed 2 live + 1 test license against the same product/plan.
    for (env, tag) in [("live", "L1"), ("live", "L2"), ("test", "T1")] {
        let id = uuid::Uuid::new_v4();
        let key_hash = License::hash_plaintext(&format!("ENV-{}-{}", tag, id));
        sqlx::query(
            "INSERT INTO licenses (id, tenant_id, key_hash, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at, environment) \
             VALUES ($1, 'deftnt', $2, $3, $4, 'active', $5, $6, 5, 0, $5, $5, $7)"
        )
        .bind(id)
        .bind(&key_hash)
        .bind(product.id)
        .bind(plan.id)
        .bind(now)
        .bind(now + chrono::Duration::days(365))
        .bind(env)
        .execute(&pool)
        .await
        .expect("seed env license");
    }

    // Counts are scoped per environment.
    assert_eq!(
        LicenseRepository::count(&pool, "live", None, None, None)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        LicenseRepository::count(&pool, "test", None, None, None)
            .await
            .unwrap(),
        1
    );

    // Listings never cross the boundary.
    let live = LicenseRepository::list_paginated(&pool, "live", None, None, None, 50, None)
        .await
        .unwrap();
    let test = LicenseRepository::list_paginated(&pool, "test", None, None, None, 50, None)
        .await
        .unwrap();
    assert_eq!(live.len(), 2);
    assert_eq!(test.len(), 1);
    assert!(live.iter().all(|l| l.license.environment == "live"));
    assert!(test.iter().all(|l| l.license.environment == "test"));

    db.teardown().await;
}

/// Plan `features` (a Postgres `TEXT[]`) round-trips through create + read,
/// and `Plan::entitlements()` projects features + limit columns correctly.
/// This is the part most likely to break silently — the `Vec<String>` ↔
/// `text[]` sqlx mapping — so it gets a real-DB test.
#[tokio::test]
#[serial]
async fn test_plan_features_roundtrip_and_entitlements() {
    use sawabona_core::db::repositories::PlanRepository;
    use sawabona_core::models::Plan;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("insert product");

    let plan = Plan::new("Pro".to_string(), product.id, "pro-entitlements", 9999)
        .with_features(vec!["export".to_string(), "sso".to_string()])
        .with_device_limit(25)
        .with_api_limit(100_000);
    PlanRepository::create(&pool, &plan)
        .await
        .expect("create plan");

    let fetched = PlanRepository::get_by_id(&pool, plan.id)
        .await
        .expect("get plan")
        .expect("plan exists");

    // text[] survives the round-trip, order preserved.
    assert_eq!(
        fetched.features,
        vec!["export".to_string(), "sso".to_string()]
    );

    let ent = fetched.entitlements();
    assert_eq!(ent.features, vec!["export".to_string(), "sso".to_string()]);
    assert_eq!(ent.limits.devices, Some(25));
    assert_eq!(ent.limits.api_calls_month, Some(100_000));

    db.teardown().await;
}

/// The lease reaper releases stale seats ONLY on floating plans (those with a
/// `lease_ttl_secs`), decrements the parent license's `current_activations`,
/// and leaves named-device plans (no lease TTL) completely untouched — even
/// when their device is just as stale. This is the core floating-vs-named
/// guarantee.
#[tokio::test]
#[serial]
async fn test_lease_reaper_releases_floating_not_named() {
    use chrono::Duration;
    use sawabona_core::db::repositories::{DeviceRepository, LicenseRepository, PlanRepository};
    use sawabona_core::models::{Device, License, Plan};

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let stale = Utc::now() - Duration::seconds(3600);

    // Helper: plan (floating or named) + license (1 seat used) + a stale device.
    async fn seed(
        pool: &sqlx::PgPool,
        product_id: uuid::Uuid,
        tier: &str,
        lease_ttl: Option<i64>,
        stale_at: chrono::DateTime<Utc>,
    ) -> (License, Device) {
        let mut plan = Plan::new(format!("Plan {tier}"), product_id, tier, 0);
        if let Some(ttl) = lease_ttl {
            plan = plan.with_lease_ttl(ttl);
        }
        PlanRepository::create(pool, &plan).await.expect("plan");
        let mut lic = License::new(&format!("LEASE-{tier}-key"), product_id, plan.id, 5, 365);
        lic.current_activations = 1;
        LicenseRepository::create(pool, &lic)
            .await
            .expect("license");
        let mut dev = Device::new(
            lic.id,
            format!("dev-{tier}"),
            format!("fp-{tier}"),
            "server".to_string(),
        );
        dev.last_seen_at = stale_at;
        DeviceRepository::create(pool, &dev).await.expect("device");
        (lic, dev)
    }

    let (flic, fdev) = seed(&pool, product.id, "floating", Some(1), stale).await;
    let (nlic, ndev) = seed(&pool, product.id, "named", None, stale).await;

    let released = DeviceRepository::release_stale_floating_devices(&pool)
        .await
        .expect("reap");

    // Exactly the floating device was released.
    assert_eq!(released, vec![(fdev.id, flic.id)]);

    // Floating device now inactive; named device still active.
    let f_after = DeviceRepository::get_by_id(&pool, fdev.id)
        .await
        .unwrap()
        .unwrap();
    let n_after = DeviceRepository::get_by_id(&pool, ndev.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!f_after.is_active, "stale floating seat must be released");
    assert!(
        n_after.is_active,
        "named-device seat must survive indefinitely"
    );

    // Floating license counter decremented to 0; named untouched at 1.
    let flic_after = LicenseRepository::get_by_id(&pool, flic.id)
        .await
        .unwrap()
        .unwrap();
    let nlic_after = LicenseRepository::get_by_id(&pool, nlic.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(flic_after.current_activations, 0);
    assert_eq!(nlic_after.current_activations, 1);

    db.teardown().await;
}

/// Every replica runs the reaper. Two of them finding the same stale seat must
/// release it once: the second waited on the row lock, and released it again —
/// taking a second activation off a licence that had lost only one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn two_reapers_on_one_stale_seat_take_one_activation() {
    use chrono::Duration;
    use sawabona_core::db::repositories::{DeviceRepository, LicenseRepository, PlanRepository};
    use sawabona_core::models::{Device, License, Plan};

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Floating".to_string(), product.id, "race-floating", 0).with_lease_ttl(1);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    // Many rounds: the window is two statements wide, and one round may miss it.
    let mut licences = Vec::new();
    for round in 0..40 {
        let mut lic = License::new(&format!("RACE-{round}-key"), product.id, plan.id, 50, 365);
        lic.current_activations = 10;
        LicenseRepository::create(&pool, &lic)
            .await
            .expect("license");
        let mut dev = Device::new(
            lic.id,
            format!("race-{round}"),
            format!("fp-race-{round}"),
            "server".into(),
        );
        dev.last_seen_at = Utc::now() - Duration::seconds(3600);
        DeviceRepository::create(&pool, &dev).await.expect("device");
        licences.push(lic.id);
    }

    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let reap = |pool: sqlx::PgPool, barrier: std::sync::Arc<tokio::sync::Barrier>| async move {
        barrier.wait().await;
        DeviceRepository::release_stale_floating_devices(&pool)
            .await
            .expect("reap")
    };
    let (a, b) = tokio::join!(
        tokio::spawn(reap(pool.clone(), barrier.clone())),
        tokio::spawn(reap(pool.clone(), barrier.clone()))
    );
    let released = a.unwrap().len() + b.unwrap().len();

    for id in &licences {
        let after = LicenseRepository::get_by_id(&pool, *id)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            after.current_activations, 9,
            "one stale seat, one activation released — not one per reaper"
        );
    }
    assert_eq!(
        released,
        licences.len(),
        "each seat is released by exactly one reaper"
    );

    db.teardown().await;
}

/// A heartbeat bumps `last_seen_at` so the reaper spares the seat; an unknown
/// fingerprint touches nothing (returns false → client must re-activate).
#[tokio::test]
#[serial]
async fn test_heartbeat_keeps_floating_seat_alive() {
    use chrono::Duration;
    use sawabona_core::db::repositories::{DeviceRepository, LicenseRepository, PlanRepository};
    use sawabona_core::models::{Device, License, Plan};

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Floating".to_string(), product.id, "hb-floating", 0).with_lease_ttl(1);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    let lic = License::new("HB-key", product.id, plan.id, 5, 365);
    LicenseRepository::create(&pool, &lic)
        .await
        .expect("license");
    let mut dev = Device::new(
        lic.id,
        "hbdev".to_string(),
        "fp-hb".to_string(),
        "server".to_string(),
    );
    dev.last_seen_at = Utc::now() - Duration::seconds(3600); // would be stale
    DeviceRepository::create(&pool, &dev).await.expect("device");

    // Heartbeat the known device → touched; bumps last_seen_at to now.
    assert!(DeviceRepository::touch_heartbeat(&pool, lic.id, "fp-hb")
        .await
        .unwrap());
    // Unknown fingerprint → nothing touched.
    assert!(
        !DeviceRepository::touch_heartbeat(&pool, lic.id, "fp-unknown")
            .await
            .unwrap()
    );

    // Reaper now spares the freshly-heartbeat device.
    let released = DeviceRepository::release_stale_floating_devices(&pool)
        .await
        .expect("reap");
    assert!(
        released.iter().all(|(d, _)| *d != dev.id),
        "heartbeat must keep the seat alive"
    );
    let after = DeviceRepository::get_by_id(&pool, dev.id)
        .await
        .unwrap()
        .unwrap();
    assert!(after.is_active);

    db.teardown().await;
}

/// KILL-SWITCH: deactivating a product must make its licenses stop validating,
/// immediately, without touching the licenses themselves. This is what backs
/// "an ISV who stops paying can no longer protect its products": the
/// offboarding path flips products.is_active=false and every online validation
/// fails on the very next call.
#[tokio::test]
#[serial]
async fn deactivating_a_product_kills_its_licenses_at_once() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let product = insert_test_product(&pool).await.expect("product");
    let license = insert_test_license_active(&pool, product.id)
        .await
        .expect("license");
    let service = LicenseService::new(pool.clone()).with_jwt_secret("test-jwt-secret".to_string());

    // Active product → the license validates.
    let before = service.validate(&license.key).await;
    assert!(
        before.is_valid,
        "license of an active product must validate"
    );

    // The ISV stops paying → offboarding deactivates the product. The license
    // row is deliberately left untouched (status still 'active').
    sqlx::query("UPDATE products SET is_active = false WHERE id = $1")
        .bind(product.id)
        .execute(&pool)
        .await
        .expect("deactivate product");

    // Same key, same active license — now refused because the product is off.
    let after = service.validate(&license.key).await;
    assert!(
        !after.is_valid,
        "a deactivated product's license must not validate"
    );
    assert_eq!(after.message, "Product is deactivated");

    // And the license row was never mutated — the kill is upstream, not a
    // per-license revocation that could half-finish.
    let status: (String,) = sqlx::query_as("SELECT status FROM licenses WHERE id = $1")
        .bind(license.id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        status.0, "active",
        "the kill-switch must not rewrite licenses"
    );

    db.teardown().await;
}
