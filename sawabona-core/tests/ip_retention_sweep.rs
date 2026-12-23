//! The hourly sweep that blanks stale IP addresses has to actually blank them.
//!
//! It named a table that a migration had renamed. `validation_logs` became
//! `license_audit_log` and `validated_at` became `occurred_at`; the sweep kept
//! the old names, so on any correctly migrated database it raised `relation
//! "validation_logs" does not exist` and returned before touching the audit
//! rows. Addresses in the audit log were never redacted.
//!
//! Two things hid it. The failure was one warning line an hour, reading
//! "Hygiene sweep of stale IP addresses failed" and nothing else. And the
//! migration re-created `validation_logs` on its second run — `IF NOT EXISTS`
//! asks whether the NAME is taken, and after a rename it is free — so a
//! developer's database, migrated more than once, had an empty table under the
//! old name and the sweep ran green against it.
//!
//! Found on 2026-08-28 by CI, on a database migrated exactly once. Before that
//! the tests here asserted the same wrong names the sweep used, and passed.

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;

use sawabona_core::db::repositories::{
    redact_stale_ip_addresses, DeviceRepository, LicenseRepository, PlanRepository,
};
use sawabona_core::models::{Device, License, Plan};

/// A device whose last sighting is `age_days` old, carrying an address.
async fn seed_device(pool: &sqlx::PgPool, age_days: i64, ip: &str) -> Device {
    let product = insert_test_product(pool).await.expect("product");
    let plan = Plan::new("Pro".to_string(), product.id, "pro", 0);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let lic = License::new("IP-SWEEP-KEY", product.id, plan.id, 5, 365);
    LicenseRepository::create(pool, &lic)
        .await
        .expect("license");

    let mut device = Device::new(
        lic.id,
        "workstation".to_string(),
        "fingerprint-1".to_string(),
        "desktop".to_string(),
    );
    device.ip_address = Some(ip.to_string());
    DeviceRepository::create(pool, &device)
        .await
        .expect("device");

    sqlx::query(
        "UPDATE devices SET last_seen_at = NOW() - ($1 || ' days')::interval WHERE id = $2",
    )
    .bind(age_days.to_string())
    .bind(device.id)
    .execute(pool)
    .await
    .expect("age the device");
    device
}

async fn device_ip(pool: &sqlx::PgPool, id: uuid::Uuid) -> Option<String> {
    let row: (Option<String>,) = sqlx::query_as("SELECT ip_address FROM devices WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read the device");
    row.0
}

#[tokio::test]
#[serial]
async fn the_sweep_runs_at_all() {
    // The regression, stated plainly: it returned an error every time, so
    // asserting the count is asserting the fix.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    seed_device(&pool, 400, "203.0.113.9").await;

    let result = redact_stale_ip_addresses(&pool, 30).await;

    assert!(
        result.is_ok(),
        "the sweep raised instead of running: {:?}",
        result.err()
    );
}

#[tokio::test]
#[serial]
async fn a_stale_address_is_blanked() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let device = seed_device(&pool, 400, "203.0.113.9").await;

    let redacted = redact_stale_ip_addresses(&pool, 30).await.expect("sweep");

    assert!(redacted >= 1);
    assert_eq!(device_ip(&pool, device.id).await, None);
}

#[tokio::test]
#[serial]
async fn a_recent_address_is_left_alone() {
    // Retention is a window, not a purge: an address inside it is still
    // needed, and blanking it would lose the very thing it is kept for.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let device = seed_device(&pool, 1, "203.0.113.10").await;

    redact_stale_ip_addresses(&pool, 30).await.expect("sweep");

    assert_eq!(
        device_ip(&pool, device.id).await,
        Some("203.0.113.10".to_string())
    );
}

/// One audit row of the given age, carrying an address and a user agent.
async fn seed_audit_row(pool: &sqlx::PgPool, age_days: i64) -> uuid::Uuid {
    let id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO license_audit_log (id, succeeded, occurred_at, ip_address, user_agent) \
         VALUES ($1, true, NOW() - ($2 || ' days')::interval, '203.0.113.11', 'curl/8.5.0')",
    )
    .bind(id)
    .bind(age_days.to_string())
    .execute(pool)
    .await
    .expect("audit row");
    id
}

async fn audit_identity(pool: &sqlx::PgPool, id: uuid::Uuid) -> (Option<String>, Option<String>) {
    sqlx::query_as("SELECT ip_address, user_agent FROM license_audit_log WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("read the audit row")
}

#[tokio::test]
#[serial]
async fn a_stale_audit_row_loses_its_address_and_its_user_agent_and_stays() {
    // The address went and the user agent stayed, for ever: half of what
    // identifies a machine, kept beside a row that had been "redacted".
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let stale = seed_audit_row(&pool, 400).await;
    let recent = seed_audit_row(&pool, 1).await;

    redact_stale_ip_addresses(&pool, 30).await.expect("sweep");

    assert_eq!(audit_identity(&pool, stale).await, (None, None));
    assert_eq!(
        audit_identity(&pool, recent).await,
        (
            Some("203.0.113.11".to_string()),
            Some("curl/8.5.0".to_string())
        )
    );
}

#[tokio::test]
#[serial]
async fn every_table_it_names_exists() {
    // The defect was a column name, and a column name is not something a
    // caller can see. This asks the database directly, for each pair the
    // sweep uses, so a rename anywhere fails here rather than in production
    // an hour later.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    for (table, column) in [
        ("devices", "last_seen_at"),
        ("license_audit_log", "occurred_at"),
    ] {
        let found: (i64,) = sqlx::query_as(
            "SELECT count(*) FROM information_schema.columns \
             WHERE table_name = $1 AND column_name = $2",
        )
        .bind(table)
        .bind(column)
        .fetch_one(&pool)
        .await
        .expect("introspect");

        assert_eq!(found.0, 1, "{table}.{column} is not there");
    }

    // The old names must be gone, not merely unused: a `validation_logs` left
    // standing beside `license_audit_log` is how the sweep read a table nobody
    // writes to and reported success.
    let absent: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM information_schema.tables \
         WHERE table_schema = 'public' AND table_name = 'validation_logs'",
    )
    .fetch_one(&pool)
    .await
    .expect("introspect");

    assert_eq!(absent.0, 0, "validation_logs still exists after the rename");
}
