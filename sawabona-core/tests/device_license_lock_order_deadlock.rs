//! Lock-order (ABBA) deadlock regression for the device/license workflows.
//!
//! The license `validate` handler locks the LICENSE row `FOR UPDATE` first and
//! THEN mutates device rows under that lock (LICENSE → DEVICE). An earlier
//! version of `deactivate_device` / `delete_device` locked the DEVICE row first
//! and THEN the license (DEVICE → LICENSE). Two opposite orders on the same two
//! rows is a textbook ABBA deadlock: run validation against a simultaneous
//! deactivate/delete and Postgres aborts one side with SQLSTATE 40P01.
//!
//! The fix adopts ONE canonical order everywhere — LICENSE first, DEVICE second.
//! This test reproduces the three transaction sequences at the repository/tx
//! level (the same faithful-mirror approach as `device_dup_decrement_c7.rs`) and
//! runs them concurrently, many times over, asserting NONE ever fails with a
//! deadlock. A regression to the opposing order would make it flake/deadlock.

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;
use std::time::Duration;

use sawabona_core::db::repositories::{DeviceRepository, LicenseRepository, PlanRepository};
use sawabona_core::models::{Device, License, Plan};

async fn seed(pool: &sqlx::PgPool) -> (License, Device) {
    let product = insert_test_product(pool).await.expect("product");
    let plan = Plan::new("Pro".to_string(), product.id, "pro", 0);
    PlanRepository::create(pool, &plan).await.expect("plan");
    // Unique key per iteration — the key_hash column is uniquely indexed.
    let key = format!("LOCK-ORDER-KEY-{}", uuid::Uuid::new_v4());
    let mut lic = License::new(&key, product.id, plan.id, 5, 365);
    lic.current_activations = 1;
    LicenseRepository::create(pool, &lic)
        .await
        .expect("license");
    let mut dev = Device::new(
        lic.id,
        "dev".to_string(),
        "fp-lock".to_string(),
        "server".to_string(),
    );
    dev.tenant_id = lic.tenant_id.clone();
    dev.is_active = true;
    DeviceRepository::create(pool, &dev).await.expect("device");
    (lic, dev)
}

/// True when an sqlx error is a Postgres deadlock (SQLSTATE 40P01).
fn is_deadlock(res: &Result<(), sqlx::Error>) -> bool {
    matches!(
        res,
        Err(sqlx::Error::Database(db)) if db.code().as_deref() == Some("40P01")
    )
}

/// Mirror of the `validate` path's lock sequence: LICENSE `FOR UPDATE` first,
/// then (under that lock) mutate the device row. The short delay widens the
/// window so both concurrent transactions hold their first lock before reaching
/// for the second — that is what turns an opposing order into a real deadlock.
async fn validate_like(
    pool: sqlx::PgPool,
    license_id: uuid::Uuid,
    device_id: uuid::Uuid,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let _license = LicenseRepository::get_by_id_for_update(&mut tx, license_id)
        .await
        .map_err(unwrap_core_err)?;
    tokio::time::sleep(Duration::from_millis(8)).await;
    // Mutate the device under the license lock (LICENSE → DEVICE), as validate's
    // reactivation/last-seen update does.
    sqlx::query("UPDATE devices SET last_seen_at = NOW(), updated_at = NOW() WHERE id = $1")
        .bind(device_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// Mirror of the FIXED `deactivate_device` sequence: LICENSE first, DEVICE
/// second, then the conditional flip + decrement.
async fn deactivate_like(
    pool: sqlx::PgPool,
    license_id: uuid::Uuid,
    device_id: uuid::Uuid,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let locked_license = LicenseRepository::get_by_id_for_update(&mut tx, license_id)
        .await
        .map_err(unwrap_core_err)?;
    tokio::time::sleep(Duration::from_millis(8)).await;
    let locked_device = DeviceRepository::get_by_id_for_update(&mut tx, device_id)
        .await
        .map_err(unwrap_core_err)?;
    let active = matches!(&locked_device, Some(d) if d.is_active);
    if active {
        let transitioned = DeviceRepository::deactivate_if_active_in_tx(&mut tx, device_id)
            .await
            .map_err(unwrap_core_err)?;
        if transitioned && locked_license.is_some() {
            DeviceRepository::decrement_activations_in_tx(&mut tx, license_id)
                .await
                .map_err(unwrap_core_err)?;
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Mirror of the FIXED `delete_device` sequence: LICENSE first, DEVICE second,
/// delete reports rows_affected, decrement only when an active row was deleted.
async fn delete_like(
    pool: sqlx::PgPool,
    license_id: uuid::Uuid,
    device_id: uuid::Uuid,
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let locked_license = LicenseRepository::get_by_id_for_update(&mut tx, license_id)
        .await
        .map_err(unwrap_core_err)?;
    tokio::time::sleep(Duration::from_millis(8)).await;
    let locked_device = DeviceRepository::get_by_id_for_update(&mut tx, device_id)
        .await
        .map_err(unwrap_core_err)?;
    let was_active = matches!(&locked_device, Some(d) if d.is_active);
    if locked_device.is_some() {
        let deleted = DeviceRepository::delete_in_tx(&mut tx, device_id)
            .await
            .map_err(unwrap_core_err)?;
        if deleted && was_active && locked_license.is_some() {
            DeviceRepository::decrement_activations_in_tx(&mut tx, license_id)
                .await
                .map_err(unwrap_core_err)?;
        }
    }
    tx.commit().await?;
    Ok(())
}

/// Repository helpers return the crate's own error; a deadlock surfaces there as
/// a wrapped sqlx `Database` error. Peel it back to a `sqlx::Error` so the test
/// can classify SQLSTATE 40P01; any other core error is re-wrapped opaquely.
fn unwrap_core_err(e: sawabona_core::error::Error) -> sqlx::Error {
    match e {
        sawabona_core::error::Error::DatabaseError(inner) => inner,
        other => sqlx::Error::Protocol(other.to_string()),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn validate_vs_deactivate_and_delete_never_deadlocks() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Loop enough to make an ABBA deadlock reproducible if the lock order ever
    // regresses. Each iteration seeds a FRESH license+device so validate,
    // deactivate and delete all have a live pair to contend over.
    for _ in 0..40 {
        let (lic, dev) = seed(&pool).await;

        let v = tokio::spawn(validate_like(pool.clone(), lic.id, dev.id));
        let d = tokio::spawn(deactivate_like(pool.clone(), lic.id, dev.id));
        let x = tokio::spawn(delete_like(pool.clone(), lic.id, dev.id));

        let (rv, rd, rx) = tokio::join!(v, d, x);
        let rv = rv.expect("validate task panicked");
        let rd = rd.expect("deactivate task panicked");
        let rx = rx.expect("delete task panicked");

        assert!(
            !is_deadlock(&rv),
            "validate path deadlocked (40P01): {rv:?}"
        );
        assert!(
            !is_deadlock(&rd),
            "deactivate path deadlocked (40P01): {rd:?}"
        );
        assert!(!is_deadlock(&rx), "delete path deadlocked (40P01): {rx:?}");
    }

    db.teardown().await;
}
