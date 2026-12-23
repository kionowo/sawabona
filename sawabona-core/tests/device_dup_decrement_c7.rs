//! C7: two concurrent DUPLICATE deactivations/deletes of the SAME device
//! decrement the owning license's `current_activations` exactly ONCE.
//!
//! Before the fix the handler read `is_active` on the pool BEFORE the tx,
//! locked only the license row, then issued an unconditional device
//! UPDATE/DELETE and always decremented — so two concurrent duplicates both
//! passed the pre-lock gate and both decremented (drift down by 2 for one
//! seat). The fix locks the DEVICE row `FOR UPDATE` inside the tx, makes the
//! mutation conditional (deactivate only if still active / delete reports
//! rows_affected), and decrements ONLY when a row actually transitioned. These
//! tests reproduce the handler's transaction sequence at the repository layer
//! (same pattern as `device_counter_atomic_c7.rs`).

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;

use sawabona_core::db::repositories::{DeviceRepository, LicenseRepository, PlanRepository};
use sawabona_core::models::{Device, License, Plan};

async fn seed(pool: &sqlx::PgPool, activations: i32) -> (License, Device) {
    let product = insert_test_product(pool).await.expect("product");
    let plan = Plan::new("Pro".to_string(), product.id, "pro", 0);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let mut lic = License::new("C7-DUP-KEY", product.id, plan.id, 5, 365);
    lic.current_activations = activations;
    LicenseRepository::create(pool, &lic)
        .await
        .expect("license");
    let dev = Device::new(
        lic.id,
        "dev".to_string(),
        "fp-dup".to_string(),
        "server".to_string(),
    );
    DeviceRepository::create(pool, &dev).await.expect("device");
    (lic, dev)
}

async fn cur(pool: &sqlx::PgPool, id: uuid::Uuid) -> i32 {
    let row: (i32,) = sqlx::query_as("SELECT current_activations FROM licenses WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
    row.0
}

/// Mirror of `deactivate_device`'s transactional core: lock the device row,
/// decide from the LOCKED state, conditional flip, decrement only on transition.
async fn deactivate_once(pool: sqlx::PgPool, device_id: uuid::Uuid) {
    let mut tx = pool.begin().await.unwrap();
    let locked_device = DeviceRepository::get_by_id_for_update(&mut tx, device_id)
        .await
        .unwrap();
    let already_inactive = match &locked_device {
        Some(d) => !d.is_active,
        None => true,
    };
    if already_inactive {
        tx.commit().await.unwrap();
        return;
    }
    let license_id = locked_device.unwrap().license_id;
    let locked = LicenseRepository::get_by_id_for_update(&mut tx, license_id)
        .await
        .unwrap();
    let transitioned = DeviceRepository::deactivate_if_active_in_tx(&mut tx, device_id)
        .await
        .unwrap();
    if transitioned && locked.is_some() {
        DeviceRepository::decrement_activations_in_tx(&mut tx, license_id)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
}

/// Mirror of `delete_device`'s transactional core: lock+re-read the device,
/// delete reports rows_affected, decrement only when an active row was deleted.
async fn delete_once(pool: sqlx::PgPool, device_id: uuid::Uuid) {
    let mut tx = pool.begin().await.unwrap();
    let locked_device = DeviceRepository::get_by_id_for_update(&mut tx, device_id)
        .await
        .unwrap();
    let (was_active, license_id) = match locked_device {
        Some(d) => (d.is_active, d.license_id),
        None => {
            // Idempotent not-found: nothing to delete/decrement.
            tx.commit().await.unwrap();
            return;
        }
    };
    let locked = LicenseRepository::get_by_id_for_update(&mut tx, license_id)
        .await
        .unwrap();
    let deleted = DeviceRepository::delete_in_tx(&mut tx, device_id)
        .await
        .unwrap();
    if deleted && was_active && locked.is_some() {
        DeviceRepository::decrement_activations_in_tx(&mut tx, license_id)
            .await
            .unwrap();
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
#[serial]
async fn concurrent_duplicate_deactivate_decrements_once() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (lic, dev) = seed(&pool, 2).await;

    // Two concurrent deactivations of the SAME device. They serialize on the
    // device row lock; only the first transitions active→inactive and
    // decrements. Final counter must be 1 (exactly ONE decrement), not 0.
    let (a, b) = (pool.clone(), pool.clone());
    tokio::join!(deactivate_once(a, dev.id), deactivate_once(b, dev.id));

    assert_eq!(cur(&pool, lic.id).await, 1, "exactly one decrement (2 → 1)");
    let after = DeviceRepository::get_by_id(&pool, dev.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!after.is_active, "device is inactive after deactivation");
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn concurrent_duplicate_delete_decrements_once() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (lic, dev) = seed(&pool, 2).await;

    // Two concurrent deletes of the SAME active device. They serialize on the
    // device row lock; only the first actually deletes an active row and
    // decrements. Final counter must be 1 (exactly ONE decrement), not 0.
    let (a, b) = (pool.clone(), pool.clone());
    tokio::join!(delete_once(a, dev.id), delete_once(b, dev.id));

    assert_eq!(cur(&pool, lic.id).await, 1, "exactly one decrement (2 → 1)");
    let gone = DeviceRepository::get_by_id(&pool, dev.id).await.unwrap();
    assert!(gone.is_none(), "device row is gone after delete");
    db.teardown().await;
}
