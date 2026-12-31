//! The license activation counter is decremented atomically (clamped at 0),
//! so concurrent device deactivations never lose an update or go negative.

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;

use sawabona_core::db::repositories::{DeviceRepository, LicenseRepository, PlanRepository};
use sawabona_core::models::{License, Plan};

async fn seed_license(pool: &sqlx::PgPool, activations: i32) -> License {
    let product = insert_test_product(pool).await.expect("product");
    let plan = Plan::new("Pro".to_string(), product.id, "pro", 0);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let mut lic = License::new("COUNTER-KEY", product.id, plan.id, 5, 365);
    lic.current_activations = activations;
    LicenseRepository::create(pool, &lic)
        .await
        .expect("license");
    lic
}

async fn cur(pool: &sqlx::PgPool, id: uuid::Uuid) -> i32 {
    let row: (i32,) = sqlx::query_as("SELECT current_activations FROM licenses WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap();
    row.0
}

#[tokio::test]
#[serial]
async fn concurrent_decrements_do_not_lose_updates() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_license(&pool, 2).await;

    // Two concurrent deactivations, each locking the license row then
    // decrementing — they serialize on the lock, so BOTH apply (2 → 0).
    let run = |p: sqlx::PgPool, id: uuid::Uuid| async move {
        let mut tx = p.begin().await.unwrap();
        LicenseRepository::get_by_id_for_update(&mut tx, id)
            .await
            .unwrap();
        DeviceRepository::decrement_activations_in_tx(&mut tx, id)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    };
    let (a, b) = (pool.clone(), pool.clone());
    tokio::join!(run(a, lic.id), run(b, lic.id));

    assert_eq!(
        cur(&pool, lic.id).await,
        0,
        "both decrements applied, no lost update"
    );
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn decrement_clamps_at_zero() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_license(&pool, 0).await;

    let mut tx = pool.begin().await.unwrap();
    LicenseRepository::get_by_id_for_update(&mut tx, lic.id)
        .await
        .unwrap();
    DeviceRepository::decrement_activations_in_tx(&mut tx, lic.id)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    assert_eq!(
        cur(&pool, lic.id).await,
        0,
        "GREATEST(0,…) never goes negative"
    );
    db.teardown().await;
}
