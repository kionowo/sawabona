//! C3: the license-validation path must not issue a token once a concurrent
//! revocation has committed. These tests model the exact TOCTOU the fix closes:
//! an unlocked initial snapshot, a committed revocation, then the handler's
//! `FOR UPDATE` re-read that must observe the revocation and deny.

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;

use sawabona_core::db::repositories::{LicenseRepository, PlanRepository};
use sawabona_core::models::{License, LicenseStatus, Plan};

async fn seed_active_license(pool: &sqlx::PgPool) -> License {
    let product = insert_test_product(pool).await.expect("product");
    let plan = Plan::new("Pro".to_string(), product.id, "pro", 0);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let lic = License::new("VALIDATE-RACE-KEY", product.id, plan.id, 5, 365);
    LicenseRepository::create(pool, &lic)
        .await
        .expect("license");
    lic
}

/// The handler reads the license unlocked first (fast pre-check), then re-reads
/// it `FOR UPDATE` immediately before issuing the token. If a revoke commits in
/// between, the locked re-read must see `Revoked` → the handler denies.
#[tokio::test]
#[serial]
async fn locked_recheck_observes_revocation_committed_after_snapshot() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_active_license(&pool).await;

    // 1. Handler step 1: unlocked snapshot — license is active.
    let snapshot = LicenseRepository::get_by_id(&pool, lic.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        snapshot.is_active(),
        "precondition: license active at snapshot"
    );

    // 2. A concurrent revoke commits (as `revoke_license` does: locks the row,
    //    flips status, commits).
    {
        let mut rtx = pool.begin().await.unwrap();
        let mut locked = LicenseRepository::get_by_id_for_update(&mut rtx, lic.id)
            .await
            .unwrap()
            .unwrap();
        locked.revoke();
        LicenseRepository::update_in_tx(&mut rtx, &locked)
            .await
            .unwrap();
        rtx.commit().await.unwrap();
    }

    // 3. Handler's FINAL locked re-check before issuance (C3). It must observe
    //    the committed revocation and therefore deny — NOT issue a token off the
    //    stale `snapshot`.
    let mut tx = pool.begin().await.unwrap();
    let relocked = LicenseRepository::get_by_id_for_update(&mut tx, lic.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(relocked.status, LicenseStatus::Revoked),
        "locked re-read must see the committed revocation"
    );
    assert!(
        !relocked.is_active(),
        "no token may be issued: license is revoked under the lock"
    );
    tx.commit().await.unwrap();

    db.teardown().await;
}

/// When validation acquires the row lock FIRST, a concurrent revoke must block
/// until validation commits — so validation issues against a still-active row
/// and the revoke only takes effect afterwards (never a torn read).
#[tokio::test]
#[serial]
async fn revoke_blocks_until_validation_lock_released() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_active_license(&pool).await;

    // Validation locks the row and holds it (models the window across token
    // issuance).
    let mut vtx = pool.begin().await.unwrap();
    let locked = LicenseRepository::get_by_id_for_update(&mut vtx, lic.id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        locked.is_active(),
        "validation sees an active row under its lock"
    );

    // A concurrent revoke tries to lock the same row; it must block while
    // validation holds the lock. Give it a head start, then confirm it hasn't
    // completed.
    let pool2 = pool.clone();
    let lic_id = lic.id;
    let revoke = tokio::spawn(async move {
        let mut rtx = pool2.begin().await.unwrap();
        let mut l = LicenseRepository::get_by_id_for_update(&mut rtx, lic_id)
            .await
            .unwrap()
            .unwrap();
        l.revoke();
        LicenseRepository::update_in_tx(&mut rtx, &l).await.unwrap();
        rtx.commit().await.unwrap();
    });

    // The revoke cannot finish while we hold the lock.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !revoke.is_finished(),
        "revoke must block on the validation lock"
    );

    // Validation issues (here: just commits) → releases the lock.
    vtx.commit().await.unwrap();

    // Now the revoke can proceed and commit.
    revoke.await.unwrap();
    let after = LicenseRepository::get_by_id(&pool, lic.id)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(after.status, LicenseStatus::Revoked));

    db.teardown().await;
}

// ── C2: rotation guard — a rotated-away key must not mint a token ─────────────

/// The unlocked lookup at the top of `validate_license` resolves the row by the
/// presented key's hash. If the key is rotated between that snapshot and the
/// `FOR UPDATE` re-read, the locked row now carries the NEW key_hash. The
/// handler hashes the presented (old) key and compares it constant-time against
/// `locked.key_hash`; a mismatch means the presented key was rotated away, so
/// the handler must deny even though the row is still active.
#[tokio::test]
#[serial]
async fn rotation_guard_rejects_stale_key_after_lock() {
    use sawabona_core::crypto::constant_time_compare;
    use sawabona_core::models::License;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Seed a license whose plaintext key is "OLD-KEY".
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Pro".to_string(), product.id, "pro", 0);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    let mut lic = License::new("OLD-KEY", product.id, plan.id, 5, 365);
    lic.key_hash = License::hash_plaintext("OLD-KEY");
    LicenseRepository::create(&pool, &lic)
        .await
        .expect("license");

    // Rotate the key to "NEW-KEY" (mirrors `rotate_license`: lock, swap hash,
    // commit). The row stays active — only the key changes.
    {
        let mut rtx = pool.begin().await.unwrap();
        let mut locked = LicenseRepository::get_by_id_for_update(&mut rtx, lic.id)
            .await
            .unwrap()
            .unwrap();
        locked.key_hash = License::hash_plaintext("NEW-KEY");
        LicenseRepository::update_in_tx(&mut rtx, &locked)
            .await
            .unwrap();
        rtx.commit().await.unwrap();
    }

    // Handler's locked re-read: the row is active, but its key_hash is now the
    // NEW key's hash.
    let mut tx = pool.begin().await.unwrap();
    let relocked = LicenseRepository::get_by_id_for_update(&mut tx, lic.id)
        .await
        .unwrap()
        .unwrap();
    assert!(relocked.is_active(), "row is still active after rotation");

    // The rotation guard: presenting the OLD key must NOT match.
    let stale = License::hash_plaintext("OLD-KEY");
    assert!(
        !constant_time_compare(stale.as_bytes(), relocked.key_hash.as_bytes()),
        "rotated-away key must fail the constant-time hash comparison"
    );
    // The current (NEW) key still matches — rotation didn't break valid use.
    let fresh = License::hash_plaintext("NEW-KEY");
    assert!(
        constant_time_compare(fresh.as_bytes(), relocked.key_hash.as_bytes()),
        "the current key must still validate"
    );
    tx.commit().await.unwrap();

    db.teardown().await;
}
