//! The transfer budget is counted from the audit trail, and owned by the plan.
//!
//! Freeing a seat used to need an admin key, so a developer swapping laptops
//! opened a support ticket — the friction the market answers with device
//! transfers, and without which a tight per-seat allowance is expensive to
//! support. The counterweight is a budget: unlimited free transfers defeat a
//! seat cap, since one seat can be cycled across a whole team.

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;

use sawabona_core::db::repositories::license_repository::{
    audit_event, count_events_since, count_events_since_in_tx, record_audit, record_audit_in_tx,
    AuditEntry,
};
use sawabona_core::db::repositories::{LicenseRepository, PlanRepository};
use sawabona_core::models::{License, Plan};

async fn seed(pool: &sqlx::PgPool) -> (uuid::Uuid, License) {
    let product = insert_test_product(pool).await.expect("product");
    let plan = Plan::new("Team".to_string(), product.id, "team", 7900).with_device_limit(2);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let license = License::with_tenant(
        "acme".to_string(),
        &format!("saw_acme_test_{}", uuid::Uuid::new_v4()),
        product.id,
        plan.id,
        4,
        365,
    );
    LicenseRepository::create(pool, &license)
        .await
        .expect("license");
    (product.id, license)
}

async fn release(pool: &sqlx::PgPool, license: &License, product_id: uuid::Uuid, ok: bool) {
    record_audit(
        pool,
        AuditEntry {
            event: audit_event::RELEASE,
            license_id: Some(license.id),
            product_id: Some(product_id),
            tenant_id: &license.tenant_id,
            succeeded: ok,
            ..Default::default()
        },
    )
    .await;
}

#[tokio::test]
#[serial]
async fn the_budget_counts_only_releases_that_happened() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product_id, license) = seed(&pool).await;

    release(&pool, &license, product_id, true).await;
    release(&pool, &license, product_id, true).await;
    // A refused release must not consume budget — otherwise hitting the limit
    // once would keep you locked out forever, each rejection paying for the
    // next.
    release(&pool, &license, product_id, false).await;

    let used = count_events_since(&pool, license.id, audit_event::RELEASE, 30)
        .await
        .unwrap();
    assert_eq!(used, 2, "a refusal is not a transfer");

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn one_licence_s_transfers_do_not_charge_another() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product_a, license_a) = seed(&pool).await;
    let (product_b, license_b) = seed(&pool).await;

    for _ in 0..3 {
        release(&pool, &license_a, product_a, true).await;
    }
    release(&pool, &license_b, product_b, true).await;

    assert_eq!(
        count_events_since(&pool, license_a.id, audit_event::RELEASE, 30)
            .await
            .unwrap(),
        3
    );
    assert_eq!(
        count_events_since(&pool, license_b.id, audit_event::RELEASE, 30)
            .await
            .unwrap(),
        1,
        "a busy neighbour must not exhaust your allowance"
    );

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn other_events_are_not_mistaken_for_transfers() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product_id, license) = seed(&pool).await;

    // The trail is shared by every verb, so a budget read from it must filter.
    for event in [
        audit_event::VALIDATE,
        audit_event::ACTIVATE,
        audit_event::ROTATE,
    ] {
        record_audit(
            &pool,
            AuditEntry {
                event,
                license_id: Some(license.id),
                product_id: Some(product_id),
                tenant_id: &license.tenant_id,
                succeeded: true,
                ..Default::default()
            },
        )
        .await;
    }
    release(&pool, &license, product_id, true).await;

    assert_eq!(
        count_events_since(&pool, license.id, audit_event::RELEASE, 30)
            .await
            .unwrap(),
        1,
        "validations must not spend the transfer budget"
    );

    db.teardown().await;
}

/// Two releases arriving together must not both spend the last transfer.
///
/// The budget used to be counted before the transaction that performs the
/// release, so two requests on two devices of one licence each read the same
/// "used" figure, each concluded there was room, and both committed. With one
/// transfer left, two arrivals spent two.
///
/// This exercises the shape the fix relies on, and nothing else: lock the
/// licence row, count under the lock, record in the same transaction, commit.
/// Run against the old shape — count first, lock second — it fails.
#[tokio::test]
#[serial]
async fn two_concurrent_releases_cannot_both_spend_the_last_transfer() {
    const LIMIT: i64 = 3;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product_id, license) = seed(&pool).await;

    // Two already spent, one left.
    release(&pool, &license, product_id, true).await;
    release(&pool, &license, product_id, true).await;

    // Both attempts do exactly what the handler does, at the same time.
    let attempt = |pool: sqlx::PgPool, license_id: uuid::Uuid, tenant: String| async move {
        let mut tx = pool.begin().await.expect("begin");
        // Lock the licence row first — the canonical order, and what makes the
        // count below see whatever the other transaction has already recorded.
        let _locked = sqlx::query("SELECT id FROM licenses WHERE id = $1 FOR UPDATE")
            .bind(license_id)
            .fetch_optional(&mut *tx)
            .await
            .expect("lock");
        let used = count_events_since_in_tx(&mut tx, license_id, audit_event::RELEASE, 30)
            .await
            .expect("count");
        if used >= LIMIT {
            return false;
        }
        record_audit_in_tx(
            &mut tx,
            AuditEntry {
                event: audit_event::RELEASE,
                license_id: Some(license_id),
                product_id: Some(product_id),
                tenant_id: &tenant,
                succeeded: true,
                ..Default::default()
            },
        )
        .await
        .expect("record");
        tx.commit().await.expect("commit");
        true
    };

    let (a, b) = tokio::join!(
        attempt(pool.clone(), license.id, license.tenant_id.clone()),
        attempt(pool.clone(), license.id, license.tenant_id.clone()),
    );

    let committed = [a, b].iter().filter(|ok| **ok).count();
    assert_eq!(
        committed, 1,
        "one transfer was left; exactly one may commit"
    );

    let used = count_events_since(&pool, license.id, audit_event::RELEASE, 30)
        .await
        .unwrap();
    assert_eq!(used as i64, LIMIT, "the allowance is spent, never exceeded");

    db.teardown().await;
}

/// A plan that caps nothing still leaves a trail.
///
/// The enforcement block used to be skipped entirely when a plan stated no
/// `max_transfers_per_month`, and the successful record lived inside it — so an
/// uncapped licence released devices and recorded none of them. "No cap" is not
/// "no record": the trail is what an assessor reads, and it is also what a
/// later cap would be counted from.
#[tokio::test]
#[serial]
async fn an_uncapped_release_is_still_recorded() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product_id, license) = seed(&pool).await;

    // The seeded plan states no max_transfers_per_month — the uncapped case.
    let plan = PlanRepository::get_by_id(&pool, license.plan_id)
        .await
        .expect("plan read")
        .expect("plan exists");
    assert!(
        plan.metadata.get("max_transfers_per_month").is_none(),
        "this test is about the plan that caps nothing"
    );

    // What the release does when there is no limit: no count, no refusal, and
    // the record written in the same transaction as the change.
    let mut tx = pool.begin().await.expect("begin");
    record_audit_in_tx(
        &mut tx,
        AuditEntry {
            event: audit_event::RELEASE,
            license_id: Some(license.id),
            product_id: Some(product_id),
            tenant_id: &license.tenant_id,
            succeeded: true,
            ..Default::default()
        },
    )
    .await
    .expect("record");
    tx.commit().await.expect("commit");

    let used = count_events_since(&pool, license.id, audit_event::RELEASE, 30)
        .await
        .unwrap();
    assert_eq!(used, 1, "an uncapped transfer is recorded like any other");

    db.teardown().await;
}
