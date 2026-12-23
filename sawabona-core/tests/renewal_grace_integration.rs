//! The few days of slack past a subscription's paid-through date.
//!
//! A subscription licence is created with a small tolerance past the date the
//! provider says the customer is covered until, so a renewal webhook delayed by
//! an outage cannot lock out somebody who has paid. Three days is not
//! arbitrary: it is the window a provider keeps retrying a failed delivery.
//!
//! It is a tolerance for OUR plumbing, not an entitlement. The moment a
//! subscription is set to stop renewing there is no renewal coming to be late,
//! so the slack protects nobody and becomes service that was not bought.
//! Normally it costs nothing — the licence is suspended at period end by the
//! provider's own cut-off notification whatever the expiry says — but it costs
//! exactly when that notification goes missing, which is the one moment the
//! expiry is the only guard left.
//!
//! These pin the two directions and, more importantly, that neither can be
//! driven the wrong way by a replayed or out-of-order webhook.

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;

use sawabona_core::db::repositories::payment_repository::{
    extend_license_expiry, shorten_license_expiry, suspend_license_for_billing,
};
use sawabona_core::db::repositories::{LicenseRepository, PlanRepository};
use sawabona_core::models::{License, Plan};

const GRACE_DAYS: i64 = 3;

async fn seed(pool: &sqlx::PgPool, lifetime_days: i64) -> License {
    let product = insert_test_product(pool).await.expect("product");
    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(2);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let license = License::with_tenant(
        "acme".to_string(),
        &format!("saw_acme_test_{}", uuid::Uuid::new_v4()),
        product.id,
        plan.id,
        2,
        lifetime_days,
    );
    LicenseRepository::create(pool, &license)
        .await
        .expect("license");
    license
}

async fn expiry_of(pool: &sqlx::PgPool, id: uuid::Uuid) -> chrono::DateTime<chrono::Utc> {
    LicenseRepository::get_by_id(pool, id)
        .await
        .expect("read")
        .expect("license")
        .expires_at
}

#[tokio::test]
#[serial]
async fn cancelling_gives_back_the_days_nobody_bought() {
    // The whole point. A licence sitting at paid-through + 3 is trimmed to
    // paid-through the moment the subscription is set to stop renewing.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let license = seed(&pool, 34).await;

    let paid_through = chrono::Utc::now() + chrono::Duration::days(31);
    extend_license_expiry(
        &pool,
        license.id,
        paid_through + chrono::Duration::days(GRACE_DAYS),
    )
    .await
    .expect("extend");

    let moved = shorten_license_expiry(&pool, license.id, paid_through)
        .await
        .expect("shorten");
    assert!(moved, "the grace was owed and should have been withdrawn");

    let after = expiry_of(&pool, license.id).await;
    assert!(
        (after - paid_through).num_seconds().abs() < 2,
        "expiry should now be the paid-through date exactly, got {after}"
    );
}

#[tokio::test]
#[serial]
async fn trimming_never_cuts_into_time_that_was_paid_for() {
    // `paid_through` is what the PROVIDER says the customer is covered until,
    // so trimming to it removes slack and nothing else. A licence already at or
    // before that date is left alone rather than pulled back further.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let license = seed(&pool, 10).await;

    let before = expiry_of(&pool, license.id).await;
    let far_future = chrono::Utc::now() + chrono::Duration::days(400);

    let moved = shorten_license_expiry(&pool, license.id, far_future)
        .await
        .expect("shorten");
    assert!(!moved, "nothing was owed; nothing should have moved");
    assert_eq!(expiry_of(&pool, license.id).await, before);
}

#[tokio::test]
#[serial]
async fn a_replayed_cancellation_cannot_lengthen_a_licence() {
    // The mirror guard. `shorten` only ever moves the expiry BACKWARD, so an
    // out-of-order or replayed webhook carrying an older, longer period cannot
    // hand out time through this path — which is how a "tidy-up" ends up being
    // the thing that gives service away.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let license = seed(&pool, 5).await;

    let short = chrono::Utc::now() + chrono::Duration::days(2);
    shorten_license_expiry(&pool, license.id, short)
        .await
        .expect("shorten");

    let long = chrono::Utc::now() + chrono::Duration::days(90);
    let moved = shorten_license_expiry(&pool, license.id, long)
        .await
        .expect("shorten");
    assert!(!moved, "shorten must never extend");
    assert!(expiry_of(&pool, license.id).await < long);
}

#[tokio::test]
#[serial]
async fn changing_your_mind_restores_the_slack() {
    // A customer who un-cancels before the period ends is expecting a renewal
    // again, so the grace comes back. Without this, removing it once would
    // reintroduce the exact failure it exists to prevent — a late renewal
    // locking out somebody who is paying.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let license = seed(&pool, 34).await;

    let paid_through = chrono::Utc::now() + chrono::Duration::days(31);
    shorten_license_expiry(&pool, license.id, paid_through)
        .await
        .expect("shorten");

    let with_grace = paid_through + chrono::Duration::days(GRACE_DAYS);
    let moved = extend_license_expiry(&pool, license.id, with_grace)
        .await
        .expect("extend");
    assert!(moved);
    assert!(expiry_of(&pool, license.id).await > paid_through);
}

#[tokio::test]
#[serial]
async fn a_suspended_licence_is_not_touched_either_way() {
    // Both paths act only on an `active` licence. One the kill-switch has
    // already cut must not be quietly resurrected by a late webhook, nor
    // re-dated by a tidy-up.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let license = seed(&pool, 34).await;

    suspend_license_for_billing(&pool, license.id)
        .await
        .expect("suspend");
    let before = expiry_of(&pool, license.id).await;

    assert!(
        !shorten_license_expiry(&pool, license.id, chrono::Utc::now())
            .await
            .expect("shorten")
    );
    assert!(!extend_license_expiry(
        &pool,
        license.id,
        chrono::Utc::now() + chrono::Duration::days(999)
    )
    .await
    .expect("extend"));
    assert_eq!(expiry_of(&pool, license.id).await, before);
}
