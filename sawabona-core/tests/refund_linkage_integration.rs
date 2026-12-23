//! Finding the licence a payment bought, so a reversal can undo it.
//!
//! `license_subscriptions` answers "what pays for this licence", and it is only
//! written when there IS a subscription. Every one-off sale — the prepaid
//! period, the mobile-money wallet, everything bought outright — recorded
//! nothing, so nothing could reach the licence a given payment produced.
//!
//! That is what made a refund unactionable: the money goes back and the licence
//! it paid for is unreachable. A customer who charged their payment back kept
//! working software indefinitely.
//!
//! These pin the linkage itself. The decision of WHETHER to revoke — full
//! refund versus a courtesy one — lives in the webhook handler and is covered
//! by its own unit tests; what is checked here is that the lookup finds the
//! right licences, all of them, and nobody else's.

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;

use sawabona_core::db::repositories::payment_repository::{
    licenses_for_purchase, record_license_purchase, record_license_subscription,
};
use sawabona_core::db::repositories::{LicenseRepository, PlanRepository};
use sawabona_core::models::{License, Plan};

async fn seed_license(pool: &sqlx::PgPool, tenant: &str) -> License {
    let product = insert_test_product(pool).await.expect("product");
    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(2);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let license = License::with_tenant(
        tenant.to_string(),
        &format!("saw_{tenant}_test_{}", uuid::Uuid::new_v4()),
        product.id,
        plan.id,
        2,
        90,
    );
    LicenseRepository::create(pool, &license)
        .await
        .expect("license");
    license
}

#[tokio::test]
#[serial]
async fn a_one_off_purchase_can_be_found_again() {
    // The gap this closes. A prepaid period has no subscription at all, so
    // before `license_purchases` existed there was no row anywhere linking the
    // payment to what it bought.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let license = seed_license(&pool, "acme").await;

    record_license_purchase(&pool, license.id, "Flutterwave", "@owner", "flw-tx-9001")
        .await
        .expect("record");

    let found = licenses_for_purchase(&pool, "Flutterwave", "@owner", "flw-tx-9001")
        .await
        .expect("lookup");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].license_id, license.id);
    assert_eq!(found[0].tenant_id, "acme");

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn one_payment_reaches_every_licence_it_bought() {
    // A seat purchase can mint several keys from one payment, and a refund of
    // that payment has to undo all of them — which is why the lookup returns a
    // list and the index is deliberately not unique.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let first = seed_license(&pool, "acme").await;
    let second = seed_license(&pool, "acme").await;

    for license in [&first, &second] {
        record_license_purchase(&pool, license.id, "Stripe", "@owner", "pi_shared")
            .await
            .expect("record");
    }

    let found = licenses_for_purchase(&pool, "Stripe", "@owner", "pi_shared")
        .await
        .expect("lookup");
    assert_eq!(found.len(), 2, "a refund must reach both keys");

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn the_provider_is_part_of_the_key() {
    // Two providers can hand out the same reference string — a numeric
    // transaction id is not namespaced. Matching on the reference alone would
    // revoke a licence somebody else paid for.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let theirs = seed_license(&pool, "acme").await;

    record_license_purchase(&pool, theirs.id, "Flutterwave", "@owner", "12345")
        .await
        .expect("record");

    let wrong_provider = licenses_for_purchase(&pool, "PayPal", "@owner", "12345")
        .await
        .expect("lookup");
    assert!(
        wrong_provider.is_empty(),
        "a reference from one provider must not match another's"
    );

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn a_redelivered_webhook_does_not_fail_on_the_second_write() {
    // Providers retry. The first answer is the right one, and the retry must
    // not error out of a transaction that has already minted a licence.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let license = seed_license(&pool, "acme").await;

    record_license_purchase(&pool, license.id, "Mollie", "@owner", "tr_abc")
        .await
        .expect("first");
    record_license_purchase(&pool, license.id, "Mollie", "@owner", "tr_abc")
        .await
        .expect("redelivery must be a no-op, not an error");

    let found = licenses_for_purchase(&pool, "Mollie", "@owner", "tr_abc")
        .await
        .expect("lookup");
    assert_eq!(found.len(), 1, "the retry must not duplicate the linkage");

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn a_subscription_licence_is_reachable_from_both_sides() {
    // The two linkages answer different questions and both are written: the
    // subscription one for "they stopped paying", this one for "the payment
    // came back". A subscription sale needs both, and recording one must not
    // displace the other.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let license = seed_license(&pool, "acme").await;

    record_license_subscription(&pool, license.id, "Stripe", "@owner", "sub_1")
        .await
        .expect("subscription linkage");
    record_license_purchase(&pool, license.id, "Stripe", "@owner", "pi_1")
        .await
        .expect("purchase linkage");

    let by_purchase = licenses_for_purchase(&pool, "Stripe", "@owner", "pi_1")
        .await
        .expect("lookup");
    assert_eq!(by_purchase.len(), 1);
    assert_eq!(by_purchase[0].license_id, license.id);

    let by_subscription =
        sawabona_core::db::repositories::payment_repository::licenses_for_subscription(
            &pool, "Stripe", "@owner", "sub_1",
        )
        .await
        .expect("lookup");
    assert_eq!(by_subscription.len(), 1);
    assert_eq!(by_subscription[0].license_id, license.id);

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn deleting_a_licence_takes_its_linkage_with_it() {
    // ON DELETE CASCADE. A linkage row pointing at nothing would make a later
    // refund report "no licence is linked to this payment" for a reason that
    // has nothing to do with the payment.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let license = seed_license(&pool, "acme").await;
    record_license_purchase(&pool, license.id, "Stripe", "@owner", "pi_gone")
        .await
        .expect("record");

    sqlx::query("DELETE FROM licenses WHERE id = $1")
        .bind(license.id)
        .execute(&pool)
        .await
        .expect("delete");

    let found = licenses_for_purchase(&pool, "Stripe", "@owner", "pi_gone")
        .await
        .expect("lookup");
    assert!(found.is_empty());

    db.teardown().await;
}
