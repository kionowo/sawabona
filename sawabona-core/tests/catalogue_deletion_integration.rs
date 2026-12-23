//! Removing something from a catalogue, and refusing to when somebody paid.
//!
//! Before these existed the only answer to "delete this plan" was
//! `is_active = false`. That leaves the row for ever, which is two problems:
//! an operator correcting a mistake cannot, and anything that may create plans
//! can grow the table without bound because nothing it adds can be taken back.
//!
//! The refusals are the interesting half. A licence is the record of a sale
//! and outlives the plan it was sold on, so a plan anybody bought is not
//! deletable at any price — and the refusal has to say what holds it, because
//! "3 references" tells an operator nothing they can act on.

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;

use sawabona_core::db::repositories::payment_repository::{
    current_price_counts, delete_price_mapping, insert_provider_price_mapping, price_mapping_state,
    retire_price_mappings, supersede_price_mapping_for,
};
use sawabona_core::db::repositories::{PlanRepository, ProductRepository};
use sawabona_core::models::Plan;

/// A plan nothing points at goes, and the row is really gone.
#[tokio::test]
#[serial]
async fn a_plan_nobody_bought_can_be_deleted() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Draft".to_string(), product.id, "draft", 100).with_device_limit(1);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    let holders = PlanRepository::holders(&pool, plan.id).await.unwrap();
    assert!(
        holders.is_empty(),
        "a fresh plan holds nothing: {holders:?}"
    );

    PlanRepository::delete(&pool, plan.id)
        .await
        .expect("delete");
    assert!(
        PlanRepository::get_by_id(&pool, plan.id)
            .await
            .unwrap()
            .is_none(),
        "the plan must be gone, not retired"
    );

    db.teardown().await;
}

/// A plan a price points at is held by it, and the count says which.
#[tokio::test]
#[serial]
async fn a_mapped_price_holds_its_plan() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Harmony".to_string(), product.id, "harmony", 11900).with_device_limit(5);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    insert_provider_price_mapping(
        &pool,
        "paddle",
        "@owner",
        product.id,
        product.id,
        plan.id,
        "pri_held",
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("map");

    let holders = PlanRepository::holders(&pool, plan.id).await.unwrap();
    assert_eq!(holders.price_mappings, 1);
    assert_eq!(holders.licenses, 0);
    assert!(
        holders.describe().contains("1 price mapping"),
        "the refusal must name what holds it, got {:?}",
        holders.describe()
    );

    db.teardown().await;
}

/// A licence holds its plan AND its product, and neither may go.
///
/// This is the refusal that must never become a cascade: deleting the licence
/// to tidy the catalogue destroys the evidence of the sale.
#[tokio::test]
#[serial]
async fn a_licence_holds_its_plan_and_its_product() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Sold".to_string(), product.id, "sold", 4900).with_device_limit(3);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    // Inserted with SQL rather than through the repository: this test is about
    // what a licence HOLDS, and the shortest row that holds anything will do.
    let licence_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO licenses (id, tenant_id, key_hash, product_id, plan_id, status, \
                               issued_at, expires_at, max_activations, current_activations, \
                               created_at, updated_at) \
         VALUES ($1, 'deftnt', $2, $3, $4, 'active', NOW(), \
                 NOW() + INTERVAL '365 days', 3, 0, NOW(), NOW())",
    )
    .bind(licence_id)
    .bind(format!("TEST-{licence_id}"))
    .bind(product.id)
    .bind(plan.id)
    .execute(&pool)
    .await
    .expect("licence");

    let plan_holders = PlanRepository::holders(&pool, plan.id).await.unwrap();
    assert_eq!(plan_holders.licenses, 1);
    assert!(!plan_holders.is_empty());

    let product_holders = ProductRepository::holders(&pool, product.id).await.unwrap();
    assert_eq!(product_holders.licenses, 1);
    assert!(!product_holders.is_empty());
    assert!(product_holders.describe().contains("1 licence"));

    db.teardown().await;
}

/// Deleting a product takes its plans and prices with it, in one go.
#[tokio::test]
#[serial]
async fn deleting_a_product_takes_its_plans_and_prices() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Gone".to_string(), product.id, "gone", 900).with_device_limit(1);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    insert_provider_price_mapping(
        &pool,
        "mollie",
        "@owner",
        product.id,
        product.id,
        plan.id,
        "pri_gone",
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("map");

    ProductRepository::delete(&pool, product.id)
        .await
        .expect("delete");

    assert!(ProductRepository::get_by_id(&pool, product.id)
        .await
        .unwrap()
        .is_none());
    assert!(
        PlanRepository::get_by_id(&pool, plan.id)
            .await
            .unwrap()
            .is_none(),
        "a plan whose product is gone must not survive it"
    );
    let (mappings,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM provider_price_mappings WHERE product_id = $1")
            .bind(product.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(mappings, 0, "its prices must go with it");

    db.teardown().await;
}

/// A price on sale is not deletable; a retired one, with nobody renewing, is.
#[tokio::test]
#[serial]
async fn only_a_retired_price_with_nobody_on_it_can_be_removed() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Harmony".to_string(), product.id, "harmony", 11900).with_device_limit(5);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    insert_provider_price_mapping(
        &pool,
        "paddle",
        "@owner",
        product.id,
        product.id,
        plan.id,
        "pri_old",
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("map");

    // On sale: nothing would replace it, so it stays.
    let on_sale = price_mapping_state(&pool, "paddle", "@owner", product.id, "pri_old")
        .await
        .unwrap();
    assert!(on_sale.found);
    assert!(
        on_sale.is_current,
        "a mapped price is what a new buyer gets"
    );
    assert_eq!(on_sale.live_subscriptions, 0);

    // The tariff changes. `pri_old` is retired, `pri_new` takes its place.
    supersede_price_mapping_for(
        &pool, "paddle", "@owner", product.id, plan.id, "pri_new", "month", false,
    )
    .await
    .expect("supersede");

    let retired = price_mapping_state(&pool, "paddle", "@owner", product.id, "pri_old")
        .await
        .unwrap();
    assert!(retired.found);
    assert!(!retired.is_current, "superseded is not current");
    assert_eq!(
        retired.live_subscriptions, 0,
        "nobody subscribes through Paddle on this product"
    );

    assert_eq!(
        delete_price_mapping(&pool, "paddle", "@owner", product.id, "pri_old")
            .await
            .unwrap(),
        1
    );
    assert!(
        !price_mapping_state(&pool, "paddle", "@owner", product.id, "pri_old")
            .await
            .unwrap()
            .found
    );
    // And the replacement is untouched.
    assert!(
        price_mapping_state(&pool, "paddle", "@owner", product.id, "pri_new")
            .await
            .unwrap()
            .is_current
    );

    db.teardown().await;
}

/// Somebody still paying through a provider blocks ALL of its retired prices.
///
/// A renewal resolves through the price it was BOUGHT at, and
/// `license_subscriptions` records the provider, not the price id — so the
/// question is answered at the provider's grain. Deleting a retired row while
/// anyone renews stops their licence being extended, with no error anywhere.
#[tokio::test]
#[serial]
async fn a_live_subscription_protects_the_price_it_renews_through() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Harmony".to_string(), product.id, "harmony", 11900).with_device_limit(5);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    insert_provider_price_mapping(
        &pool,
        "paddle",
        "@owner",
        product.id,
        product.id,
        plan.id,
        "pri_old",
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("map");
    supersede_price_mapping_for(
        &pool, "paddle", "@owner", product.id, plan.id, "pri_new", "month", false,
    )
    .await
    .expect("supersede");

    let licence_id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO licenses (id, tenant_id, key_hash, product_id, plan_id, status, \
                               issued_at, expires_at, max_activations, current_activations, \
                               created_at, updated_at) \
         VALUES ($1, 'deftnt', $2, $3, $4, 'active', NOW(), \
                 NOW() + INTERVAL '365 days', 5, 0, NOW(), NOW())",
    )
    .bind(licence_id)
    .bind(format!("TEST-{licence_id}"))
    .bind(product.id)
    .bind(plan.id)
    .execute(&pool)
    .await
    .expect("licence");
    sqlx::query(
        "INSERT INTO license_subscriptions (license_id, provider, subscription_ref) \
         VALUES ($1, 'paddle', 'sub_live')",
    )
    .bind(licence_id)
    .execute(&pool)
    .await
    .expect("subscription");

    let state = price_mapping_state(&pool, "paddle", "@owner", product.id, "pri_old")
        .await
        .unwrap();
    assert!(!state.is_current);
    assert_eq!(
        state.live_subscriptions, 1,
        "a retired price must be protected while anyone renews through its provider"
    );

    // Another provider's prices are not protected by Paddle's subscriber.
    insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        product.id,
        product.id,
        plan.id,
        "price_other",
        Some("year"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("map");
    assert_eq!(
        price_mapping_state(&pool, "stripe", "@owner", product.id, "price_other")
            .await
            .unwrap()
            .live_subscriptions,
        0,
        "the guard is per provider, not per product"
    );

    db.teardown().await;
}

/// An unknown provider is refused, not answered with "nothing there".
#[tokio::test]
#[serial]
async fn an_unknown_provider_is_refused() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    assert!(
        price_mapping_state(&pool, "stripee", "@owner", product.id, "x")
            .await
            .is_err()
    );
    assert!(
        delete_price_mapping(&pool, "stripee", "@owner", product.id, "x")
            .await
            .is_err()
    );

    db.teardown().await;
}

/// Taking a provider off sale, which nothing could express.
///
/// A tariff could be REPLACED and a retired row DELETED, so "we no longer sell
/// through this provider" had no operation: every current mapping refused
/// deletion with `price_still_sellable`, and the only way to retire one was to
/// map a replacement at the SAME provider — absurd when the point is to stop
/// using it. The rows are kept, because a renewal resolves through the price it
/// was bought at; deleting them is the separate act.
#[tokio::test]
#[serial]
async fn a_provider_can_be_taken_off_sale_and_then_cleared() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Harmony".to_string(), product.id, "harmony", 11900).with_device_limit(5);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    // Two providers sell the same plan: the euro subscription and, beside it,
    // the same plan through a provider with no price object — a second market,
    // priced in its own currency as a prepaid period.
    for (provider, price, interval, one_off, days, amount, currency) in [
        (
            "stripe",
            "price_eur",
            Some("month"),
            false,
            None,
            None,
            None,
        ),
        ("paddle", "pri_eur", Some("month"), false, None, None, None),
        (
            "pawapay",
            "pawapay_harmony_xof",
            Some("month"),
            true,
            Some(30),
            Some(130_535i64),
            Some("XOF"),
        ),
    ] {
        insert_provider_price_mapping(
            &pool, provider, "@owner", product.id, product.id, plan.id, price, interval, one_off,
            days, amount, currency,
        )
        .await
        .unwrap_or_else(|e| panic!("map {provider}: {e}"));
    }

    let counts = current_price_counts(&pool, "@owner", product.id)
        .await
        .unwrap();
    assert_eq!(
        counts,
        vec![
            ("paddle".to_string(), 1),
            ("pawapay".to_string(), 1),
            ("stripe".to_string(), 1)
        ],
        "three providers, each with its own current price for one plan"
    );

    // Deleting a price that is on sale is refused — that is what made
    // withdrawing a provider impossible.
    assert!(
        price_mapping_state(&pool, "stripe", "@owner", product.id, "price_eur")
            .await
            .unwrap()
            .is_current
    );

    // Withdraw the provider: no price_id, so every current mapping of its own.
    assert_eq!(
        retire_price_mappings(&pool, "stripe", "@owner", product.id, None)
            .await
            .unwrap(),
        1
    );

    // The row is KEPT, and no longer current.
    let after = price_mapping_state(&pool, "stripe", "@owner", product.id, "price_eur")
        .await
        .unwrap();
    assert!(after.found, "the row stays: a renewal resolves through it");
    assert!(!after.is_current);

    // The other two markets are untouched — withdrawing one provider must not
    // disturb another's price.
    let counts = current_price_counts(&pool, "@owner", product.id)
        .await
        .unwrap();
    assert_eq!(
        counts,
        vec![("paddle".to_string(), 1), ("pawapay".to_string(), 1)],
        "withdrawing Stripe left the euro subscription and the XOF period alone"
    );

    // And now it can be cleared, because nobody renews through it.
    assert_eq!(
        delete_price_mapping(&pool, "stripe", "@owner", product.id, "price_eur")
            .await
            .unwrap(),
        1
    );
    assert!(
        !price_mapping_state(&pool, "stripe", "@owner", product.id, "price_eur")
            .await
            .unwrap()
            .found
    );

    // Withdrawing a provider that sells nothing changes nothing, and says so
    // by the count rather than by a success that did nothing.
    assert_eq!(
        retire_price_mappings(&pool, "stripe", "@owner", product.id, None)
            .await
            .unwrap(),
        0
    );

    db.teardown().await;
}

/// Withdrawing a product must not reach into the bundles that contain it.
///
/// `nazelo` is sold alone and inside three bundles, so one plan is current in
/// four offers at once. Both of today's verbs — withdraw and remove — were
/// keyed on `product_id OR offer_product_id`, which matches a row where the
/// product is merely a MEMBER. Withdrawing "nazelo at Stripe" would therefore
/// have withdrawn nazelo from each bundle too, leaving every one of them short
/// a licence it has already been paid for: one payment, two deliveries out of
/// three, and nothing said.
///
/// The engine had already learned this in `supersede_price_mapping_for`, whose
/// own note records the identical defect. These two verbs reintroduced it.
#[tokio::test]
#[serial]
async fn withdrawing_a_product_leaves_the_bundles_that_contain_it_alone() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let member = insert_test_product(&pool).await.expect("member product");
    let bundle = insert_test_product(&pool).await.expect("bundle product");

    let plan = Plan::new("Alchemy".to_string(), member.id, "alchemy", 4900).with_device_limit(3);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    // Sold alone…
    insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        member.id,
        member.id,
        plan.id,
        "price_alone",
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("standalone");

    // …and inside a bundle: the same plan, the bundle's own price, one row per
    // product the bundle buys.
    insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        bundle.id,
        member.id,
        plan.id,
        "price_bundle",
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("bundle member");

    // Withdraw the member's OWN offer.
    assert_eq!(
        retire_price_mappings(&pool, "stripe", "@owner", member.id, None)
            .await
            .unwrap(),
        1,
        "exactly one row: the standalone offer, not the bundle's"
    );

    // The bundle is untouched and still sellable.
    let in_bundle = price_mapping_state(&pool, "stripe", "@owner", bundle.id, "price_bundle")
        .await
        .unwrap();
    assert!(in_bundle.found);
    assert!(
        in_bundle.is_current,
        "withdrawing a member's own price must not retire it inside the bundle"
    );

    // And removing the member's own row does not reach the bundle either.
    assert_eq!(
        delete_price_mapping(&pool, "stripe", "@owner", member.id, "price_alone")
            .await
            .unwrap(),
        1
    );
    assert!(
        price_mapping_state(&pool, "stripe", "@owner", bundle.id, "price_bundle")
            .await
            .unwrap()
            .found,
        "the bundle's row survives the member's cleanup"
    );

    // Withdrawing the BUNDLE takes every member row with it, which is what
    // retiring a bundle means.
    assert_eq!(
        retire_price_mappings(&pool, "stripe", "@owner", bundle.id, None)
            .await
            .unwrap(),
        1
    );
    assert!(
        !price_mapping_state(&pool, "stripe", "@owner", bundle.id, "price_bundle")
            .await
            .unwrap()
            .is_current
    );

    db.teardown().await;
}
