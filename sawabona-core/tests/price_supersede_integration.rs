//! Changing a tariff without stranding the people already paying the old one.
//!
//! A Stripe price is immutable: a new tariff is always a NEW price plus the
//! retirement of the old, never an edit. That makes the mapping table answer
//! two questions that stop agreeing the moment a price changes —
//!
//!   "what do I sell today?"       → exactly one row per (plan, interval)
//!   "what did this invoice buy?"  → possibly a long-retired row
//!
//! Deleting the superseded row answers the first and silently breaks the
//! second: a customer who subscribed at the old tariff renews on the OLD price
//! id, and with its mapping gone the renewal resolves no product, so their
//! licence quietly stops being extended. These tests pin both directions.

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;

use sawabona_core::db::repositories::payment_repository::{
    current_offers_for_product, current_stripe_price_for_plan, current_stripe_prices_for_product,
    get_product_by_stripe_price_id, insert_provider_price_mapping, insert_stripe_product_mapping,
    list_current_catalogue, supersede_stripe_price_mapping,
};
use sawabona_core::db::repositories::PlanRepository;
use sawabona_core::models::Plan;

#[tokio::test]
#[serial]
async fn a_retired_price_still_resolves_for_renewals() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Harmony".to_string(), product.id, "harmony", 11900).with_device_limit(10);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    insert_stripe_product_mapping(&pool, "@owner", product.id, plan.id, "price_old", "month")
        .await
        .unwrap();

    // The tariff drops from 119 to 79: a brand-new price, the old one retired.
    supersede_stripe_price_mapping(&pool, "@owner", product.id, plan.id, "price_new", "month")
        .await
        .expect("supersede");

    // Forward: a new buyer is offered the new price, and only that one.
    assert_eq!(
        current_stripe_price_for_plan(&pool, "@owner", plan.id, "month")
            .await
            .unwrap(),
        Some("price_new".to_string()),
        "a new checkout must open against the current price"
    );

    // Reverse: the subscriber still on the old tariff renews on `price_old`.
    // This is the half that goes wrong silently — no error, just a licence
    // that stops being extended.
    let old = get_product_by_stripe_price_id(&pool, "@owner", "price_old")
        .await
        .unwrap()
        .expect("a retired price must still resolve, or grandfathered renewals fail");
    assert_eq!(old.plan_id, Some(plan.id));
    assert_eq!(old.billing_interval.as_deref(), Some("month"));

    // …and the retired price is not offered to anybody new.
    let catalogue = list_current_catalogue(&pool, None).await.unwrap();
    let sold: Vec<&str> = catalogue.iter().map(|c| c.price_id.as_str()).collect();
    assert!(sold.contains(&"price_new"));
    assert!(
        !sold.contains(&"price_old"),
        "a retired price must never appear in the sellable catalogue"
    );

    db.teardown().await;
}

/// The defect this reproduces: the public catalogue read one provider's table.
///
/// Everything else in the engine takes the provider as an argument. The
/// catalogue did not — it named `stripe_product_mappings` — so a vendor who
/// sold through Paddle published an empty page while every checkout, webhook
/// and fulfilment path worked. Moving our own prices from Stripe to Paddle
/// would have emptied `/api/v1/catalogue` on the day of the move.
#[tokio::test]
#[serial]
async fn a_product_sold_through_paddle_is_in_the_catalogue() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Harmony".to_string(), product.id, "harmony", 11900).with_device_limit(10);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    // Not one Stripe row anywhere: this vendor has never used Stripe.
    insert_provider_price_mapping(
        &pool,
        "paddle",
        "@owner",
        product.id,
        product.id,
        plan.id,
        "pri_01hpaddle",
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("map a Paddle price");

    let catalogue = list_current_catalogue(&pool, None).await.unwrap();
    let line = catalogue
        .iter()
        .find(|c| c.price_id == "pri_01hpaddle")
        .expect("a Paddle price must be sellable, like any other provider's");
    assert_eq!(line.provider, "paddle", "the line must say who collects");
    assert_eq!(line.plan_name, "Harmony");

    // And the filter answers for one provider without hiding the rest.
    assert_eq!(
        list_current_catalogue(&pool, Some("paddle"))
            .await
            .unwrap()
            .len(),
        catalogue.len(),
        "every line here is Paddle's, so narrowing to Paddle changes nothing"
    );
    assert!(
        list_current_catalogue(&pool, Some("stripe"))
            .await
            .unwrap()
            .is_empty(),
        "this vendor sells nothing through Stripe"
    );

    // A provider the engine has no implementation for is refused, not ignored:
    // answering an empty catalogue to a typo reads as "nothing for sale".
    assert!(
        list_current_catalogue(&pool, Some("stripee"))
            .await
            .is_err(),
        "an unknown provider must be refused"
    );

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn each_interval_is_superseded_independently() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 3900).with_device_limit(5);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    insert_stripe_product_mapping(&pool, "@owner", product.id, plan.id, "price_m_old", "month")
        .await
        .unwrap();
    insert_stripe_product_mapping(&pool, "@owner", product.id, plan.id, "price_y_old", "year")
        .await
        .unwrap();

    // Repricing the monthly tariff must not disturb the annual one — they are
    // separate prices at Stripe and separate rows here.
    supersede_stripe_price_mapping(&pool, "@owner", product.id, plan.id, "price_m_new", "month")
        .await
        .expect("supersede monthly");

    assert_eq!(
        current_stripe_price_for_plan(&pool, "@owner", plan.id, "month")
            .await
            .unwrap(),
        Some("price_m_new".to_string())
    );
    assert_eq!(
        current_stripe_price_for_plan(&pool, "@owner", plan.id, "year")
            .await
            .unwrap(),
        Some("price_y_old".to_string()),
        "the annual price was not repriced and must be untouched"
    );

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn superseding_twice_leaves_one_sellable_price() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Harmony".to_string(), product.id, "harmony", 11900).with_device_limit(10);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    insert_stripe_product_mapping(&pool, "@owner", product.id, plan.id, "price_v1", "month")
        .await
        .unwrap();

    for price in ["price_v2", "price_v3"] {
        supersede_stripe_price_mapping(&pool, "@owner", product.id, plan.id, price, "month")
            .await
            .expect("supersede");
    }

    // Two sellable prices for one plan is the ambiguity that makes a checkout
    // bill an amount nobody chose; the partial unique index forbids it.
    let sellable = list_current_catalogue(&pool, None)
        .await
        .unwrap()
        .into_iter()
        .filter(|c| c.plan_id == plan.id && c.billing_interval.as_deref() == Some("month"))
        .count();
    assert_eq!(
        sellable, 1,
        "exactly one price per plan and interval may be sellable"
    );

    assert_eq!(
        current_stripe_price_for_plan(&pool, "@owner", plan.id, "month")
            .await
            .unwrap(),
        Some("price_v3".to_string())
    );
    // Every earlier generation still resolves for whoever is still on it.
    for old in ["price_v1", "price_v2"] {
        assert!(
            get_product_by_stripe_price_id(&pool, "@owner", old)
                .await
                .unwrap()
                .is_some(),
            "{old} must still resolve for its remaining subscribers"
        );
    }

    db.teardown().await;
}

// ── A prepaid period beside a subscription ──────────────────────────────────
//
// A plan is sold two ways at the same cadence: a subscription that renews, and
// a period paid once up front. They are not alternatives. The second exists
// because an entire market cannot buy the first — mobile money cannot be
// tokenised, so no provider can charge it again by itself, and a card blocked
// or capped for international e-commerce is the norm in several countries.
//
// The uniqueness used to read (plan, interval), so those two collided and a
// plan could carry one or the other, never both.

use sawabona_core::db::repositories::payment_repository::{
    current_stripe_price_for, insert_stripe_product_mapping_for, supersede_stripe_price_mapping_for,
};

#[tokio::test]
#[serial]
async fn a_plan_sells_the_same_year_as_a_subscription_and_as_a_prepaid() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(2);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    insert_stripe_product_mapping_for(
        &pool,
        "@owner",
        product.id,
        plan.id,
        "price_sub_year",
        "year",
        false,
    )
    .await
    .expect("the subscription price");
    insert_stripe_product_mapping_for(
        &pool,
        "@owner",
        product.id,
        plan.id,
        "price_prepaid_year",
        "year",
        true,
    )
    .await
    .expect("the prepaid price must not collide with it");

    assert_eq!(
        current_stripe_price_for(&pool, "@owner", plan.id, "year", false)
            .await
            .unwrap(),
        Some("price_sub_year".to_string()),
    );
    assert_eq!(
        current_stripe_price_for(&pool, "@owner", plan.id, "year", true)
            .await
            .unwrap(),
        Some("price_prepaid_year".to_string()),
        "the sale shape is part of the question, not a variant of it"
    );
}

#[tokio::test]
#[serial]
async fn replacing_one_tariff_leaves_the_other_alone() {
    // The failure this prevents is silent: retiring a subscription price would
    // retire the prepaid price beside it, and the prepaid offer would vanish
    // from the catalogue with nothing said.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(2);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    insert_stripe_product_mapping_for(
        &pool,
        "@owner",
        product.id,
        plan.id,
        "price_sub_v1",
        "year",
        false,
    )
    .await
    .unwrap();
    insert_stripe_product_mapping_for(
        &pool,
        "@owner",
        product.id,
        plan.id,
        "price_prepaid",
        "year",
        true,
    )
    .await
    .unwrap();

    supersede_stripe_price_mapping_for(
        &pool,
        "@owner",
        product.id,
        plan.id,
        "price_sub_v2",
        "year",
        false,
    )
    .await
    .expect("supersede the subscription tariff only");

    assert_eq!(
        current_stripe_price_for(&pool, "@owner", plan.id, "year", false)
            .await
            .unwrap(),
        Some("price_sub_v2".to_string()),
    );
    assert_eq!(
        current_stripe_price_for(&pool, "@owner", plan.id, "year", true)
            .await
            .unwrap(),
        Some("price_prepaid".to_string()),
        "the prepaid offer must survive a subscription price change"
    );
}

#[tokio::test]
#[serial]
async fn two_prices_of_identical_shape_still_collide() {
    // The rule that did not change, and must not: two sellable prices for one
    // plan, cadence and shape is the ambiguity that makes a checkout bill an
    // amount nobody chose.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(2);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    insert_stripe_product_mapping_for(
        &pool, "@owner", product.id, plan.id, "price_a", "year", true,
    )
    .await
    .unwrap();
    insert_stripe_product_mapping_for(
        &pool, "@owner", product.id, plan.id, "price_b", "year", true,
    )
    .await
    .expect("the insert is idempotent, so it does not raise");

    // What matters is that only ONE is current — the ambiguity never exists.
    // The second price is NOT recorded, which is why the function now says so
    // in the log: an operator who meant to change the tariff would otherwise
    // see success and no change. Replacing is `supersede_*`, not `insert_*`.
    assert_eq!(
        current_stripe_price_for(&pool, "@owner", plan.id, "year", true)
            .await
            .unwrap(),
        Some("price_a".to_string()),
        "the first price stays current; a second of the same shape is dropped"
    );
}

// ── Any duration, not only a cadence ────────────────────────────────────────
//
// A subscription has a cadence: it renews every month or every year, and those
// two words are the right ones for it. A prepaid period has a DURATION, and
// there is no reason it should be one of two values. An ISV giving a customer
// three months, or thirty days, or a fortnight is doing something ordinary that
// the cadence vocabulary cannot express — the first prepaid sale had to be an
// annual one because nothing else could be said.

use sawabona_core::db::repositories::payment_repository::insert_stripe_product_mapping_full;

#[tokio::test]
#[serial]
async fn a_plan_sells_prepaid_periods_of_different_lengths() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(2);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    for (price, days) in [("price_30d", 30), ("price_90d", 90), ("price_14d", 14)] {
        insert_stripe_product_mapping_full(
            &pool,
            "@owner",
            product.id,
            product.id,
            plan.id,
            price,
            None,
            true,
            Some(days),
        )
        .await
        .unwrap_or_else(|e| panic!("{price} must be mappable: {e}"));
    }

    // And a subscription beside all three.
    insert_stripe_product_mapping_full(
        &pool,
        "@owner",
        product.id,
        product.id,
        plan.id,
        "price_sub",
        Some("month"),
        false,
        None,
    )
    .await
    .expect("a cadence and three durations do not collide");

    let m = get_product_by_stripe_price_id(&pool, "@owner", "price_90d")
        .await
        .unwrap()
        .expect("resolvable");
    assert_eq!(
        m.duration_days,
        Some(90),
        "the licence's life comes from here"
    );
    assert_eq!(m.billing_interval, None, "a prepaid period has no cadence");
}

#[tokio::test]
#[serial]
async fn two_prepaid_periods_of_identical_length_still_collide() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(2);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    insert_stripe_product_mapping_full(
        &pool,
        "@owner",
        product.id,
        product.id,
        plan.id,
        "p1",
        None,
        true,
        Some(90),
    )
    .await
    .unwrap();
    insert_stripe_product_mapping_full(
        &pool,
        "@owner",
        product.id,
        product.id,
        plan.id,
        "p2",
        None,
        true,
        Some(90),
    )
    .await
    .unwrap();

    // Only the first stays current — two sellable prices for one plan and one
    // length is the ambiguity that makes a checkout bill an amount nobody chose.
    let second = get_product_by_stripe_price_id(&pool, "@owner", "p2")
        .await
        .unwrap();
    assert!(
        second.is_none(),
        "the duplicate must not have been recorded"
    );
}

#[tokio::test]
#[serial]
async fn a_prepaid_mapping_without_a_duration_is_refused() {
    // Nothing else says how long the licence lasts, so it would silently fall
    // back to the flat default and sell a year to someone who bought a month.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(2);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    let r = insert_stripe_product_mapping_full(
        &pool, "@owner", product.id, product.id, plan.id, "p", None, true, None,
    )
    .await;
    assert!(
        r.is_err(),
        "a one-off with no duration and no cadence is not sellable"
    );
}

#[tokio::test]
#[serial]
async fn a_non_positive_duration_is_refused() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(2);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    assert!(insert_stripe_product_mapping_full(
        &pool,
        "@owner",
        product.id,
        product.id,
        plan.id,
        "p",
        None,
        true,
        Some(0)
    )
    .await
    .is_err());
    assert!(insert_stripe_product_mapping_full(
        &pool,
        "@owner",
        product.id,
        product.id,
        plan.id,
        "q",
        None,
        true,
        Some(-7)
    )
    .await
    .is_err());
}

#[tokio::test]
#[serial]
async fn a_prepaid_price_never_reaches_the_portal_configuration() {
    // The portal configuration lists what a SUBSCRIPTION may be switched to,
    // and a one-time price has no cadence to switch onto — the provider rejects
    // it. The configuration is built in a single call, so ONE prepaid price in
    // the list fails the whole thing, and the portal then falls back to the
    // provider's default: no plan change at all, for every customer, because a
    // prepaid tariff was added. Nothing anywhere would say so.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Harmony".to_string(), product.id, "harmony", 11900).with_device_limit(10);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    insert_stripe_product_mapping_full(
        &pool,
        "@owner",
        product.id,
        product.id,
        plan.id,
        "price_month",
        Some("month"),
        false,
        None,
    )
    .await
    .unwrap();
    insert_stripe_product_mapping_full(
        &pool,
        "@owner",
        product.id,
        product.id,
        plan.id,
        "price_90d",
        None,
        true,
        Some(90),
    )
    .await
    .unwrap();

    let for_portal = current_stripe_prices_for_product(&pool, "@owner", product.id)
        .await
        .expect("prices");
    assert_eq!(
        for_portal,
        vec!["price_month".to_string()],
        "a prepaid price in the portal configuration takes plan changes down for everyone"
    );
}

#[tokio::test]
#[serial]
async fn the_catalogue_states_what_each_offer_commits_the_buyer_to() {
    // What a gateway reads instead of re-declaring durations and prices in its
    // own environment. A second copy of a price is how a page advertises a
    // figure the checkout does not charge.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(2);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    insert_stripe_product_mapping_full(
        &pool,
        "@owner",
        product.id,
        product.id,
        plan.id,
        "price_month",
        Some("month"),
        false,
        None,
    )
    .await
    .unwrap();
    insert_stripe_product_mapping_full(
        &pool,
        "@owner",
        product.id,
        product.id,
        plan.id,
        "price_90d",
        None,
        true,
        Some(90),
    )
    .await
    .unwrap();

    let offers = current_offers_for_product(&pool, product.id)
        .await
        .expect("offers");
    assert_eq!(offers.len(), 2, "both shapes are on sale");

    let prepaid = offers
        .iter()
        .find(|o| o.one_off)
        .expect("the prepaid offer");
    assert_eq!(
        prepaid.duration_days,
        Some(90),
        "how long the licence lasts"
    );
    assert_eq!(
        prepaid.billing_interval, None,
        "a prepaid period has no cadence"
    );
    assert_eq!(
        prepaid.plan_slug.as_deref(),
        Some("alchemy"),
        "the slug is what a gateway's own plan registry keys on"
    );

    let sub = offers
        .iter()
        .find(|o| !o.one_off)
        .expect("the subscription");
    assert_eq!(sub.billing_interval.as_deref(), Some("month"));
    assert_eq!(
        sub.duration_days, None,
        "a subscription renews, it does not expire"
    );
}

#[tokio::test]
#[serial]
async fn a_retired_tariff_is_not_in_the_catalogue() {
    // The forward direction only. A superseded price must still RESOLVE for the
    // people renewing on it, and must never be offered to anybody new.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Prism".to_string(), product.id, "prism", 4900).with_device_limit(1);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    insert_stripe_product_mapping(&pool, "@owner", product.id, plan.id, "price_old", "month")
        .await
        .unwrap();
    supersede_stripe_price_mapping(&pool, "@owner", product.id, plan.id, "price_new", "month")
        .await
        .unwrap();

    let offers = current_offers_for_product(&pool, product.id)
        .await
        .expect("offers");
    let ids: Vec<&str> = offers.iter().map(|o| o.price_id.as_str()).collect();
    assert_eq!(ids, vec!["price_new"], "only what is on sale today");
}

/// A price may not map a product to another product's plan — at EVERY writer.
///
/// One writer with the check and three without is the same hole with extra
/// steps: the caller simply reaches the unguarded one. Mapping a product to a
/// foreign plan opens a checkout that takes money and then has nothing to mint,
/// because fulfilment looks for a plan of THAT product and finds none.
#[tokio::test]
#[serial]
async fn no_writer_maps_a_product_to_another_products_plan() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let mine = insert_test_product(&pool).await.expect("product");
    let theirs = insert_test_product(&pool).await.expect("other product");
    let their_plan = Plan::new("Theirs".to_string(), theirs.id, "team", 4900);
    PlanRepository::create(&pool, &their_plan)
        .await
        .expect("plan");

    let generic = insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        mine.id,
        mine.id,
        their_plan.id,
        "price_generic_x",
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await;
    assert!(
        generic.is_err(),
        "the generic writer accepted a foreign plan"
    );

    let full =
        sawabona_core::db::repositories::payment_repository::insert_stripe_product_mapping_full(
            &pool,
            "@owner",
            mine.id,
            mine.id,
            their_plan.id,
            "price_full_x",
            Some("month"),
            false,
            None,
        )
        .await;
    assert!(full.is_err(), "the Stripe writer accepted a foreign plan");

    let superseded =
        sawabona_core::db::repositories::payment_repository::supersede_stripe_price_mapping_for(
            &pool,
            "@owner",
            mine.id,
            their_plan.id,
            "price_super_x",
            "month",
            false,
        )
        .await;
    assert!(superseded.is_err(), "supersede accepted a foreign plan");

    db.teardown().await;
}

/// A refused supersede leaves the tariff that IS on sale alone.
///
/// The retirement and the new row are one transaction, but the refusal has to
/// come before either: a check made after the UPDATE would leave the product
/// with its current price retired and no replacement — no price at all.
#[tokio::test]
#[serial]
async fn a_refused_supersede_does_not_retire_the_current_price() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Mine".to_string(), product.id, "team", 4900);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    insert_stripe_product_mapping(
        &pool,
        "@owner",
        product.id,
        plan.id,
        "price_on_sale",
        "month",
    )
    .await
    .expect("first mapping");

    let before = current_stripe_price_for_plan(&pool, "@owner", plan.id, "month")
        .await
        .expect("read");

    // Someone else's plan, on this product's supersede.
    let theirs = insert_test_product(&pool).await.expect("other product");
    let their_plan = Plan::new("Theirs".to_string(), theirs.id, "team", 4900);
    PlanRepository::create(&pool, &their_plan)
        .await
        .expect("plan");

    let refused =
        sawabona_core::db::repositories::payment_repository::supersede_stripe_price_mapping_for(
            &pool,
            "@owner",
            product.id,
            their_plan.id,
            "price_replacement",
            "month",
            false,
        )
        .await;
    assert!(refused.is_err(), "supersede accepted a foreign plan");

    let after = current_stripe_price_for_plan(&pool, "@owner", plan.id, "month")
        .await
        .expect("read");
    assert_eq!(
        before, after,
        "the refusal retired the price that was on sale"
    );

    db.teardown().await;
}

/// The prepaid market, visible at last — and priced in its own currency.
///
/// The catalogue excluded every `one_off` row. That was the right repair when
/// the row shape had no way to say "30 days", and it left a whole market
/// invisible: a provider with no price object sells a PREPAID PERIOD, so mobile
/// money had prices in the engine that no page could show.
///
/// Two things this pins, and they are the two halves of the owner's rule:
///
///   * a PREPAID line's amount is its OWN — the provider was told it, in its
///     own currency, so it comes off the mapping;
///   * a SUBSCRIPTION line's amount still comes from the plan, so two
///     providers cannot quote two figures for one subscription.
#[tokio::test]
#[serial]
async fn a_prepaid_period_is_in_the_catalogue_with_its_own_price() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(3);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    // The euro subscription, through a provider that owns its prices.
    insert_provider_price_mapping(
        &pool,
        "paddle",
        "@owner",
        product.id,
        product.id,
        plan.id,
        "pri_eur_month",
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("subscription");

    // The prepaid period, through a provider that is TOLD an amount: 30 days,
    // priced in XOF, which is not a second price for the subscription.
    insert_provider_price_mapping(
        &pool,
        "pawapay",
        "@owner",
        product.id,
        product.id,
        plan.id,
        "pawapay_alchemy_xof",
        Some("month"),
        true,
        Some(30),
        Some(97_738),
        Some("XOF"),
    )
    .await
    .expect("prepaid");

    let catalogue = list_current_catalogue(&pool, None).await.unwrap();

    let sub = catalogue
        .iter()
        .find(|c| c.price_id == "pri_eur_month")
        .expect("the subscription is on sale");
    assert!(!sub.one_off);
    assert_eq!(sub.duration_days, None);
    assert_eq!(sub.billing_interval.as_deref(), Some("month"));
    assert_eq!(
        sub.amount,
        Some(14_900),
        "a subscription's amount comes from the plan"
    );

    let prepaid = catalogue
        .iter()
        .find(|c| c.price_id == "pawapay_alchemy_xof")
        .expect("a prepaid period must be sellable, not invisible");
    assert!(prepaid.one_off, "the line must say it does not renew");
    assert_eq!(
        prepaid.duration_days,
        Some(30),
        "and how long it lasts, which is why the line used to be left out"
    );
    assert_eq!(
        prepaid.amount,
        Some(97_738),
        "a prepaid amount is the mapping's own, not the plan's euro figure"
    );
    assert_eq!(prepaid.currency.as_deref(), Some("XOF"));
    assert_eq!(prepaid.provider, "pawapay");

    // Narrowing to the provider gives the one market, and only it.
    let only = list_current_catalogue(&pool, Some("pawapay"))
        .await
        .unwrap();
    assert_eq!(only.len(), 1);
    assert!(only[0].one_off);

    db.teardown().await;
}
