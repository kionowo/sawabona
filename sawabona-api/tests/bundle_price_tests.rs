//! One price, several products: a BUNDLE.
//!
//! "naZelo Trust" is three engines sold as one thing — one payment, three
//! licences, same term. The engine could not express it: a unique index on the
//! provider's price id alone meant a price bought exactly one product, and a
//! sweep ran on every boot that deleted anything else. A bundle configured by
//! hand would have survived until the next restart and then quietly become a
//! single licence.
//!
//! What makes the bundle one thing afterwards is the PAYMENT: `license_purchases`
//! already links every licence a payment minted, and it is deliberately not
//! unique. So a refund reaches all three without a bundle reference having to
//! be invented and kept true.
//!
//! Runs against the PostgreSQL configured by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here.
//!
//! **What these do NOT cover, and what does.** The mint itself — one webhook,
//! several licences — needs a signed provider payload and lives in the
//! server-backed `e2e_*` suites, which do not run in an ordinary `cargo test`.
//! The first real two-product purchase failed on its second member for that
//! reason: every value the loop needed was correct on a one-product sale, so
//! nothing here or anywhere else could have gone red. It was found by buying a
//! bundle on the production engine, which is the only place that path runs.
//! Configure a bundle and buy it before trusting one.

use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{
    insert_provider_price_mapping, provider_price_mappings, PlanRepository, ProductRepository,
};
use sawabona_core::models::{Plan, Product};
use sqlx::{Pool, Postgres};
use uuid::Uuid;

mod common;

const MIGRATION_LOCK: i64 = 0x5A_11_10_C1;
static MIGRATIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn migrate(pool: &Pool<Postgres>) {
    let _guard = MIGRATIONS.lock().await;
    let mut conn = pool.acquire().await.expect("connection");
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&mut *conn)
        .await
        .expect("take migration lock");
    let migrated = sawabona_core::db::migrations::run_migrations(pool).await;
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&mut *conn)
        .await
        .expect("release migration lock");
    migrated.expect("migrations");
}

async fn pool() -> Pool<Postgres> {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    let pool = create_pool(&config.database)
        .await
        .expect("Failed to connect to the test database");
    migrate(&pool).await;
    pool
}

fn tag() -> String {
    format!("bundle-{}", &Uuid::new_v4().to_string()[..8])
}

/// One product with one plan, ready to be sold.
async fn product_with_plan(pool: &Pool<Postgres>, slug: &str) -> (Product, Plan) {
    let mut product = Product::new(
        format!("Bundle test {slug}"),
        slug.to_string(),
        "1.0.0".to_string(),
    );
    product.description = Some("created by bundle_price_tests".to_string());
    ProductRepository::create(pool, &product)
        .await
        .expect("product");

    let mut plan = Plan::new(
        "Harmony".to_string(),
        product.id,
        "tier2".to_string(),
        19900,
    );
    plan.slug = format!("{slug}_harmony");
    PlanRepository::create(pool, &plan).await.expect("plan");
    (product, plan)
}

#[tokio::test]
async fn one_price_can_buy_several_products() {
    let pool = pool().await;
    let price_id = format!("price_{}", tag());
    let (first, first_plan) = product_with_plan(&pool, &tag()).await;
    let (second, second_plan) = product_with_plan(&pool, &tag()).await;

    for (product, plan) in [(&first, &first_plan), (&second, &second_plan)] {
        insert_provider_price_mapping(
            &pool,
            "stripe",
            "@owner",
            product.id,
            product.id,
            plan.id,
            &price_id,
            Some("month"),
            false,
            None,
            None,
            None,
        )
        .await
        .expect("map the price to this member");
    }

    let mappings = provider_price_mappings(&pool, "stripe", "@owner", &price_id)
        .await
        .expect("read the mappings");
    assert_eq!(mappings.len(), 2, "one price, two products");
    let products: Vec<Uuid> = mappings.iter().map(|m| m.product_id).collect();
    assert!(products.contains(&first.id));
    assert!(products.contains(&second.id));

    // The order must be stable across calls: the purchase's idempotency key is
    // derived from the first member, and a key that moved between two
    // deliveries of one event would mint the bundle twice.
    let again = provider_price_mappings(&pool, "stripe", "@owner", &price_id)
        .await
        .expect("read again");
    assert_eq!(
        products,
        again.iter().map(|m| m.product_id).collect::<Vec<_>>(),
        "the order of a bundle's members is a fact, not a coin toss"
    );

    // Every member pins a plan. A bundle whose third product has no plan must
    // fail the WHOLE purchase — see `resolve_purchase_for_event`.
    assert!(mappings.iter().all(|m| m.plan_id.is_some()));
}

#[tokio::test]
async fn a_restart_does_not_dissolve_a_bundle() {
    // The sweep that keeps one row per price ran on EVERY boot. Keyed on the
    // price alone it would delete a bundle's second and third rows and log
    // nothing — three licences would silently become one.
    let pool = pool().await;
    let price_id = format!("price_{}", tag());
    let (first, first_plan) = product_with_plan(&pool, &tag()).await;
    let (second, second_plan) = product_with_plan(&pool, &tag()).await;

    for (product, plan) in [(&first, &first_plan), (&second, &second_plan)] {
        insert_provider_price_mapping(
            &pool,
            "stripe",
            "@owner",
            product.id,
            product.id,
            plan.id,
            &price_id,
            Some("month"),
            false,
            None,
            None,
            None,
        )
        .await
        .expect("map");
    }

    migrate(&pool).await;

    let mappings = provider_price_mappings(&pool, "stripe", "@owner", &price_id)
        .await
        .expect("read after the restart");
    assert_eq!(
        mappings.len(),
        2,
        "the bundle survived a migration run; it did not before 2026-08-12"
    );
}

#[tokio::test]
async fn the_same_price_may_not_buy_one_product_twice() {
    // Widening the rule must not remove it: two rows for one price AND one
    // product is the ambiguity that makes a checkout bill an amount nobody
    // chose.
    let pool = pool().await;
    let price_id = format!("price_{}", tag());
    let (product, plan) = product_with_plan(&pool, &tag()).await;

    insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        product.id,
        product.id,
        plan.id,
        &price_id,
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("first mapping");

    let again = insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        product.id,
        product.id,
        plan.id,
        &price_id,
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await;
    assert!(
        again.is_err()
            || provider_price_mappings(&pool, "stripe", "@owner", &price_id)
                .await
                .unwrap()
                .len()
                == 1,
        "one price may buy a product once, whether that is refused or absorbed"
    );
}

#[tokio::test]
async fn an_ordinary_price_still_buys_exactly_one_product() {
    // The regression that matters most: every product sold today maps one
    // price to one product, and none of that may have changed.
    let pool = pool().await;
    let price_id = format!("price_{}", tag());
    let (product, plan) = product_with_plan(&pool, &tag()).await;

    insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        product.id,
        product.id,
        plan.id,
        &price_id,
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("map");

    let mappings = provider_price_mappings(&pool, "stripe", "@owner", &price_id)
        .await
        .expect("read");
    assert_eq!(mappings.len(), 1);
    assert_eq!(mappings[0].product_id, product.id);
    assert_eq!(mappings[0].plan_id, Some(plan.id));
    assert_eq!(mappings[0].billing_interval.as_deref(), Some("month"));
}

#[tokio::test]
async fn a_price_nobody_mapped_buys_nothing() {
    let pool = pool().await;
    let mappings = provider_price_mappings(&pool, "stripe", "@owner", "price_never_mapped_at_all")
        .await
        .expect("read");
    assert!(
        mappings.is_empty(),
        "fulfilment fails closed on this — it must not resolve to a product"
    );
}

// ── A renewal must not drag a bundle onto one plan ──────────────────────────
//
// The defect this pins, found in production on 2026-08-12: a paid subscription
// emits `checkout.session.completed` AND `invoice.payment_succeeded` in the
// same second. The first minted both licences correctly; the second found them
// already there, took "the invoice's plan" — the FIRST member's — and applied
// it to every licence of the subscription. A licence for product B ended up
// holding a plan that belongs to product A, which is exactly what the creation
// path refuses to mint.
//
// The rule is one line and it is the whole fix: each licence is compared
// against the item for ITS OWN product. Mirrored here because the handler's
// helper is private and reaching it needs a signed provider payload.

#[derive(Clone, Copy, Debug, PartialEq)]
struct Item {
    product: u8,
    plan: u8,
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Licence {
    product: u8,
    plan: u8,
}

/// The plan a licence should hold after this invoice, or `None` to leave it.
fn wanted(licence: Licence, purchased: &[Item]) -> Option<u8> {
    purchased
        .iter()
        .find(|item| item.product == licence.product)
        .map(|item| item.plan)
}

#[test]
fn a_renewal_leaves_every_member_of_a_bundle_on_its_own_plan() {
    let purchased = [
        Item {
            product: 1,
            plan: 10,
        },
        Item {
            product: 2,
            plan: 20,
        },
    ];
    let licences = [
        Licence {
            product: 1,
            plan: 10,
        },
        Licence {
            product: 2,
            plan: 20,
        },
    ];
    for l in licences {
        assert_eq!(wanted(l, &purchased), Some(l.plan), "{l:?} must not move");
    }
}

#[test]
fn an_upgrade_moves_each_member_to_its_own_new_plan() {
    // The bundle moves up a tier: both members change, each to the plan of its
    // own product — never to the other's.
    let purchased = [
        Item {
            product: 1,
            plan: 11,
        },
        Item {
            product: 2,
            plan: 21,
        },
    ];
    assert_eq!(
        wanted(
            Licence {
                product: 1,
                plan: 10
            },
            &purchased
        ),
        Some(11)
    );
    assert_eq!(
        wanted(
            Licence {
                product: 2,
                plan: 20
            },
            &purchased
        ),
        Some(21)
    );
}

#[test]
fn no_licence_is_ever_given_another_products_plan() {
    let purchased = [
        Item {
            product: 1,
            plan: 10,
        },
        Item {
            product: 2,
            plan: 20,
        },
    ];
    for l in [
        Licence {
            product: 1,
            plan: 10,
        },
        Licence {
            product: 2,
            plan: 20,
        },
    ] {
        let target = wanted(l, &purchased).unwrap();
        let owner = purchased.iter().find(|i| i.plan == target).unwrap().product;
        assert_eq!(
            owner, l.product,
            "plan {target} belongs to product {owner}, not {}",
            l.product
        );
    }
}

#[test]
fn a_licence_this_payment_does_not_fund_is_left_alone() {
    // One subscription can fund a licence for a product that is not on this
    // invoice. Rewriting its plan would be this payment deciding something it
    // did not buy.
    let purchased = [Item {
        product: 1,
        plan: 10,
    }];
    assert_eq!(
        wanted(
            Licence {
                product: 9,
                plan: 90
            },
            &purchased
        ),
        None
    );
}

#[test]
fn an_ordinary_single_product_renewal_is_unchanged() {
    // The overwhelming majority, and the behaviour that must not move: one
    // item, one licence, upgrade detected exactly as before.
    let purchased = [Item {
        product: 1,
        plan: 10,
    }];
    assert_eq!(
        wanted(
            Licence {
                product: 1,
                plan: 10
            },
            &purchased
        ),
        Some(10)
    );
    assert_eq!(
        wanted(
            Licence {
                product: 1,
                plan: 9
            },
            &purchased
        ),
        Some(10)
    );
}

/// A prepaid bundle: one payment, one period, a licence per member.
///
/// The catalogue sync wrote a single mapping for the CONTAINER — the product
/// that carries the plan and mints no licence of its own — so a buyer paid for
/// three things and the engine could resolve one, for software nobody runs.
/// Every member carries the SAME duration, because they were bought in one
/// payment for one period.
#[tokio::test]
async fn a_prepaid_bundle_gives_every_member_the_same_period() {
    let pool = pool().await;
    let price_id = format!("price_prepaid_{}", tag());
    let (first, first_plan) = product_with_plan(&pool, &tag()).await;
    let (second, second_plan) = product_with_plan(&pool, &tag()).await;

    for (product, plan) in [(&first, &first_plan), (&second, &second_plan)] {
        insert_provider_price_mapping(
            &pool,
            "stripe",
            "@owner",
            product.id,
            product.id,
            plan.id,
            &price_id,
            None,     // no cadence: nothing renews
            true,     // one_off
            Some(90), // the period each member's licence lasts
            Some(4900),
            Some("EUR"),
        )
        .await
        .expect("map the prepaid price to this member");
    }

    let mappings = provider_price_mappings(&pool, "stripe", "@owner", &price_id)
        .await
        .expect("read the mappings");
    assert_eq!(mappings.len(), 2, "one payment, two licences");
    assert!(
        mappings.iter().all(|m| m.duration_days == Some(90)),
        "a member without the duration falls back to the flat default and hands \
         somebody who bought three months a year: {:?}",
        mappings.iter().map(|m| m.duration_days).collect::<Vec<_>>()
    );
    assert!(
        mappings.iter().all(|m| m.billing_interval.is_none()),
        "a prepaid mapping states a duration, not a cadence"
    );
}

/// A retired bundle price still resolves — for every member, not just one.
///
/// A subscriber renews on the OLD price id. Repricing retires the whole member
/// set and creates a replacement for the whole set; if it retired three rows
/// and replaced one, the customer's renewal would resolve a single product and
/// the other two licences would quietly stop being extended.
#[tokio::test]
async fn a_superseded_bundle_price_still_buys_every_member() {
    let pool = pool().await;
    let old_price = format!("price_old_{}", tag());
    let new_price = format!("price_new_{}", tag());
    let (first, first_plan) = product_with_plan(&pool, &tag()).await;
    let (second, second_plan) = product_with_plan(&pool, &tag()).await;
    let members = [(&first, &first_plan), (&second, &second_plan)];

    for (product, plan) in members {
        insert_provider_price_mapping(
            &pool,
            "stripe",
            "@owner",
            product.id,
            product.id,
            plan.id,
            &old_price,
            Some("month"),
            false,
            None,
            None,
            None,
        )
        .await
        .expect("the tariff they subscribed at");
    }

    // The repricing: retire every member's row, create every member's
    // replacement. Both halves, or the bundle comes apart.
    sqlx::query(
        "UPDATE provider_price_mappings SET is_current = FALSE, superseded_at = NOW() \
         WHERE provider = 'stripe' AND price_id = $1",
    )
    .bind(&old_price)
    .execute(&pool)
    .await
    .expect("retire the old set");
    for (product, plan) in members {
        insert_provider_price_mapping(
            &pool,
            "stripe",
            "@owner",
            product.id,
            product.id,
            plan.id,
            &new_price,
            Some("month"),
            false,
            None,
            None,
            None,
        )
        .await
        .expect("the replacement");
    }

    // What a renewal on the OLD id resolves. The reverse lookup keeps answering
    // retired prices precisely so a grandfathered subscriber keeps working.
    let grandfathered = provider_price_mappings(&pool, "stripe", "@owner", &old_price)
        .await
        .expect("read the retired set");
    assert_eq!(
        grandfathered.len(),
        2,
        "a subscriber at the old tariff must still renew EVERY licence they pay for"
    );

    // And a new checkout gets the whole replacement set.
    let current = provider_price_mappings(&pool, "stripe", "@owner", &new_price)
        .await
        .expect("read the current set");
    assert_eq!(current.len(), 2, "the replacement is a bundle too");
    let mut was: Vec<Uuid> = grandfathered.iter().map(|m| m.product_id).collect();
    let mut now: Vec<Uuid> = current.iter().map(|m| m.product_id).collect();
    was.sort();
    now.sort();
    assert_eq!(was, now, "repricing must not change WHAT the price buys");
}

/// A plan sold alone and inside several bundles: every offer coexists.
///
/// The uniqueness rule keyed on the member PLAN, so a plan could be current in
/// one offer only. `bundles.toml` sells `nazelo` four ways — alone, and inside
/// `nazelo-policy`, `nazelo-evidence` and `nazelo-trust` — so three of the four
/// inserts were swallowed by `ON CONFLICT DO NOTHING`, and a buyer of a bundle
/// got its other members' licences and not the one they came for.
#[tokio::test]
async fn one_plan_is_current_in_several_offers_at_once() {
    let pool = pool().await;
    // The shared member, and two containers that both sell it.
    let (member, member_plan) = product_with_plan(&pool, &tag()).await;
    let (other, other_plan) = product_with_plan(&pool, &tag()).await;
    let (bundle_a, _a_plan) = product_with_plan(&pool, &tag()).await;
    let (bundle_b, _b_plan) = product_with_plan(&pool, &tag()).await;

    let standalone = format!("price_alone_{}", tag());
    let price_a = format!("price_a_{}", tag());
    let price_b = format!("price_b_{}", tag());

    // Sold on its own: the product is its own offer.
    insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        member.id,
        member.id,
        member_plan.id,
        &standalone,
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("the standalone offer");

    // …and inside two bundles, each naming its container as the offer.
    for (container, price) in [(&bundle_a, &price_a), (&bundle_b, &price_b)] {
        insert_provider_price_mapping(
            &pool,
            "stripe",
            "@owner",
            container.id,
            member.id,
            member_plan.id,
            price,
            Some("month"),
            false,
            None,
            None,
            None,
        )
        .await
        .expect("the same plan, a different offer");
        insert_provider_price_mapping(
            &pool,
            "stripe",
            "@owner",
            container.id,
            other.id,
            other_plan.id,
            price,
            Some("month"),
            false,
            None,
            None,
            None,
        )
        .await
        .expect("the bundle's second member");
    }

    // Three current rows for one plan at one cadence — one per offer.
    let offers: i64 = sqlx::query_scalar(
        "SELECT COUNT(DISTINCT offer_product_id) FROM provider_price_mappings \
          WHERE provider = 'stripe' AND plan_id = $1 AND is_current \
            AND provider_account = '@owner'",
    )
    .bind(member_plan.id)
    .fetch_one(&pool)
    .await
    .expect("count the offers");
    assert_eq!(
        offers, 3,
        "sold alone and inside two bundles is three offers; the old rule allowed one"
    );

    // And each price buys exactly what it declares.
    let alone = provider_price_mappings(&pool, "stripe", "@owner", &standalone)
        .await
        .expect("read");
    assert_eq!(alone.len(), 1, "the standalone price buys one product");
    assert_eq!(alone[0].product_id, member.id);

    for price in [&price_a, &price_b] {
        let bundled = provider_price_mappings(&pool, "stripe", "@owner", price)
            .await
            .expect("read");
        let products: Vec<Uuid> = bundled.iter().map(|m| m.product_id).collect();
        assert_eq!(bundled.len(), 2, "each bundle price buys both its members");
        assert!(
            products.contains(&member.id) && products.contains(&other.id),
            "including the plan that is also sold alone: {products:?}"
        );
    }
}

/// A plan change reads the STANDALONE offer, never a bundle price.
///
/// A bundle price buys other products too. Switching a subscription onto it
/// would silently sell them, and the customer would be charged for a bundle
/// they did not choose.
#[tokio::test]
async fn a_plan_change_never_lands_on_a_bundle_price() {
    use sawabona_core::db::repositories::standalone_price_for;

    let pool = pool().await;
    let (member, member_plan) = product_with_plan(&pool, &tag()).await;
    let (container, _c_plan) = product_with_plan(&pool, &tag()).await;
    let standalone = format!("price_alone_{}", tag());
    let bundled = format!("price_bundled_{}", tag());

    insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        member.id,
        member.id,
        member_plan.id,
        &standalone,
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("the standalone offer");
    insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        container.id,
        member.id,
        member_plan.id,
        &bundled,
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("the bundle offer");

    let answer = standalone_price_for(
        &pool,
        "stripe",
        "@owner",
        member.id,
        member_plan.id,
        "month",
        false,
    )
    .await
    .expect("read");
    assert_eq!(
        answer.as_deref(),
        Some(standalone.as_str()),
        "the plan's own offer is the answer; a bundle price would sell products \
         the customer never chose"
    );
}
