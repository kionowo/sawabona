//! A licence and a usage right must not be able to reach each other.
//!
//! The engine now sells two things. One is a key somebody types into software
//! they installed, proven by an HMAC against a challenge; the other is a right
//! an account holds, proven by being signed in. They share a buyer, a plan and
//! a payment, and nothing else — and that has to be true in the tables, not
//! only in the intention, because the whole value of the licence side is that
//! a key cannot be conjured.
//!
//! What these tests hold down:
//!   * granting a right mints no licence and no pending key — the keyless path
//!     cannot become a way to obtain one;
//!   * a licence grants no right — the two are not mirrors of each other;
//!   * a right's id is not a licence id, so nothing that looks one up by id
//!     can be handed the other;
//!   * a cancellation from another payment account ends nothing;
//!   * an environment is a wall: a right bought in test is not found in live.
//!
//! Runs against the PostgreSQL named by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here.

use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{
    LicenseRepository, PlanRepository, ProductRepository, UsageRightRepository,
};
use sawabona_core::models::{License, LicenseStatus, Plan, Product};
use sqlx::{Pool, Postgres};
use uuid::Uuid;

mod common;

async fn pool() -> Pool<Postgres> {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    create_pool(&config.database).await.expect("pool")
}

fn short() -> String {
    Uuid::new_v4()
        .to_string()
        .split('-')
        .next()
        .unwrap()
        .to_string()
}

/// A product and a plan. `issues_key` decides which of the two it sells.
async fn seed(pool: &Pool<Postgres>, issues_key: bool) -> (Product, Plan) {
    let slug = format!("iso-{}", short());
    let mut product = Product::new(slug.clone(), slug.clone(), "1.0.0".to_string());
    product.issues_key = issues_key;
    product.key_slug = if issues_key {
        short()[..6].to_string()
    } else {
        String::new()
    };
    ProductRepository::create(pool, &product)
        .await
        .expect("product");

    let plan = Plan::new("Premium".to_string(), product.id, "premium", 999);
    PlanRepository::create(pool, &plan).await.expect("plan");
    (product, plan)
}

async fn grant(
    pool: &Pool<Postgres>,
    tenant: &str,
    product: &Product,
    plan: &Plan,
    environment: &str,
    account: &str,
) -> Uuid {
    let mut tx = pool.begin().await.expect("tx");
    let id = UsageRightRepository::grant_or_extend_in_tx(
        &mut tx,
        tenant,
        product.id,
        plan.id,
        chrono::Utc::now() + chrono::Duration::days(30),
        environment,
        account,
    )
    .await
    .expect("grant");
    tx.commit().await.expect("commit");
    id
}

#[tokio::test]
async fn a_granted_right_mints_no_licence_and_no_key() {
    let pool = pool().await;
    let tenant = format!("player-{}", short());
    let (product, plan) = seed(&pool, false).await;

    let right_id = grant(&pool, &tenant, &product, &plan, "test", "@owner").await;

    // Nothing in the licence table for this buyer, on this product or any
    // other: the keyless path is not a back door to a key.
    let licences: i64 = sqlx::query_scalar("SELECT count(*) FROM licenses WHERE tenant_id = $1")
        .bind(&tenant)
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(licences, 0, "a usage right minted a licence");

    // And no plaintext waiting to be collected — there is none to stash.
    let pending: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pending_license_keys p \
         JOIN licenses l ON l.id = p.license_id WHERE l.tenant_id = $1",
    )
    .bind(&tenant)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(pending, 0, "a usage right left a pending key");

    // The id of a right is not the id of a licence. Anything that resolves a
    // licence by id is handed nothing when given one.
    assert!(LicenseRepository::get_by_id(&pool, right_id)
        .await
        .expect("lookup")
        .is_none());
}

#[tokio::test]
async fn a_licence_grants_no_right() {
    let pool = pool().await;
    let tenant = format!("customer-{}", short());
    let (product, plan) = seed(&pool, true).await;

    let mut licence = License::with_tenant(
        tenant.clone(),
        &format!("saw_k_{}", short()),
        product.id,
        plan.id,
        1,
        365,
    );
    licence.environment = "test".to_string();
    LicenseRepository::create(&pool, &licence)
        .await
        .expect("licence");

    let right = UsageRightRepository::find(&pool, &tenant, product.id, "test")
        .await
        .expect("lookup");
    assert!(
        right.is_none(),
        "holding a licence produced a usage right — the two are not mirrors"
    );
}

#[tokio::test]
async fn an_environment_is_a_wall() {
    let pool = pool().await;
    let tenant = format!("player-{}", short());
    let (product, plan) = seed(&pool, false).await;

    grant(&pool, &tenant, &product, &plan, "test", "@owner").await;

    assert!(
        UsageRightRepository::find(&pool, &tenant, product.id, "live")
            .await
            .expect("lookup")
            .is_none(),
        "a right bought in test was found in live"
    );
    assert!(
        UsageRightRepository::find(&pool, &tenant, product.id, "test")
            .await
            .expect("lookup")
            .is_some()
    );
}

#[tokio::test]
async fn a_cancellation_from_another_account_ends_nothing() {
    let pool = pool().await;
    let tenant = format!("player-{}", short());
    let (product, plan) = seed(&pool, false).await;
    let right_id = grant(&pool, &tenant, &product, &plan, "test", "@owner").await;

    let subscription = format!("sub_{}", short());
    let mut tx = pool.begin().await.expect("tx");
    UsageRightRepository::link_subscription_in_tx(
        &mut tx,
        right_id,
        "Stripe",
        &subscription,
        "@owner",
    )
    .await
    .expect("link");
    tx.commit().await.expect("commit");

    // Somebody else's account names the same subscription reference — a
    // provider issues one per account, so the string proves nothing on its own.
    let mut tx = pool.begin().await.expect("tx");
    let ended = UsageRightRepository::end_by_subscription_in_tx(
        &mut tx,
        "Stripe",
        &subscription,
        "acct_somebody_else",
        LicenseStatus::Suspended,
    )
    .await
    .expect("end");
    tx.commit().await.expect("commit");
    assert!(ended.is_empty(), "a foreign account ended a right");

    let still = UsageRightRepository::find(&pool, &tenant, product.id, "test")
        .await
        .expect("lookup")
        .expect("right");
    assert!(
        still.is_active(),
        "the right was ended by a foreign account"
    );

    // The collecting account ends it, and only it.
    let mut tx = pool.begin().await.expect("tx");
    let ended = UsageRightRepository::end_by_subscription_in_tx(
        &mut tx,
        "Stripe",
        &subscription,
        "@owner",
        LicenseStatus::Suspended,
    )
    .await
    .expect("end");
    tx.commit().await.expect("commit");
    assert_eq!(ended, vec![right_id]);
}

#[tokio::test]
async fn a_reversed_payment_revokes_the_right_it_bought() {
    // Money returned and access kept is the one outcome nobody can reconcile.
    let pool = pool().await;
    let tenant = format!("player-{}", short());
    let (product, plan) = seed(&pool, false).await;
    let right_id = grant(&pool, &tenant, &product, &plan, "test", "@owner").await;

    let purchase = format!("pi_{}", short());
    let mut tx = pool.begin().await.expect("tx");
    UsageRightRepository::link_purchase_in_tx(&mut tx, right_id, "Stripe", &purchase, "@owner")
        .await
        .expect("link");
    tx.commit().await.expect("commit");

    // The payment is found from its own reference, on the account that took it.
    let found = UsageRightRepository::find_by_purchase(&pool, "Stripe", &purchase, "@owner")
        .await
        .expect("lookup");
    assert_eq!(
        found.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![right_id]
    );

    // Another account naming the same reference reaches nothing.
    assert!(
        UsageRightRepository::find_by_purchase(&pool, "Stripe", &purchase, "acct_other")
            .await
            .expect("lookup")
            .is_empty(),
        "a foreign account resolved someone else's payment"
    );

    let mut tx = pool.begin().await.expect("tx");
    let ended = UsageRightRepository::end_by_purchase_in_tx(
        &mut tx,
        "Stripe",
        &purchase,
        "@owner",
        LicenseStatus::Revoked,
    )
    .await
    .expect("revoke");
    tx.commit().await.expect("commit");
    assert_eq!(ended, vec![right_id]);

    let after = UsageRightRepository::find(&pool, &tenant, product.id, "test")
        .await
        .expect("lookup")
        .expect("right");
    assert!(!after.is_active());
    // Revoked, not suspended: a refund is a sale that did not happen, and the
    // person asking why they lost access must not be told the same thing as
    // somebody who simply stopped paying.
    assert_eq!(after.refusal_reason(), Some("right_revoked"));
}

#[tokio::test]
async fn a_renewal_restates_the_period_instead_of_stacking_rows() {
    let pool = pool().await;
    let tenant = format!("player-{}", short());
    let (product, plan) = seed(&pool, false).await;

    let first = grant(&pool, &tenant, &product, &plan, "test", "@owner").await;
    let second = grant(&pool, &tenant, &product, &plan, "test", "@owner").await;
    assert_eq!(first, second, "a renewal created a second right");

    let rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM usage_rights WHERE tenant_id = $1 AND product_id = $2",
    )
    .bind(&tenant)
    .bind(product.id)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(rows, 1, "twelve months of a subscription must be one row");
}

// ── One payment, several rights; one reference, several accounts ────────────
//
// The linkage tables were keyed on `(provider, reference)` and the write
// replaced the right on conflict. A bundle — two products, two rights, ONE
// subscription and ONE payment — kept the link to the second right only, and
// two accounts holding the same reference overwrote each other's. Both are
// now rows of their own, and every lifecycle write reaches all of them.

/// A bundle's rights are all reached by the subscription and the payment
/// that bought them.
#[tokio::test]
async fn a_bundle_links_every_right_and_an_ending_reaches_them_all() {
    let pool = pool().await;
    let tenant = format!("player-{}", short());
    let (product_a, plan_a) = seed(&pool, false).await;
    let (product_b, plan_b) = seed(&pool, false).await;
    let right_a = grant(&pool, &tenant, &product_a, &plan_a, "test", "@owner").await;
    let right_b = grant(&pool, &tenant, &product_b, &plan_b, "test", "@owner").await;

    let subscription = format!("sub_{}", short());
    let purchase = format!("pi_{}", short());
    let mut tx = pool.begin().await.expect("tx");
    for right in [right_a, right_b] {
        UsageRightRepository::link_subscription_in_tx(
            &mut tx,
            right,
            "Stripe",
            &subscription,
            "@owner",
        )
        .await
        .expect("link sub");
        UsageRightRepository::link_purchase_in_tx(&mut tx, right, "Stripe", &purchase, "@owner")
            .await
            .expect("link purchase");
    }
    // Written twice — a renewal re-links — and still one row per right.
    UsageRightRepository::link_subscription_in_tx(
        &mut tx,
        right_a,
        "Stripe",
        &subscription,
        "@owner",
    )
    .await
    .expect("relink");
    tx.commit().await.expect("commit");

    let mut bought: Vec<Uuid> =
        UsageRightRepository::find_by_purchase(&pool, "Stripe", &purchase, "@owner")
            .await
            .expect("lookup")
            .into_iter()
            .map(|r| r.id)
            .collect();
    bought.sort();
    let mut both = vec![right_a, right_b];
    both.sort();
    assert_eq!(bought, both, "the payment must reach both rights it bought");

    let mut tx = pool.begin().await.expect("tx");
    let mut ended = UsageRightRepository::end_by_subscription_in_tx(
        &mut tx,
        "Stripe",
        &subscription,
        "@owner",
        LicenseStatus::Suspended,
    )
    .await
    .expect("end");
    tx.commit().await.expect("commit");
    ended.sort();
    assert_eq!(ended, both, "the subscription's end must reach both rights");
    for (product, right) in [(&product_a, right_a), (&product_b, right_b)] {
        let after = UsageRightRepository::find(&pool, &tenant, product.id, "test")
            .await
            .expect("lookup")
            .expect("right");
        assert_eq!(after.id, right);
        assert!(
            !after.is_active(),
            "right {right} survived the subscription's end"
        );
    }
}

/// Two accounts, the same reference: each keeps its own link, and ending the
/// subscription on one account leaves the other's customer alone.
#[tokio::test]
async fn two_accounts_sharing_a_reference_keep_their_own_links() {
    let pool = pool().await;
    let tenant_x = format!("player-{}", short());
    let tenant_y = format!("player-{}", short());
    let (product_x, plan_x) = seed(&pool, false).await;
    let (product_y, plan_y) = seed(&pool, false).await;
    let account_x = format!("acct_{}", short());
    let account_y = format!("acct_{}", short());
    let right_x = grant(&pool, &tenant_x, &product_x, &plan_x, "live", &account_x).await;
    let right_y = grant(&pool, &tenant_y, &product_y, &plan_y, "live", &account_y).await;

    let shared = format!("sub_{}", short());
    let mut tx = pool.begin().await.expect("tx");
    UsageRightRepository::link_subscription_in_tx(&mut tx, right_x, "Stripe", &shared, &account_x)
        .await
        .expect("link x");
    // Used to replace the row above: same provider, same reference.
    UsageRightRepository::link_subscription_in_tx(&mut tx, right_y, "Stripe", &shared, &account_y)
        .await
        .expect("link y");
    tx.commit().await.expect("commit");

    let mut tx = pool.begin().await.expect("tx");
    let ended = UsageRightRepository::end_by_subscription_in_tx(
        &mut tx,
        "Stripe",
        &shared,
        &account_x,
        LicenseStatus::Suspended,
    )
    .await
    .expect("end");
    tx.commit().await.expect("commit");
    assert_eq!(
        ended,
        vec![right_x],
        "account X ends its own right, and only it"
    );

    let y = UsageRightRepository::find(&pool, &tenant_y, product_y.id, "live")
        .await
        .expect("lookup")
        .expect("right");
    assert!(
        y.is_active(),
        "account Y's customer was cut off by X's cancellation"
    );

    let mut tx = pool.begin().await.expect("tx");
    let ended = UsageRightRepository::end_by_subscription_in_tx(
        &mut tx,
        "Stripe",
        &shared,
        &account_y,
        LicenseStatus::Suspended,
    )
    .await
    .expect("end");
    tx.commit().await.expect("commit");
    assert_eq!(
        ended,
        vec![right_y],
        "account Y's link must still be there to act on"
    );
}
