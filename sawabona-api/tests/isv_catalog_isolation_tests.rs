//! One ISV must not see or touch another ISV's catalogue.
//!
//! **Products and plans were a deliberately GLOBAL catalogue.** That was right
//! while the engine owner was the only party who could write to it: one vendor,
//! one catalogue, and `require_admin` was the whole question.
//!
//! It stops being right the moment a key is issued to an ISV. `require_admin`
//! answers "is this admin-tier", not "whose" — so an admin key bound to one
//! tenant could read every other tenant's products, attach a plan to a product
//! it does not own, and rewrite the schema every plan of that product must obey.
//! The routes already documented a `403 Forbidden — product does not belong to
//! tenant` that could not happen.
//!
//! This is the barrier an ISV console rests on, and it has to be here rather
//! than in the browser: a filter in React is a filter an attacker skips by
//! calling the API directly.
//!
//! Runs against the PostgreSQL named by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here.

use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{PlanRepository, ProductRepository};
use sawabona_core::models::{Plan, Product};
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

fn tag() -> String {
    format!(
        "isv-{}",
        Uuid::new_v4().to_string().split('-').next().unwrap()
    )
}

/// A product owned by `tenant`, with one plan.
async fn seed(pool: &Pool<Postgres>, tenant: &str) -> (Product, Plan) {
    let slug = format!(
        "p-{}",
        Uuid::new_v4().to_string().split('-').next().unwrap()
    );
    let mut product = Product::new(slug.clone(), slug.clone(), "1.0.0".to_string());
    product.tenant_id = tenant.to_string();
    ProductRepository::create(pool, &product)
        .await
        .expect("product");

    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 14900).with_device_limit(2);
    PlanRepository::create(pool, &plan).await.expect("plan");
    (product, plan)
}

#[tokio::test]
async fn a_products_owner_is_recorded_so_it_can_be_checked() {
    // The whole barrier rests on this column being right at creation. It was
    // already written — nothing read it.
    let pool = pool().await;
    let isv = tag();
    let (product, _) = seed(&pool, &isv).await;

    let read = ProductRepository::get_by_id(&pool, product.id)
        .await
        .expect("read")
        .expect("a product");
    assert_eq!(read.tenant_id, isv);
}

#[tokio::test]
async fn a_listing_scoped_to_one_tenant_excludes_the_other() {
    let pool = pool().await;
    let mine = tag();
    let theirs = tag();
    let (my_product, _) = seed(&pool, &mine).await;
    let (their_product, _) = seed(&pool, &theirs).await;

    let scoped = ProductRepository::list_paginated_for(&pool, 200, None, Some(&mine))
        .await
        .expect("list");
    let ids: Vec<Uuid> = scoped.iter().map(|p| p.id).collect();
    assert!(
        ids.contains(&my_product.id),
        "my own product must be listed"
    );
    assert!(
        !ids.contains(&their_product.id),
        "another ISV's product must not appear in my catalogue"
    );
    // Every row that came back really is mine — not just the two seeded here.
    assert!(scoped.iter().all(|p| p.tenant_id == mine));
}

#[tokio::test]
async fn an_unscoped_listing_still_sees_everyone() {
    // The engine owner's master key and the trusted gateway legitimately act
    // for every tenant, and must not lose that.
    let pool = pool().await;
    let mine = tag();
    let theirs = tag();
    let (my_product, _) = seed(&pool, &mine).await;
    let (their_product, _) = seed(&pool, &theirs).await;

    let all = ProductRepository::list_paginated_for(&pool, 200, None, None)
        .await
        .expect("list");
    let ids: Vec<Uuid> = all.iter().map(|p| p.id).collect();
    assert!(ids.contains(&my_product.id));
    assert!(ids.contains(&their_product.id));
}

#[tokio::test]
async fn the_filter_is_in_the_query_not_after_it() {
    // **Why this matters more than it looks.** Fetching a page and discarding
    // the rows that belong to someone else returns short pages, and eventually
    // an empty one with a cursor still pointing forward — which a caller reads
    // as "no more products" and stops on. Asking for a page of one, twice,
    // proves the page size and the ownership rule are applied by the same
    // statement.
    let pool = pool().await;
    let mine = tag();
    let theirs = tag();
    // Interleave so a post-filter would return an empty first page.
    let (_, _) = seed(&pool, &theirs).await;
    let (a, _) = seed(&pool, &mine).await;
    let (_, _) = seed(&pool, &theirs).await;
    let (b, _) = seed(&pool, &mine).await;

    let first = ProductRepository::list_paginated_for(&pool, 1, None, Some(&mine))
        .await
        .expect("page 1");
    assert_eq!(first.len(), 1, "a full page must come back full");
    let cursor = first.last().map(|p| (p.created_at, p.id));

    let second = ProductRepository::list_paginated_for(&pool, 1, cursor, Some(&mine))
        .await
        .expect("page 2");
    assert_eq!(second.len(), 1);

    let seen: Vec<Uuid> = first.iter().chain(second.iter()).map(|p| p.id).collect();
    assert!(seen.contains(&a.id) && seen.contains(&b.id));
}

#[tokio::test]
async fn a_plan_is_reached_through_the_product_that_owns_it() {
    // A plan carries no tenant of its own, so every check on one has to resolve
    // its product first. This pins that the link exists and is right.
    let pool = pool().await;
    let isv = tag();
    let (product, plan) = seed(&pool, &isv).await;

    let read = PlanRepository::get_by_id(&pool, plan.id)
        .await
        .expect("read")
        .expect("a plan");
    assert_eq!(read.product_id, product.id);

    let owner = ProductRepository::get_by_id(&pool, read.product_id)
        .await
        .expect("read")
        .expect("a product");
    assert_eq!(owner.tenant_id, isv);
}

#[tokio::test]
async fn a_product_created_under_the_wrong_tenant_can_be_moved_back() {
    // **Why this is possible at all.** A product records its owner from the
    // request's tenant context, so a call that forgot `X-Tenant-Id` lands on
    // the default tenant. Cosmetic while the catalogue was global; now that
    // ownership is ENFORCED it means the product is invisible to the tenant it
    // belongs to, and there is no delete route either — it would be stranded.
    let pool = pool().await;
    let intended = tag();
    let (product, _) = seed(&pool, "deftnt").await;

    // Not visible to its rightful owner while mis-owned.
    let before = ProductRepository::list_paginated_for(&pool, 200, None, Some(&intended))
        .await
        .expect("list");
    assert!(!before.iter().any(|p| p.id == product.id));

    let mut moved = ProductRepository::get_by_id(&pool, product.id)
        .await
        .expect("read")
        .expect("a product");
    moved.tenant_id = intended.clone();
    ProductRepository::update(&pool, &moved)
        .await
        .expect("update");

    let after = ProductRepository::list_paginated_for(&pool, 200, None, Some(&intended))
        .await
        .expect("list");
    assert!(
        after.iter().any(|p| p.id == product.id),
        "after the correction its owner must see it"
    );
    // And the tenant it was wrongly under no longer does.
    let old = ProductRepository::list_paginated_for(&pool, 200, None, Some("deftnt"))
        .await
        .expect("list");
    assert!(!old.iter().any(|p| p.id == product.id));
}
