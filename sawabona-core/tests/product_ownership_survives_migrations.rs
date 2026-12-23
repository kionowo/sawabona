//! `products.tenant_id` must survive a migration run.
//!
//! Two migrations used to contradict each other inside the same
//! `run_migrations`: an old one dropped `products.tenant_id` (guarded on the
//! column existing), a newer one re-added it `NOT NULL DEFAULT 'deftnt'` for
//! the billing kill-switch. Because the re-add put the column back, the drop's
//! guard was true again on the next run — so every single `db migrate` dropped
//! and re-created the column, resetting every product to the default tenant.
//!
//! That is the exact state the kill-switch reads to decide whose products to
//! deactivate when a platform subscription lapses. With every product on the
//! default tenant, no ISV could be cut off individually, and any tenant that
//! did land on the default would take the operator's own catalogue with it.
//!
//! Everything lives in ONE `#[serial]` test on purpose: `TestDatabase::setup()`
//! truncates for isolation, so parallel tests sharing this database delete each
//! other's fixtures — which is exactly what a split version did. Same
//! convention as the other DB integration tests (see docs/testing).
//!
//! Run with:
//!   SAWABONA_DATABASE__URL=postgres://postgres:postgres@localhost:5432/sawabona_ctest \
//!     cargo test --test product_ownership_survives_migrations -- --test-threads=1

mod common;

use chrono::Utc;
use common::db::TestDatabase;
use serial_test::serial;
use sqlx::Row;
use uuid::Uuid;

async fn insert_product(pool: &sqlx::PgPool, slug: &str, tenant: &str) -> Uuid {
    let id = Uuid::new_v4();
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO products (id, tenant_id, name, slug, key_slug, is_active, version, created_at, updated_at)
         VALUES ($1, $2, $3, $4, LEFT($4, 16), true, '1.0.0', $5, $5)",
    )
    .bind(id)
    .bind(tenant)
    .bind(format!("Product {slug}"))
    .bind(slug)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert product");
    id
}

async fn tenant_of(pool: &sqlx::PgPool, id: Uuid) -> String {
    sqlx::query("SELECT tenant_id FROM products WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("product row")
        .get::<String, _>("tenant_id")
}

#[tokio::test]
#[serial]
async fn product_ownership_survives_migrations() {
    let db = TestDatabase::setup().await;
    let pool = db.pool();

    let suffix = Uuid::new_v4().simple().to_string();
    let owned = insert_product(pool, &format!("owned-{suffix}"), "theaistep").await;
    let isv = insert_product(pool, &format!("isv-{suffix}"), "isv-acme").await;

    // A deployment migrates on every restart, and the original failure mode was
    // "every run wipes it" — so the repetition is part of the contract.
    for run in 1..=3 {
        db.run_migrations()
            .await
            .expect("re-running migrations failed");

        assert_eq!(
            tenant_of(pool, owned).await,
            "theaistep",
            "run {run}: the operator's own products were reset to the default tenant"
        );
        assert_eq!(
            tenant_of(pool, isv).await,
            "isv-acme",
            "run {run}: an ISV's products were reset to the default tenant"
        );
    }

    // The legacy consolidation block is gated on this index being ABSENT. If it
    // ever stopped being created, that block would run on every migration
    // again — its dedupe DELETEs included.
    let indexdef: String = sqlx::query(
        "SELECT indexdef FROM pg_indexes
         WHERE schemaname = 'public' AND indexname = 'idx_products_slug'",
    )
    .fetch_optional(pool)
    .await
    .expect("query pg_indexes")
    .expect("idx_products_slug must exist after migrations")
    .get("indexdef");

    assert!(
        indexdef.contains("UNIQUE"),
        "idx_products_slug must be UNIQUE, got: {indexdef}"
    );

    db.teardown().await;
}

/// The reassignment primitives behind `sawabona product reassign`.
///
/// Separate `#[serial]` test rather than a separate file: `TestDatabase::setup()`
/// truncates, and serial execution is what keeps two tests from deleting each
/// other's fixtures.
#[tokio::test]
#[serial]
async fn reassignment_primitives_respect_their_guards() {
    use sawabona_core::db::repositories::ProductRepository;

    let db = TestDatabase::setup().await;
    let pool = db.pool();
    let s = Uuid::new_v4().simple().to_string();

    let on_default = insert_product(pool, &format!("a-{s}"), "deftnt").await;
    let on_isv = insert_product(pool, &format!("b-{s}"), "isv-acme").await;

    // Guarded move: only touches rows still on the named `from` tenant, so an
    // automated re-run can never claim a product an ISV genuinely owns.
    assert!(
        ProductRepository::reassign_tenant(pool, on_default, "deftnt", "theaistep")
            .await
            .expect("reassign"),
        "a product on the default tenant should move"
    );
    assert!(
        !ProductRepository::reassign_tenant(pool, on_isv, "deftnt", "theaistep")
            .await
            .expect("reassign"),
        "a product owned by an ISV must NOT be claimed by the guarded move"
    );
    assert_eq!(tenant_of(pool, on_default).await, "theaistep");
    assert_eq!(tenant_of(pool, on_isv).await, "isv-acme");

    // Guarded move is idempotent: the row is no longer on `from`.
    assert!(
        !ProductRepository::reassign_tenant(pool, on_default, "deftnt", "theaistep")
            .await
            .expect("reassign"),
        "second guarded run must report nothing moved"
    );

    // Bulk guarded sweep.
    let back = insert_product(pool, &format!("c-{s}"), "deftnt").await;
    let moved = ProductRepository::reassign_all_from(pool, "deftnt", "theaistep")
        .await
        .expect("bulk from");
    assert_eq!(moved, 1, "only the row on the default tenant should move");
    assert_eq!(tenant_of(pool, back).await, "theaistep");
    assert_eq!(
        tenant_of(pool, on_isv).await,
        "isv-acme",
        "the bulk guarded sweep must leave other tenants alone"
    );

    // Unconditional single move — the operator named this product explicitly.
    assert!(
        ProductRepository::set_tenant(pool, on_isv, "theaistep")
            .await
            .expect("set_tenant"),
        "an explicitly named product moves whatever its owner"
    );
    assert!(
        !ProductRepository::set_tenant(pool, on_isv, "theaistep")
            .await
            .expect("set_tenant"),
        "set_tenant is idempotent: no row changes when already there"
    );

    // Unconditional bulk — the single-tenant case where the operator owns the
    // whole catalogue. Idempotent for the same reason.
    let stray = insert_product(pool, &format!("d-{s}"), "someone-else").await;
    let moved = ProductRepository::reassign_all(pool, "theaistep")
        .await
        .expect("bulk all");
    assert_eq!(moved, 1, "only the stray row was on another tenant");
    assert_eq!(tenant_of(pool, stray).await, "theaistep");
    assert_eq!(
        ProductRepository::reassign_all(pool, "theaistep")
            .await
            .expect("bulk all"),
        0,
        "a second sweep must move nothing rather than re-stamp every row"
    );

    db.teardown().await;
}
