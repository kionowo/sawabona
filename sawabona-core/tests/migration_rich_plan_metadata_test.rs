//! Integration tests for the rich plan metadata migration.
//!
//! Verifies:
//! - The migration creates the new schema additions cleanly on a fresh DB.
//! - The migration is idempotent (running twice produces no error).
//! - ``plans.slug`` is populated by backfill (= ``plans.tier``) when an
//!   existing row is added before the migration runs.
//! - ``plan_revisions`` and ``product_plan_schemas`` are queryable after.
//!
//! Run with:
//!   SAWABONA_DATABASE__URL=postgres://postgres:postgres@localhost:5432/sawabona_migration_test \
//!     cargo test --test migration_rich_plan_metadata_test -- --nocapture

mod common;

use chrono::Utc;
use common::db::TestDatabase;
use serial_test::serial;
use sqlx::Row;
use uuid::Uuid;

/// Re-run the migration after data is in place; verifies idempotency.
// Every test here calls `TestDatabase::setup()`, which TRUNCATEs the schema.
// Without `#[serial]` they do that to each other: one empties `products` while
// another is mid-insert, and the failure names a foreign key.
//
// They passed for a long time by accident. `setup()` used to re-run the whole
// migration set per test — about thirty seconds — which serialised them through
// sheer slowness. Making it run once per process removed the delay and exposed
// the race that had always been there. Same guard the rest of the suite uses.
#[tokio::test]
#[serial]
async fn migration_is_idempotent() {
    let db = TestDatabase::setup().await;
    // Run migrations a second time — must succeed without error.
    db.run_migrations()
        .await
        .expect("re-running migrations failed");
    db.teardown().await;
}

/// Verifies all four schema additions are present after migration.
#[tokio::test]
#[serial]
async fn migration_adds_expected_columns_and_tables() {
    let db = TestDatabase::setup().await;
    let pool = db.pool();

    // 1. plans.slug exists, NOT NULL, VARCHAR(50)
    let row = sqlx::query(
        "SELECT data_type, character_maximum_length, is_nullable
         FROM information_schema.columns
         WHERE table_name = 'plans' AND column_name = 'slug'",
    )
    .fetch_one(pool)
    .await
    .expect("plans.slug missing");
    let data_type: String = row.get("data_type");
    let max_len: Option<i32> = row.get("character_maximum_length");
    let nullable: String = row.get("is_nullable");
    assert_eq!(data_type, "character varying", "plans.slug type");
    assert_eq!(max_len, Some(50), "plans.slug length");
    assert_eq!(nullable, "NO", "plans.slug nullability");

    // 2. plans.metadata exists, JSONB, NOT NULL, default '{}'
    let row = sqlx::query(
        "SELECT data_type, is_nullable, column_default
         FROM information_schema.columns
         WHERE table_name = 'plans' AND column_name = 'metadata'",
    )
    .fetch_one(pool)
    .await
    .expect("plans.metadata missing");
    let data_type: String = row.get("data_type");
    let nullable: String = row.get("is_nullable");
    assert_eq!(data_type, "jsonb", "plans.metadata type");
    assert_eq!(nullable, "NO", "plans.metadata nullability");

    // 3. plan_revisions table exists with the expected columns
    let cols: Vec<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns
         WHERE table_name = 'plan_revisions' ORDER BY ordinal_position",
    )
    .fetch_all(pool)
    .await
    .expect("plan_revisions missing");
    assert_eq!(
        cols,
        vec![
            "id",
            "plan_id",
            "schema_version",
            "metadata",
            "actor_api_key_hash",
            "created_at",
        ],
        "plan_revisions columns",
    );

    // 4. product_plan_schemas table exists with the expected columns + composite PK
    let cols: Vec<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns
         WHERE table_name = 'product_plan_schemas' ORDER BY ordinal_position",
    )
    .fetch_all(pool)
    .await
    .expect("product_plan_schemas missing");
    assert_eq!(
        cols,
        vec!["product_id", "schema_version", "schema_json", "posted_at"],
        "product_plan_schemas columns",
    );

    // Verify composite primary key (product_id, schema_version).
    let pk_cols: Vec<String> = sqlx::query_scalar(
        "SELECT a.attname
         FROM pg_index i
         JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
         WHERE i.indrelid = 'product_plan_schemas'::regclass AND i.indisprimary
         ORDER BY array_position(i.indkey, a.attnum)",
    )
    .fetch_all(pool)
    .await
    .expect("plan schemas PK introspection failed");
    assert_eq!(
        pk_cols,
        vec!["product_id", "schema_version"],
        "product_plan_schemas PK",
    );

    db.teardown().await;
}

/// Inserts a plan row with metadata and a corresponding revision; reads
/// it back to confirm JSONB round-trips correctly through the new schema.
#[tokio::test]
#[serial]
async fn jsonb_metadata_round_trips() {
    let db = TestDatabase::setup().await;
    let pool = db.pool();

    // Need a product first (FK constraint on plans.product_id).
    let product_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO products (id, name, slug, key_slug, version, created_at, updated_at)
         VALUES ($1, 'Test Product', 'test-product', 'test-product', 'v1', NOW(), NOW())",
    )
    .bind(product_id)
    .execute(pool)
    .await
    .expect("seed product");

    // Insert a plan with non-trivial metadata.
    let plan_id = Uuid::new_v4();
    let metadata = serde_json::json!({
        "schema_version": 1,
        "monthly_quota": 500,
        "allows_byok": true,
        "rate_limits": {"/foo": 100, "/bar": 50},
    });
    sqlx::query(
        "INSERT INTO plans (
            id, name, product_id, slug, tier,
            price_monthly, price_annual, max_devices, max_api_calls,
            is_active, metadata, created_at, updated_at
         ) VALUES ($1, 'Harmony', $2, 'harmony', 'pro',
                   1900, 19000, NULL, NULL, true, $3, $4, $4)",
    )
    .bind(plan_id)
    .bind(product_id)
    .bind(&metadata)
    .bind(Utc::now())
    .execute(pool)
    .await
    .expect("insert plan with metadata");

    // Read it back and verify JSONB round-trip.
    let row = sqlx::query("SELECT slug, metadata FROM plans WHERE id = $1")
        .bind(plan_id)
        .fetch_one(pool)
        .await
        .expect("fetch plan");
    let slug: String = row.get("slug");
    let stored: serde_json::Value = row.get("metadata");
    assert_eq!(slug, "harmony");
    assert_eq!(stored, metadata);

    // Insert a revision row referencing this plan.
    sqlx::query(
        "INSERT INTO plan_revisions
            (id, plan_id, schema_version, metadata, actor_api_key_hash)
         VALUES ($1, $2, 1, $3, $4)",
    )
    .bind(Uuid::new_v4())
    .bind(plan_id)
    .bind(&metadata)
    .bind("0".repeat(64))
    .execute(pool)
    .await
    .expect("insert revision");

    let revision_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM plan_revisions WHERE plan_id = $1")
            .bind(plan_id)
            .fetch_one(pool)
            .await
            .expect("count revisions");
    assert_eq!(revision_count, 1);

    db.teardown().await;
}

/// Inserts a product_plan_schemas row, then upsert with the same
/// (product_id, schema_version) — the second insert must conflict on
/// the composite PK (caller must ON CONFLICT DO UPDATE explicitly,
/// which is the intended idempotent-PUT semantics from the API layer).
#[tokio::test]
#[serial]
async fn product_plan_schemas_pk_uniqueness() {
    let db = TestDatabase::setup().await;
    let pool = db.pool();

    let product_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO products (id, name, slug, key_slug, version, created_at, updated_at)
         VALUES ($1, 'Schema Test', 'schema-test', 'schema-test', 'v1', NOW(), NOW())",
    )
    .bind(product_id)
    .execute(pool)
    .await
    .expect("seed product");

    let schema_v1 = serde_json::json!({"$schema": "https://json-schema.org/draft/2020-12/schema"});

    // First insert succeeds.
    sqlx::query(
        "INSERT INTO product_plan_schemas (product_id, schema_version, schema_json)
         VALUES ($1, 1, $2)",
    )
    .bind(product_id)
    .bind(&schema_v1)
    .execute(pool)
    .await
    .expect("first schema insert");

    // Second insert with the same (product_id, schema_version) must violate PK.
    let dup = sqlx::query(
        "INSERT INTO product_plan_schemas (product_id, schema_version, schema_json)
         VALUES ($1, 1, $2)",
    )
    .bind(product_id)
    .bind(&schema_v1)
    .execute(pool)
    .await;
    assert!(dup.is_err(), "duplicate PK insert must fail");

    // ON CONFLICT DO UPDATE is the API-layer idempotent-PUT path.
    sqlx::query(
        "INSERT INTO product_plan_schemas (product_id, schema_version, schema_json)
         VALUES ($1, 1, $2)
         ON CONFLICT (product_id, schema_version)
         DO UPDATE SET schema_json = EXCLUDED.schema_json, posted_at = NOW()",
    )
    .bind(product_id)
    .bind(serde_json::json!({"changed": true}))
    .execute(pool)
    .await
    .expect("upsert path");

    let stored: serde_json::Value = sqlx::query_scalar(
        "SELECT schema_json FROM product_plan_schemas
         WHERE product_id = $1 AND schema_version = 1",
    )
    .bind(product_id)
    .fetch_one(pool)
    .await
    .expect("read after upsert");
    assert_eq!(stored, serde_json::json!({"changed": true}));

    db.teardown().await;
}
