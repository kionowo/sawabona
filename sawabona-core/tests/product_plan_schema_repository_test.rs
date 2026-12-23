//! Integration tests for `ProductPlanSchemaRepository` (ADR-001 step 2b).

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use sawabona_core::db::repositories::ProductPlanSchemaRepository;
use sawabona_core::models::ProductPlanSchema;
use serde_json::json;
use serial_test::serial;

fn sample_schema(version: i32) -> serde_json::Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "WidgetPlanMetadata",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "schema_version": {"type": "integer", "const": version},
            "allows_byok": {"type": "boolean"}
        },
        "required": ["schema_version", "allows_byok"]
    })
}

// `#[serial]`, like the rest of the DB-touching suite.
//
// `TestDatabase::setup()` TRUNCATEs the schema, and `common/db.rs` compiles its
// own `#[serial]` self-tests into every binary that does `mod common;` — so an
// unguarded test here races those as well as its siblings.
//
// These passed for a long time by accident: `setup()` re-ran the whole
// migration set per test, and the delay serialised them. Making it run once per
// process removed the delay and left the race visible.
#[tokio::test]
#[serial]
async fn insert_and_get_round_trip() {
    let db = TestDatabase::setup().await;
    let product = insert_test_product(db.pool()).await.unwrap();

    let schema = ProductPlanSchema::new(product.id, 1, sample_schema(1));
    ProductPlanSchemaRepository::insert(db.pool(), &schema)
        .await
        .unwrap();

    let fetched = ProductPlanSchemaRepository::get(db.pool(), product.id, 1)
        .await
        .unwrap()
        .expect("schema missing after insert");

    assert_eq!(fetched.product_id, product.id);
    assert_eq!(fetched.schema_version, 1);
    assert_eq!(fetched.schema_json, schema.schema_json);

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn get_latest_returns_highest_version() {
    let db = TestDatabase::setup().await;
    let product = insert_test_product(db.pool()).await.unwrap();

    for v in [1, 3, 2] {
        let schema = ProductPlanSchema::new(product.id, v, sample_schema(v));
        ProductPlanSchemaRepository::insert(db.pool(), &schema)
            .await
            .unwrap();
    }

    let latest = ProductPlanSchemaRepository::get_latest(db.pool(), product.id)
        .await
        .unwrap()
        .expect("missing latest");
    assert_eq!(latest.schema_version, 3);

    let all = ProductPlanSchemaRepository::list_by_product(db.pool(), product.id)
        .await
        .unwrap();
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].schema_version, 1);
    assert_eq!(all[1].schema_version, 2);
    assert_eq!(all[2].schema_version, 3);

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn duplicate_pk_insert_errors() {
    let db = TestDatabase::setup().await;
    let product = insert_test_product(db.pool()).await.unwrap();

    let s1 = ProductPlanSchema::new(product.id, 1, sample_schema(1));
    ProductPlanSchemaRepository::insert(db.pool(), &s1)
        .await
        .unwrap();

    let s2 = ProductPlanSchema::new(product.id, 1, sample_schema(1));
    let err = ProductPlanSchemaRepository::insert(db.pool(), &s2).await;
    assert!(
        err.is_err(),
        "expected PK violation on duplicate (product_id, schema_version)"
    );

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn get_latest_returns_none_for_unknown_product() {
    let db = TestDatabase::setup().await;
    let result = ProductPlanSchemaRepository::get_latest(db.pool(), uuid::Uuid::new_v4())
        .await
        .unwrap();
    assert!(result.is_none());
    db.teardown().await;
}
