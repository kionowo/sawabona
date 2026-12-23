//! Integration tests for `PlanRevisionRepository` (ADR-001 step 2b).

mod common;

use common::db::TestDatabase;
use common::fixtures::{insert_test_plan, insert_test_product};
use sawabona_core::db::repositories::PlanRevisionRepository;
use sawabona_core::models::PlanRevision;
use serde_json::json;
use serial_test::serial;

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
    let plan = insert_test_plan(db.pool(), product.id).await.unwrap();

    let revision = PlanRevision::new(
        plan.id,
        1,
        json!({"schema_version": 1, "feature_x": true}),
        Some("hash:deadbeef".to_string()),
    );
    PlanRevisionRepository::insert(db.pool(), &revision)
        .await
        .expect("insert");

    let fetched = PlanRevisionRepository::get_by_id(db.pool(), revision.id)
        .await
        .unwrap()
        .expect("revision missing after insert");

    assert_eq!(fetched.id, revision.id);
    assert_eq!(fetched.plan_id, plan.id);
    assert_eq!(fetched.schema_version, 1);
    assert_eq!(fetched.metadata, revision.metadata);
    assert_eq!(fetched.actor_api_key_hash.as_deref(), Some("hash:deadbeef"));

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn list_by_plan_returns_chronological_order() {
    let db = TestDatabase::setup().await;
    let product = insert_test_product(db.pool()).await.unwrap();
    let plan = insert_test_plan(db.pool(), product.id).await.unwrap();

    for v in 1..=3 {
        let rev = PlanRevision::new(plan.id, v, json!({"v": v}), None);
        PlanRevisionRepository::insert(db.pool(), &rev)
            .await
            .unwrap();
        // Tiny stagger so created_at differs deterministically
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }

    let revs = PlanRevisionRepository::list_by_plan(db.pool(), plan.id)
        .await
        .unwrap();
    assert_eq!(revs.len(), 3);
    assert_eq!(revs[0].schema_version, 1);
    assert_eq!(revs[1].schema_version, 2);
    assert_eq!(revs[2].schema_version, 3);

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn list_by_plan_empty_for_unknown_plan() {
    let db = TestDatabase::setup().await;
    let revs = PlanRevisionRepository::list_by_plan(db.pool(), uuid::Uuid::new_v4())
        .await
        .unwrap();
    assert!(revs.is_empty());
    db.teardown().await;
}
