//! The validation audit trail: written on every attempt, readable per vendor.
//!
//! `validation_logs` shipped in the first migration — created, indexed on
//! `tenant_id`, and covered by the IP-retention sweep — and nothing ever wrote
//! a row. So the commonest question a licensing engine receives, "why was my
//! key refused?", had no answer anywhere; a real refusal ("Activation limit
//! reached (3/3)") took forty minutes to identify from application logs that
//! happened not to have rotated yet. Sawabona-saas ALCHEMY sells "basic audit
//! logs" at 39 EUR/month.

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;

use sawabona_core::db::repositories::license_repository::{
    audit_event, key_fingerprint, list_audit_for_product, list_unresolved_attempts, record_audit,
    summarise_unresolved_attempts, AuditEntry,
};
use sawabona_core::db::repositories::{LicenseRepository, PlanRepository};
use sawabona_core::models::{License, Plan};

async fn seed(pool: &sqlx::PgPool, tenant: &str) -> (uuid::Uuid, License) {
    let product = insert_test_product(pool).await.expect("product");
    let plan = Plan::new("Team".to_string(), product.id, "team", 7900).with_device_limit(2);
    PlanRepository::create(pool, &plan).await.expect("plan");
    // Distinct per call: the key hash is unique, so two vendors seeded with the
    // same plaintext collide on insert rather than on the behaviour under test.
    let license = License::with_tenant(
        tenant.to_string(),
        &format!("saw_{tenant}_test_key_{}", uuid::Uuid::new_v4()),
        product.id,
        plan.id,
        4,
        365,
    );
    LicenseRepository::create(pool, &license)
        .await
        .expect("license");
    (product.id, license)
}

#[tokio::test]
#[serial]
async fn a_refusal_is_recorded_with_its_reason() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product_id, license) = seed(&pool, "acme").await;

    record_audit(
        &pool,
        AuditEntry {
            event: audit_event::VALIDATE,
            license_id: Some(license.id),
            product_id: Some(product_id),
            tenant_id: &license.tenant_id,
            succeeded: false,
            ip_address: Some("203.0.113.7"),
            user_agent: Some("widget-cli/0.1.0"),
            error_message: Some("Activation limit reached (3/3). Deactivate a device first."),
            ..Default::default()
        },
    )
    .await;

    let entries = list_audit_for_product(&pool, product_id, 100)
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
    let entry = &entries[0];
    assert!(!entry.succeeded);
    assert_eq!(
        entry.error_message.as_deref(),
        Some("Activation limit reached (3/3). Deactivate a device first."),
        "the reason is the whole point — without it the row says only 'no'"
    );
    assert_eq!(entry.ip_address.as_deref(), Some("203.0.113.7"));

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn one_vendor_cannot_read_another_s_traffic() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product_a, license_a) = seed(&pool, "acme").await;
    let (product_b, license_b) = seed(&pool, "globex").await;

    record_audit(
        &pool,
        AuditEntry {
            event: audit_event::VALIDATE,
            license_id: Some(license_a.id),
            product_id: Some(product_a),
            tenant_id: "acme",
            succeeded: true,
            ..Default::default()
        },
    )
    .await;
    record_audit(
        &pool,
        AuditEntry {
            event: audit_event::VALIDATE,
            license_id: Some(license_b.id),
            product_id: Some(product_b),
            tenant_id: "globex",
            succeeded: true,
            ..Default::default()
        },
    )
    .await;

    // Which licences validate, from where and how often is competitive
    // information. Scoping is the join through `licenses`, not a caller-supplied
    // filter, so it cannot be widened by asking differently.
    let a = list_audit_for_product(&pool, product_a, 100).await.unwrap();
    assert_eq!(a.len(), 1);
    assert_eq!(a[0].license_id, Some(license_a.id));

    let b = list_audit_for_product(&pool, product_b, 100).await.unwrap();
    assert_eq!(b.len(), 1);
    assert_eq!(b[0].license_id, Some(license_b.id));

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn an_oversized_user_agent_does_not_abort_the_insert() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product_id, license) = seed(&pool, "acme").await;

    // The column is VARCHAR(500) and the header is attacker-controlled, so an
    // over-long value would fail the INSERT — silently losing the audit row for
    // exactly the request most worth auditing. Multi-byte on purpose: slicing
    // bytes instead of characters would panic rather than truncate.
    let huge = "é".repeat(4_000);
    record_audit(
        &pool,
        AuditEntry {
            event: audit_event::VALIDATE,
            license_id: Some(license.id),
            product_id: Some(product_id),
            tenant_id: &license.tenant_id,
            succeeded: true,
            user_agent: Some(&huge),
            ..Default::default()
        },
    )
    .await;

    let entries = list_audit_for_product(&pool, product_id, 100)
        .await
        .unwrap();
    assert_eq!(entries.len(), 1, "the row must survive an oversized header");
    assert_eq!(entries[0].user_agent.as_ref().unwrap().chars().count(), 500);

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn history_is_newest_first_and_bounded() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product_id, license) = seed(&pool, "acme").await;

    for i in 0..5 {
        let msg = format!("attempt {i}");
        record_audit(
            &pool,
            AuditEntry {
                event: audit_event::VALIDATE,
                license_id: Some(license.id),
                product_id: Some(product_id),
                tenant_id: &license.tenant_id,
                succeeded: i % 2 == 0,
                error_message: Some(&msg),
                ..Default::default()
            },
        )
        .await;
    }

    let all = list_audit_for_product(&pool, product_id, 100)
        .await
        .unwrap();
    assert_eq!(all.len(), 5);
    for pair in all.windows(2) {
        assert!(pair[0].occurred_at >= pair[1].occurred_at, "newest first");
    }

    // A caller asking for everything must not be able to make the engine read
    // an unbounded table.
    let capped = list_audit_for_product(&pool, product_id, i64::MAX)
        .await
        .unwrap();
    assert!(capped.len() <= 500);

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn a_key_matching_nothing_is_still_recorded() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product_id, _license) = seed(&pool, "acme").await;

    // `license_id` must stay nullable: if it were NOT NULL, an attempt that
    // identified nothing could not be written at all, and a key sweep would be
    // invisible by construction.
    let presented = "saw_acme_widget_live_totallymadeup_0000";
    let fp = key_fingerprint(presented);
    record_audit(
        &pool,
        AuditEntry {
            event: audit_event::UNKNOWN_KEY,
            tenant_id: "unknown",
            succeeded: false,
            ip_address: Some("198.51.100.9"),
            key_fingerprint: Some(&fp),
            ..Default::default()
        },
    )
    .await;

    // NOT in the per-product view: the only thing naming a product on an
    // unresolved attempt is the segment the caller typed, and the caller is the
    // party under suspicion. Attributing it would let anyone write rows into
    // anyone's audit trail by inventing keys with their slug in them.
    let per_product = list_audit_for_product(&pool, product_id, 100)
        .await
        .unwrap();
    assert!(
        per_product
            .iter()
            .all(|e| e.event != audit_event::UNKNOWN_KEY),
        "an unattributable attempt must not appear in a vendor's trail"
    );

    let sweep: Vec<_> = list_unresolved_attempts(&pool, 100).await.unwrap();
    assert_eq!(sweep.len(), 1, "an unresolved key must leave a trace");
    assert!(sweep[0].license_id.is_none());

    // Short enough that the trail cannot be turned into an attack on a real
    // key, stable enough that repeated attempts correlate.
    assert_eq!(sweep[0].key_fingerprint.as_deref(), Some(fp.as_str()));
    assert_eq!(fp.len(), 16);
    assert_ne!(fp, key_fingerprint("a-different-key"));

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn a_revocation_names_who_did_it_and_why() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product_id, license) = seed(&pool, "acme").await;

    // The act a dispute turns on. None of the mutating verbs — revoke, rotate,
    // transfer — were recorded anywhere before, so "you revoked me without
    // notice" had no answer.
    record_audit(
        &pool,
        AuditEntry {
            event: audit_event::REVOKE,
            license_id: Some(license.id),
            product_id: Some(product_id),
            tenant_id: &license.tenant_id,
            succeeded: true,
            actor: Some("operator:maixent"),
            details: Some(serde_json::json!({"reason": "chargeback", "status": "revoked"})),
            ..Default::default()
        },
    )
    .await;

    let entries = list_audit_for_product(&pool, product_id, 100)
        .await
        .unwrap();
    let revoke = entries
        .iter()
        .find(|e| e.event == audit_event::REVOKE)
        .expect("revoke row");
    assert_eq!(revoke.actor.as_deref(), Some("operator:maixent"));
    assert_eq!(
        revoke.details.as_ref().unwrap()["reason"],
        "chargeback",
        "a revocation without its reason answers half the question"
    );

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn retries_collapse_so_a_sweep_is_judged_on_persistence() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (_product_id, _license) = seed(&pool, "acme").await;

    // The shape production actually produces: an SDK retries a failed
    // validation, so ONE human attempt writes several rows. Four attempts wrote
    // 56 rows on the live engine — any threshold read off the raw list is wrong
    // by the retry factor.
    let fp = key_fingerprint("saw_acme_widget_live_madeup_0000");
    for _ in 0..14 {
        record_audit(
            &pool,
            AuditEntry {
                event: audit_event::UNKNOWN_KEY,
                tenant_id: "unknown",
                succeeded: false,
                ip_address: Some("198.51.100.9"),
                key_fingerprint: Some(&fp),
                ..Default::default()
            },
        )
        .await;
    }
    // A different key from a different address — must not be merged in.
    let other = key_fingerprint("saw_globex_widget_live_madeup_1111");
    record_audit(
        &pool,
        AuditEntry {
            event: audit_event::UNKNOWN_KEY,
            tenant_id: "unknown",
            succeeded: false,
            ip_address: Some("203.0.113.4"),
            key_fingerprint: Some(&other),
            ..Default::default()
        },
    )
    .await;

    // Same key, a SECOND address. Grouping by (key, address) would split this
    // into two quiet rows; one key tried from several places is the loudest
    // signal there is, not the quietest.
    record_audit(
        &pool,
        AuditEntry {
            event: audit_event::UNKNOWN_KEY,
            tenant_id: "unknown",
            succeeded: false,
            ip_address: Some("198.51.100.77"),
            key_fingerprint: Some(&fp),
            ..Default::default()
        },
    )
    .await;

    let summary = summarise_unresolved_attempts(&pool, 24, 100).await.unwrap();
    assert_eq!(
        summary.len(),
        2,
        "grouped by key, not one row per retry or per address"
    );

    let hot = summary
        .iter()
        .find(|r| r.key_fingerprint.as_deref() == Some(fp.as_str()))
        .unwrap();
    assert_eq!(hot.attempts, 15, "the raw count stays available");
    assert_eq!(
        hot.distinct_minutes, 1,
        "retries in one minute are one moment of activity — this is the field \
         a threshold should read"
    );
    assert_eq!(
        hot.distinct_ips, 2,
        "a distributed attempt must not fragment"
    );
    assert!(hot.last_seen >= hot.first_seen);

    db.teardown().await;
}
