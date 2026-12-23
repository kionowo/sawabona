//! Integration tests for the webhook fulfillment state machine (C1) and the
//! provider-price → exact-plan mapping (C2).
//!
//! These exercise the durable idempotency gate directly against Postgres:
//! the claim/transition/succeed transitions and the reverse-lookup plan pinning
//! that the webhook handler is built on. Driving the full HTTP handler needs a
//! live signed request + running server (see `e2e_stripe_payment_test.rs`);
//! here we lock the invariants the handler depends on.

mod common;

use chrono::Duration;
use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;
use uuid::Uuid;

use sawabona_core::db::repositories::{
    claim_webhook_event, get_product_by_stripe_price_id, insert_stripe_product_mapping,
    succeed_webhook_event_in_tx, transition_webhook_event, PlanRepository, WebhookClaim,
};
use sawabona_core::models::{Plan, WebhookEventLog};

fn event(provider: &str, event_id: &str) -> WebhookEventLog {
    WebhookEventLog {
        id: Uuid::new_v4(),
        provider: provider.to_string(),
        provider_account: sawabona_core::models::OWNER_PAYMENT_ACCOUNT.to_string(),
        event_id: event_id.to_string(),
        event_type: "invoice.payment_succeeded".to_string(),
        subscription_id: None,
        customer_id: None,
        payload: serde_json::json!({}),
        processed: false,
        status: "processing".to_string(),
        business_key: None,
        attempts: 0,
        last_error: None,
        claimed_at: None,
        created_at: chrono::Utc::now(),
    }
}

const STALE: Duration = Duration::seconds(900);

// ── C1: creation failure followed by provider retry ─────────────────────────

#[tokio::test]
#[serial]
async fn failed_fulfillment_is_reclaimable_on_retry() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let e = event("stripe", "evt_retry_1");
    let id = match claim_webhook_event(&pool, &e, Some("stripe:sub_1:plan"), STALE)
        .await
        .unwrap()
    {
        WebhookClaim::Claimed { id, attempts } => {
            assert_eq!(attempts, 0);
            id
        }
        other => panic!("first claim should win, got {other:?}"),
    };

    // Simulate a fulfillment failure: the handler records 'failed'.
    transition_webhook_event(&pool, id, "failed", Some("boom"))
        .await
        .unwrap();

    // Provider redelivers the SAME event id → must be re-claimable (retry),
    // NOT short-circuited as a duplicate.
    let e2 = event("stripe", "evt_retry_1");
    match claim_webhook_event(&pool, &e2, Some("stripe:sub_1:plan"), STALE)
        .await
        .unwrap()
    {
        WebhookClaim::Claimed { attempts, .. } => {
            assert_eq!(attempts, 1, "attempts should increment on re-claim");
        }
        other => panic!("failed event must be re-claimable, got {other:?}"),
    }

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn succeeded_event_blocks_retry() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let e = event("stripe", "evt_done_1");
    let id = match claim_webhook_event(&pool, &e, Some("stripe:sub_2:plan"), STALE)
        .await
        .unwrap()
    {
        WebhookClaim::Claimed { id, .. } => id,
        other => panic!("claim, got {other:?}"),
    };
    // Fulfillment succeeded (in real code this commits with the license).
    succeed_webhook_event_in_tx(&pool, id).await.unwrap();

    // A redelivery of a succeeded event must be an idempotent no-op.
    let e2 = event("stripe", "evt_done_1");
    let r = claim_webhook_event(&pool, &e2, Some("stripe:sub_2:plan"), STALE)
        .await
        .unwrap();
    assert_eq!(
        r,
        WebhookClaim::AlreadySucceeded,
        "succeeded event must not re-run"
    );

    db.teardown().await;
}

// ── C1: concurrent delivery of the same event ───────────────────────────────

#[tokio::test]
#[serial]
async fn concurrent_delivery_claims_exactly_once() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let e1 = event("stripe", "evt_race_1");
    let e2 = event("stripe", "evt_race_1"); // same (provider, event_id), distinct row id
    let p1 = pool.clone();
    let p2 = pool.clone();

    let (r1, r2) = tokio::join!(
        async move {
            claim_webhook_event(&p1, &e1, Some("stripe:sub_r:plan"), STALE)
                .await
                .unwrap()
        },
        async move {
            claim_webhook_event(&p2, &e2, Some("stripe:sub_r:plan"), STALE)
                .await
                .unwrap()
        },
    );

    let claimed = [&r1, &r2]
        .iter()
        .filter(|r| matches!(r, WebhookClaim::Claimed { .. }))
        .count();
    assert_eq!(
        claimed, 1,
        "exactly one concurrent delivery may claim: {r1:?} / {r2:?}"
    );

    db.teardown().await;
}

// ── C1: checkout + invoice events belonging to ONE purchase ─────────────────

#[tokio::test]
#[serial]
async fn two_events_same_purchase_mint_once() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Business key = provider purchase + plan; two DISTINCT provider events
    // (e.g. checkout.session.completed then invoice.payment_succeeded) for the
    // same subscription+plan share it.
    let biz = "stripe:sub_shared:plan_gold";

    let checkout = event("stripe", "evt_checkout");
    let r1 = claim_webhook_event(&pool, &checkout, Some(biz), STALE)
        .await
        .unwrap();
    assert!(
        matches!(r1, WebhookClaim::Claimed { .. }),
        "first purchase event wins: {r1:?}"
    );
    // Fulfill it so its row isn't just 'processing'.
    if let WebhookClaim::Claimed { id, .. } = r1 {
        succeed_webhook_event_in_tx(&pool, id).await.unwrap();
    }

    let invoice = event("stripe", "evt_invoice");
    let r2 = claim_webhook_event(&pool, &invoice, Some(biz), STALE)
        .await
        .unwrap();
    assert_eq!(
        r2,
        WebhookClaim::DuplicateBusiness,
        "a second event for the same purchase must not mint a second license"
    );

    db.teardown().await;
}

// ── C2: a provider price issues ONLY its mapped plan ────────────────────────

#[tokio::test]
#[serial]
async fn provider_price_resolves_to_its_exact_plan() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    // Two ACTIVE plans on the same product — the pre-fix "first active plan"
    // fallback would issue an arbitrary one.
    let gold = Plan::new("Gold".to_string(), product.id, "gold", 9999).with_device_limit(10);
    let silver = Plan::new("Silver".to_string(), product.id, "silver", 4999).with_device_limit(3);
    PlanRepository::create(&pool, &gold).await.expect("gold");
    PlanRepository::create(&pool, &silver)
        .await
        .expect("silver");

    // Each Stripe price pins exactly one plan.
    insert_stripe_product_mapping(&pool, "@owner", product.id, gold.id, "price_gold", "month")
        .await
        .unwrap();
    insert_stripe_product_mapping(
        &pool,
        "@owner",
        product.id,
        silver.id,
        "price_silver",
        "month",
    )
    .await
    .unwrap();

    let m_g = get_product_by_stripe_price_id(&pool, "@owner", "price_gold")
        .await
        .unwrap()
        .expect("gold mapping");
    assert_eq!(m_g.product_id, product.id);
    assert_eq!(
        m_g.plan_id,
        Some(gold.id),
        "price_gold must resolve ONLY to the gold plan"
    );
    assert_eq!(
        m_g.billing_interval.as_deref(),
        Some("month"),
        "the interval is what a license's expiry is anchored on when the payload is silent"
    );

    let m_s = get_product_by_stripe_price_id(&pool, "@owner", "price_silver")
        .await
        .unwrap()
        .expect("silver mapping");
    assert_eq!(m_s.product_id, product.id);
    assert_eq!(
        m_s.plan_id,
        Some(silver.id),
        "price_silver must resolve ONLY to the silver plan"
    );

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn unmapped_or_unpinned_price_returns_no_plan() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    // Missing mapping → None (handler turns this into a fail-closed 503).
    assert!(
        get_product_by_stripe_price_id(&pool, "@owner", "price_absent")
            .await
            .unwrap()
            .is_none()
    );

    // Mapping present but plan_id NULL (legacy / not-yet-pinned) → plan None,
    // so the handler refuses to guess a plan.
    sqlx::query(
        // `offer_product_id` is the product's own: an unpinned row is a
        // standalone sale that nobody finished configuring, which is the case
        // this test is about. Written to the table every read uses; no plan and
        // no cadence, as a row from before either column existed.
        "INSERT INTO provider_price_mappings \
           (id, provider, price_id, product_id, offer_product_id, plan_id, \
            provider_account, billing_interval, created_at) \
         VALUES ($1, 'stripe', $3, $2, $2, NULL, '@owner', NULL, NOW())",
    )
    .bind(Uuid::new_v4())
    .bind(product.id)
    .bind("price_unpinned")
    .execute(&pool)
    .await
    .unwrap();

    let mapping = get_product_by_stripe_price_id(&pool, "@owner", "price_unpinned")
        .await
        .unwrap()
        .expect("row present");
    assert_eq!(
        mapping.plan_id, None,
        "an unpinned mapping must not resolve to a plan"
    );
    assert_eq!(
        mapping.billing_interval, None,
        "a mapping written before the column existed reads as unknown, never as monthly"
    );

    db.teardown().await;
}

// ── Ingest hygiene: dead-letter retention + spent pending-key purge ─────────

#[tokio::test]
#[serial]
async fn dead_letter_purge_respects_retention_window() {
    use sawabona_core::db::repositories::purge_expired_failed_webhook_events;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // One row 40 days old, one row fresh.
    for (event_id, age_days) in [("evt_old", 40i32), ("evt_fresh", 1i32)] {
        sqlx::query(
            "INSERT INTO failed_webhook_events
                (id, provider, event_id, payload, error_message, attempts, next_retry_at, created_at)
             VALUES ($1, 'Stripe', $2, $3, 'boom', 1, NOW(), NOW() - make_interval(days => $4))",
        )
        .bind(Uuid::new_v4())
        .bind(event_id)
        .bind(serde_json::json!({"schema": "cipher-v1", "cipher_b64": "AAAA"}))
        .bind(age_days)
        .execute(&pool)
        .await
        .unwrap();
    }

    let purged = purge_expired_failed_webhook_events(&pool, 30)
        .await
        .unwrap();
    assert_eq!(
        purged, 1,
        "only the row past the 30-day retention is purged"
    );

    let remaining: (String,) = sqlx::query_as("SELECT event_id FROM failed_webhook_events")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(remaining.0, "evt_fresh");

    db.teardown().await;
}

// ── Unattributed purchases: recorded, then self-clearing when claimed ───────

#[tokio::test]
#[serial]
async fn unattributed_purchases_queue_up_and_clear_when_claimed() {
    use sawabona_core::db::repositories::{
        list_unattributed_licenses, record_unattributed_license, LicenseRepository,
    };

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("P".to_string(), product.id, "p", 100).with_device_limit(3);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    let mk = |tenant: &str, suffix: &str| {
        sawabona_core::models::License::with_tenant(
            tenant.to_string(),
            &format!("SAWA-UNATTR-{suffix}"),
            product.id,
            plan.id,
            3,
            365,
        )
    };

    // Two purchases arrived with no tenant reference; one arrived attributed.
    let orphan_a = mk("deftnt", "A");
    let orphan_b = mk("deftnt", "B");
    let attributed = mk("acme", "C");
    for l in [&orphan_a, &orphan_b, &attributed] {
        LicenseRepository::create(&pool, l).await.expect("license");
    }
    record_unattributed_license(&pool, orphan_a.id, "Stripe", Some("sub_a"))
        .await
        .unwrap();
    record_unattributed_license(&pool, orphan_b.id, "Paddle", None)
        .await
        .unwrap();

    let queue = list_unattributed_licenses(&pool, "deftnt", 100)
        .await
        .unwrap();
    assert_eq!(queue.len(), 2, "both orphans are waiting: {queue:?}");
    let ids: Vec<_> = queue.iter().map(|r| r.license_id).collect();
    assert!(ids.contains(&orphan_a.id) && ids.contains(&orphan_b.id));
    assert!(
        !ids.contains(&attributed.id),
        "an attributed purchase must never appear in the claim queue"
    );
    // The operator gets what they need to match it at the provider.
    let a = queue.iter().find(|r| r.license_id == orphan_a.id).unwrap();
    assert_eq!(a.provider, "Stripe");
    assert_eq!(a.purchase_ref.as_deref(), Some("sub_a"));
    assert_eq!(a.product_id, product.id);

    // Claiming one is a transfer, which revokes the source license. The queue
    // is derived from license state, so the entry leaves on its own — there is
    // no second write that could be forgotten.
    sqlx::query("UPDATE licenses SET status = 'revoked' WHERE id = $1")
        .bind(orphan_a.id)
        .execute(&pool)
        .await
        .expect("revoke");
    let queue = list_unattributed_licenses(&pool, "deftnt", 100)
        .await
        .unwrap();
    assert_eq!(
        queue.len(),
        1,
        "the claimed purchase left the queue: {queue:?}"
    );
    assert_eq!(queue[0].license_id, orphan_b.id);

    // Recording is idempotent — a redelivered webhook must not double-queue.
    record_unattributed_license(&pool, orphan_b.id, "Paddle", None)
        .await
        .unwrap();
    let queue = list_unattributed_licenses(&pool, "deftnt", 100)
        .await
        .unwrap();
    assert_eq!(queue.len(), 1);

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn migration_redacts_payloads_captured_before_pii_minimisation() {
    // Rows written by the old code path hold the provider's RAW event. Ceasing
    // to write new ones does nothing about what is already at rest.
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let raw = serde_json::json!({
        "id": "evt_legacy",
        "type": "invoice.payment_succeeded",
        "data": {"object": {
            "id": "in_1",
            "customer": "cus_legacy",
            "customer_email": "jane@example.com",
            "customer_name": "Jane Doe",
            "customer_address": {"line1": "1 Main St"},
        }},
    });

    sqlx::query(
        "INSERT INTO webhook_event_logs \
            (id, provider, event_id, event_type, subscription_id, customer_id, payload, \
             business_key, status, processed, attempts, created_at) \
         VALUES ($1, 'Stripe', 'evt_legacy', 'invoice.payment_succeeded', 'sub_legacy', \
                 'cus_legacy', $2, 'stripe:sub_legacy:plan', 'succeeded', true, 0, NOW())",
    )
    .bind(Uuid::new_v4())
    .bind(&raw)
    .execute(&pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO failed_webhook_events \
            (id, provider, event_id, payload, error_message, attempts, next_retry_at, created_at) \
         VALUES ($1, 'Stripe', 'evt_legacy_dead', $2, 'boom', 1, NOW(), NOW())",
    )
    .bind(Uuid::new_v4())
    .bind(&raw)
    .execute(&pool)
    .await
    .unwrap();

    // A row already in the new format must be left exactly as it is.
    let projection = serde_json::json!({
        "schema": "minimal-v1", "price_ref": "price_1", "purchase_ref": "pi_1",
    });
    sqlx::query(
        "INSERT INTO webhook_event_logs \
            (id, provider, event_id, event_type, subscription_id, customer_id, payload, \
             business_key, status, processed, attempts, created_at) \
         VALUES ($1, 'Stripe', 'evt_modern', 'invoice.payment_succeeded', 'sub_modern', \
                 NULL, $2, 'stripe:sub_modern:plan', 'succeeded', true, 0, NOW())",
    )
    .bind(Uuid::new_v4())
    .bind(&projection)
    .execute(&pool)
    .await
    .unwrap();

    sawabona_core::db::run_migrations(&pool).await.unwrap();

    // No PII survives, in either table.
    for table in ["webhook_event_logs", "failed_webhook_events"] {
        let blob: (String,) = sqlx::query_as(&format!(
            "SELECT COALESCE(string_agg(payload::text, ' '), '') FROM {table}"
        ))
        .fetch_one(&pool)
        .await
        .unwrap();
        for pii in ["jane@example.com", "Jane Doe", "1 Main St", "cus_legacy"] {
            assert!(
                !blob.0.contains(pii),
                "{pii:?} still at rest in {table}: {}",
                blob.0
            );
        }
    }

    // The idempotency/state columns the fulfillment machine needs are intact,
    // and the customer handle is gone.
    let (status, business_key, customer_id, payload): (
        String,
        String,
        Option<String>,
        serde_json::Value,
    ) = sqlx::query_as(
        "SELECT status, business_key, customer_id, payload FROM webhook_event_logs \
              WHERE event_id = 'evt_legacy'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        status, "succeeded",
        "redaction must not disturb the state machine"
    );
    assert_eq!(
        business_key, "stripe:sub_legacy:plan",
        "business key must survive"
    );
    assert_eq!(
        customer_id, None,
        "provider customer handle must be cleared"
    );
    assert_eq!(payload["schema"], "redacted-v1");

    // The already-minimised row is untouched — redaction is not a blanket wipe.
    let modern: (serde_json::Value,) =
        sqlx::query_as("SELECT payload FROM webhook_event_logs WHERE event_id = 'evt_modern'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        modern.0, projection,
        "an already-minimised payload must be preserved"
    );

    // Idempotent: re-running finds nothing left to do and changes nothing.
    sawabona_core::db::run_migrations(&pool).await.unwrap();
    let after: (serde_json::Value,) =
        sqlx::query_as("SELECT payload FROM webhook_event_logs WHERE event_id = 'evt_modern'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(after.0, projection);

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn spent_pending_keys_are_purged_unspent_kept() {
    use sawabona_core::db::repositories::{LicenseRepository, PendingLicenseKeyRepository};

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("P".to_string(), product.id, "p", 100).with_device_limit(3);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    let master_key = sawabona_core::crypto::Keyring::from_keys(1, &[(1, [3u8; 32])]).unwrap();
    let mk_license = |suffix: &str| {
        sawabona_core::models::License::with_tenant(
            "deftnt".to_string(),
            &format!("SAWA-TEST-{suffix}"),
            product.id,
            plan.id,
            3,
            365,
        )
    };

    // surfaced: delivered once already → purgeable.
    // expired: never delivered, window closed → purgeable.
    // live: unsurfaced, unexpired → must survive.
    let (surfaced, expired, live) = (mk_license("A"), mk_license("B"), mk_license("C"));
    for l in [&surfaced, &expired, &live] {
        LicenseRepository::create(&pool, l).await.expect("license");
    }
    for (l, ttl) in [
        (&surfaced, chrono::Duration::days(7)),
        (&expired, chrono::Duration::seconds(-1)),
        (&live, chrono::Duration::days(7)),
    ] {
        PendingLicenseKeyRepository::insert(&pool, l.id, "PLAINTEXT", ttl, &master_key)
            .await
            .expect("pending insert");
    }
    PendingLicenseKeyRepository::surface(&pool, surfaced.id, &master_key)
        .await
        .expect("surface")
        .expect("plaintext delivered once");

    let purged = PendingLicenseKeyRepository::purge_spent(&pool)
        .await
        .unwrap();
    assert_eq!(purged, 2, "surfaced + expired rows go; the live row stays");

    assert!(
        PendingLicenseKeyRepository::peek(&pool, live.id)
            .await
            .unwrap()
            .is_some(),
        "undelivered, unexpired key must survive the purge"
    );
    assert!(PendingLicenseKeyRepository::peek(&pool, surfaced.id)
        .await
        .unwrap()
        .is_none());
    assert!(PendingLicenseKeyRepository::peek(&pool, expired.id)
        .await
        .unwrap()
        .is_none());

    db.teardown().await;
}

/// An encrypted webhook secret must actually fit the column it is written to.
///
/// Regression: these columns were varchar(255), sized for the provider's raw
/// secret. Once webhook secrets were encrypted at rest the stored value became
/// base64(json(Cipher)) — several hundred characters — so every write failed,
/// no provider secret could be configured, and inbound payment webhooks were
/// rejected with "Provider not configured".
#[tokio::test]
#[serial]
async fn provider_webhook_secret_columns_hold_ciphertext() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sawabona_core::crypto::encryption::encrypt;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // A Stripe webhook secret is 6 + 32 characters. This one is fabricated —
    // only the LENGTH matters here, since the assertion below is about the
    // width of the ciphertext, not about any particular secret.
    let key = [9u8; 32];
    let cipher = encrypt(&key, b"whsec_0123456789abcdef0123456789abcdef", None).unwrap();
    let stored = STANDARD.encode(serde_json::to_vec(&cipher).unwrap());
    assert!(
        stored.len() > 255,
        "test is meaningless if ciphertext fits the old width ({} chars)",
        stored.len()
    );

    for table in [
        "stripe_config",
        "paddle_config",
        "flutterwave_config",
        "paypal_config",
    ] {
        let key_col = "secret_key_encrypted";
        sqlx::query(&format!(
            "INSERT INTO {table} (id, enabled, {key_col}, webhook_secret, created_at, updated_at) \
             VALUES ($1, true, 'x', $2, NOW(), NOW())"
        ))
        .bind(Uuid::new_v4())
        .bind(&stored)
        .execute(&pool)
        .await
        .unwrap_or_else(|e| panic!("{table}.webhook_secret cannot hold an encrypted secret: {e}"));

        let back: (String,) = sqlx::query_as(&format!(
            "SELECT webhook_secret FROM {table} WHERE webhook_secret IS NOT NULL LIMIT 1"
        ))
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(back.0, stored, "{table} stored a truncated secret");

        sqlx::query(&format!("DELETE FROM {table}"))
            .execute(&pool)
            .await
            .unwrap();
    }

    db.teardown().await;
}

/// A product and one of its plans, both active.
async fn seed_product_and_plan(pool: &sqlx::PgPool) -> (Uuid, Uuid) {
    use sawabona_core::db::repositories::PlanRepository;
    let product = insert_test_product(pool).await.expect("product");
    let plan = Plan::new("Intent".to_string(), product.id, "team", 4900);
    PlanRepository::create(pool, &plan).await.expect("plan");
    (product.id, plan.id)
}

// ── What was bought, decided when it was bought ─────────────────────────
//
// Fulfilment used to re-read the mapping table when the payment landed, which
// reads the catalogue as it is NOW. Deactivate a plan or a product between the
// checkout and the payment and the purchase became unfulfillable: money taken,
// licence impossible, provider retrying forever against a 503.

use sawabona_core::db::repositories::{
    attach_provider_session, checkout_intent_state, checkout_intent_state_by_id,
    create_checkout_intent, mark_abandoned, mark_paid_unfulfilled, mark_paid_unfulfilled_in_tx,
    paid_unfulfilled_page, record_refund, settle_checkout_intent_in_tx, CheckoutIntentState,
};

/// An intent, opened with a session, exactly as a checkout leaves it.
async fn opened_intent(pool: &sqlx::PgPool, session: &str, ttl_hours: i64) -> (Uuid, Uuid, Uuid) {
    let (product, plan) = seed_product_and_plan(pool).await;
    let id = create_checkout_intent(
        pool,
        "stripe",
        "@owner",
        "acme",
        None,
        false,
        Some("month"),
        None,
        Some(4900),
        Some("EUR"),
        1,
        &[(product, plan)],
        ttl_hours,
    )
    .await
    .expect("intent");
    attach_provider_session(pool, id, session)
        .await
        .expect("attach");
    (id, product, plan)
}

#[tokio::test]
#[serial]
async fn an_intent_survives_the_plan_being_deactivated() {
    use sawabona_core::db::repositories::PlanRepository;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (_id, product, plan) = opened_intent(&pool, "cs_plan_off", 48).await;

    // The seller withdraws the plan while the customer is on the payment page.
    let mut row = PlanRepository::get_by_id(&pool, plan)
        .await
        .unwrap()
        .unwrap();
    row.is_active = false;
    PlanRepository::update(&pool, &row)
        .await
        .expect("deactivate plan");

    match checkout_intent_state(&pool, "stripe", "@owner", "cs_plan_off")
        .await
        .expect("state")
    {
        CheckoutIntentState::Open(i) => {
            assert_eq!(
                i.members,
                vec![(product, plan)],
                "the intent must still name what was sold"
            );
        }
        other => panic!("a withdrawn plan must not change the intent: {other:?}"),
    }
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn an_intent_survives_the_product_being_deactivated() {
    use sawabona_core::db::repositories::ProductRepository;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (_id, product, plan) = opened_intent(&pool, "cs_product_off", 48).await;

    let mut row = ProductRepository::get_by_id(&pool, product)
        .await
        .unwrap()
        .unwrap();
    row.is_active = false;
    ProductRepository::update(&pool, &row)
        .await
        .expect("deactivate product");

    match checkout_intent_state(&pool, "stripe", "@owner", "cs_product_off")
        .await
        .expect("state")
    {
        CheckoutIntentState::Open(i) => assert_eq!(i.members, vec![(product, plan)]),
        other => panic!("a withdrawn product must not change the intent: {other:?}"),
    }
    db.teardown().await;
}

/// An expired session is not a licence waiting to be minted.
///
/// It must never fall back to the catalogue: paying into a session nobody is
/// being shown a price for would mint against today's tariff.
#[tokio::test]
#[serial]
async fn an_expired_session_is_terminal_not_a_fallback() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (id, _p, _pl) = opened_intent(&pool, "cs_expired", 1).await;
    sqlx::query("UPDATE checkout_intents SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = $1")
        .bind(id)
        .execute(&pool)
        .await
        .expect("age it");

    match checkout_intent_state(&pool, "stripe", "@owner", "cs_expired")
        .await
        .expect("state")
    {
        CheckoutIntentState::Expired(i) => assert_eq!(i.id, id),
        other => panic!("an aged intent must read as expired: {other:?}"),
    }
    db.teardown().await;
}

/// Every terminal transition, and every illegal one.
///
/// A webhook is redelivered; a process crashes between the licence and the
/// settlement. Both replay these transitions, so each must be refused rather
/// than silently applied a second time.
#[tokio::test]
#[serial]
async fn terminal_transitions_are_terminal() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // Delivered, then a redelivered webhook tries to settle it again.
    let (settled_id, _p, _pl) = opened_intent(&pool, "cs_settled", 48).await;
    let mut tx = pool.begin().await.unwrap();
    settle_checkout_intent_in_tx(&mut tx, settled_id)
        .await
        .expect("settle");
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    assert!(
        settle_checkout_intent_in_tx(&mut tx, settled_id)
            .await
            .is_err(),
        "settling twice must be refused, not silently ignored"
    );
    drop(tx);

    // And a delivered purchase can never be moved into the refund queue.
    assert!(
        mark_paid_unfulfilled(&pool, settled_id, "late failure")
            .await
            .is_err(),
        "a delivered purchase must not become a debt"
    );

    // The mirror: queued for refund, then something tries to mark it delivered.
    let (owed_id, _p, _pl) = opened_intent(&pool, "cs_owed", 48).await;
    let mut tx = pool.begin().await.unwrap();
    mark_paid_unfulfilled_in_tx(&mut tx, owed_id, "the plan was withdrawn")
        .await
        .expect("queue it");
    tx.commit().await.unwrap();

    let mut tx = pool.begin().await.unwrap();
    assert!(
        settle_checkout_intent_in_tx(&mut tx, owed_id)
            .await
            .is_err(),
        "a queued debt must not be settled by a replay"
    );
    drop(tx);

    match checkout_intent_state_by_id(&pool, owed_id)
        .await
        .expect("state")
    {
        CheckoutIntentState::PaidUnfulfilled(i) => {
            assert_eq!(
                i.unfulfillable_reason.as_deref(),
                Some("the plan was withdrawn")
            );
        }
        other => panic!("the debt must stand: {other:?}"),
    }

    // And it is on the page an operator reads.
    let page = paid_unfulfilled_page(&pool, 100, 0, None)
        .await
        .expect("page");
    assert!(
        page.iter().any(|i| i.id == owed_id),
        "a paid, undelivered purchase must appear in the refund queue"
    );
    assert!(
        !page.iter().any(|i| i.id == settled_id),
        "a delivered purchase must never appear in the refund queue"
    );

    db.teardown().await;
}

/// A session can only be attached once.
#[tokio::test]
#[serial]
async fn a_second_session_cannot_be_attached_to_one_intent() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (id, _p, _pl) = opened_intent(&pool, "cs_first", 48).await;
    assert!(
        attach_provider_session(&pool, id, "cs_second")
            .await
            .is_err(),
        "one promise must not answer two payments"
    );
    db.teardown().await;
}

/// A checkout nobody could pay for is not a debt.
///
/// The refund queue is a list of money to give back. An intent whose session
/// never opened took nothing, so putting it there sends an operator looking for
/// a payment that does not exist — and the debts that ARE real get lost among
/// them.
#[tokio::test]
#[serial]
async fn an_unpaid_checkout_never_enters_the_refund_queue() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product, plan) = seed_product_and_plan(&pool).await;

    // Recorded, and then the provider refused to open a session.
    let id = create_checkout_intent(
        &pool,
        "stripe",
        "@owner",
        "acme",
        None,
        false,
        Some("month"),
        None,
        Some(4900),
        Some("EUR"),
        1,
        &[(product, plan)],
        48,
    )
    .await
    .expect("intent");
    mark_abandoned(&pool, id, "the provider refused to open a checkout session")
        .await
        .expect("abandon");

    match checkout_intent_state_by_id(&pool, id).await.expect("state") {
        CheckoutIntentState::Abandoned(i) => assert_eq!(
            i.unfulfillable_reason.as_deref(),
            Some("the provider refused to open a checkout session")
        ),
        other => panic!("an unpaid checkout must read as abandoned: {other:?}"),
    }
    let queue = paid_unfulfilled_page(&pool, 100, 0, None)
        .await
        .expect("queue");
    assert!(
        !queue.iter().any(|i| i.id == id),
        "an unpaid checkout must never appear as money owed"
    );

    // And it stays terminal: a late webhook cannot revive it.
    assert!(
        attach_provider_session(&pool, id, "cs_too_late")
            .await
            .is_err(),
        "an abandoned checkout must not become payable afterwards"
    );

    db.teardown().await;
}

/// A settlement that is rolled back leaves the intent open.
///
/// This is what makes settling inside the licence transaction load-bearing: if
/// the licences roll back, the settlement must roll back with them, or the
/// purchase is marked delivered and nothing was.
#[tokio::test]
#[serial]
async fn a_rolled_back_settlement_leaves_the_intent_open() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (id, _p, _pl) = opened_intent(&pool, "cs_rollback", 48).await;

    let mut tx = pool.begin().await.unwrap();
    settle_checkout_intent_in_tx(&mut tx, id)
        .await
        .expect("settle");
    tx.rollback().await.unwrap();

    match checkout_intent_state_by_id(&pool, id).await.expect("state") {
        CheckoutIntentState::Open(i) => assert_eq!(i.id, id),
        other => panic!("a rolled-back settlement must leave the intent open: {other:?}"),
    }
    db.teardown().await;
}

/// A debt leaves the queue when a person says they refunded it, and once only.
#[tokio::test]
#[serial]
async fn recording_a_refund_clears_the_debt_once() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (id, _p, _pl) = opened_intent(&pool, "cs_refunded", 48).await;
    mark_paid_unfulfilled(&pool, id, "the plan was withdrawn")
        .await
        .expect("queue it");

    record_refund(&pool, id, "re_first", None)
        .await
        .expect("record");
    let queue = paid_unfulfilled_page(&pool, 100, 0, None)
        .await
        .expect("queue");
    assert!(
        !queue.iter().any(|i| i.id == id),
        "a refunded debt must leave the queue"
    );

    // A second reference on one debt means one of the two is wrong.
    assert!(
        record_refund(&pool, id, "re_second", None).await.is_err(),
        "a debt must not be refunded twice"
    );

    db.teardown().await;
}

/// A database that already ran the first version of this migration.
///
/// `CREATE TABLE IF NOT EXISTS` leaves such a table exactly as it found it, so
/// everything the newer code needs — two columns, a nullable session, a
/// `pending` default, two differently-shaped indexes — has to be brought over
/// explicitly. Without that the migration stops on the queue index and the
/// engine does not start.
#[tokio::test]
#[serial]
async fn the_previous_intent_schema_is_brought_forward() {
    use sawabona_core::db::run_migrations;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (product, plan) = seed_product_and_plan(&pool).await;

    // Put the old shape back, exactly as it shipped.
    sqlx::query("DROP TABLE IF EXISTS checkout_intents")
        .execute(&pool)
        .await
        .expect("drop");
    sqlx::query(
        r#"
        CREATE TABLE checkout_intents (
            id UUID PRIMARY KEY,
            provider VARCHAR(32) NOT NULL,
            session_id VARCHAR(255) NOT NULL,
            tenant_id VARCHAR(128) NOT NULL,
            tenant_slug VARCHAR(64),
            one_off BOOLEAN NOT NULL,
            billing_interval VARCHAR(16),
            duration_days INTEGER,
            amount_minor BIGINT,
            currency VARCHAR(8),
            seats INTEGER NOT NULL DEFAULT 1,
            members JSONB NOT NULL,
            expires_at TIMESTAMP WITH TIME ZONE NOT NULL,
            status VARCHAR(24) NOT NULL DEFAULT 'open',
            unfulfillable_reason TEXT,
            created_at TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW(),
            settled_at TIMESTAMP WITH TIME ZONE
        )
        "#,
    )
    .execute(&pool)
    .await
    .expect("old table");
    sqlx::query(
        "CREATE UNIQUE INDEX uq_checkout_intents_session \
         ON checkout_intents(provider, session_id)",
    )
    .execute(&pool)
    .await
    .expect("old unique index");
    sqlx::query(
        "CREATE INDEX idx_checkout_intents_unfulfilled \
         ON checkout_intents(status) WHERE status = 'paid_unfulfilled'",
    )
    .execute(&pool)
    .await
    .expect("old queue index");

    // A row written by the old code: paid, undelivered, awaiting a refund.
    let owed = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO checkout_intents \
           (id, provider, session_id, tenant_id, one_off, billing_interval, \
            amount_minor, currency, seats, members, expires_at, status, \
            unfulfillable_reason, settled_at) \
         VALUES ($1, 'stripe', 'cs_from_the_old_build', 'acme', false, 'month', \
                 4900, 'EUR', 1, $2, NOW() + INTERVAL '48 hours', \
                 'paid_unfulfilled', 'the plan was withdrawn', NOW())",
    )
    .bind(owed)
    .bind(serde_json::json!([{"product_id": product, "plan_id": plan}]))
    .execute(&pool)
    .await
    .expect("legacy row");

    run_migrations(&pool)
        .await
        .expect("migrations must survive the old shape");

    // The columns are there, the session is nullable, and a new intent is born
    // pending rather than payable.
    let new_intent = create_checkout_intent(
        &pool,
        "stripe",
        "@owner",
        "acme",
        None,
        false,
        Some("month"),
        None,
        Some(4900),
        Some("EUR"),
        1,
        &[(product, plan)],
        48,
    )
    .await
    .expect("an intent must be recordable before its session exists");
    match checkout_intent_state_by_id(&pool, new_intent)
        .await
        .expect("state")
    {
        CheckoutIntentState::Pending(_) => {}
        other => panic!("a new intent must start pending: {other:?}"),
    }
    // And a second one, which the old unconditional unique index forbade.
    create_checkout_intent(
        &pool,
        "stripe",
        "@owner",
        "acme",
        None,
        false,
        Some("month"),
        None,
        Some(4900),
        Some("EUR"),
        1,
        &[(product, plan)],
        48,
    )
    .await
    .expect("two sessionless intents must coexist");

    // The debt the old build wrote is readable, and can be refunded.
    let queue = paid_unfulfilled_page(&pool, 100, 0, None)
        .await
        .expect("queue");
    assert!(
        queue.iter().any(|i| i.id == owed),
        "a debt written by the previous build must still reach the operator"
    );
    record_refund(&pool, owed, "re_after_upgrade", None)
        .await
        .expect("refund");
    let queue = paid_unfulfilled_page(&pool, 100, 0, None)
        .await
        .expect("queue");
    assert!(
        !queue.iter().any(|i| i.id == owed),
        "a refunded debt must leave the queue"
    );

    // Twice changes nothing: migrations run on every start-up.
    run_migrations(&pool)
        .await
        .expect("migrations must be repeatable");
    let refunded: Option<String> =
        sqlx::query_scalar("SELECT refund_reference FROM checkout_intents WHERE id = $1")
            .bind(owed)
            .fetch_one(&pool)
            .await
            .expect("read back");
    assert_eq!(refunded.as_deref(), Some("re_after_upgrade"));

    db.teardown().await;
}

/// An event somebody else is holding is not "done".
///
/// The claim used to answer the same thing for "already succeeded" and "another
/// worker has it and has committed nothing". The second is not an idempotent
/// replay: acknowledging it promises delivery for work that may still roll back.
#[tokio::test]
#[serial]
async fn a_held_event_is_not_a_finished_one() {
    use sawabona_core::db::repositories::{claim_webhook_event, WebhookClaim};

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let stale = chrono::Duration::minutes(10);
    let row = event("Stripe", &format!("evt_held_{}", Uuid::new_v4().simple()));

    // The first worker takes it.
    let first = claim_webhook_event(&pool, &row, None, stale)
        .await
        .expect("claim");
    assert!(matches!(first, WebhookClaim::Claimed { .. }), "{first:?}");

    // A concurrent delivery of the same event, while the first holds it.
    let second = claim_webhook_event(&pool, &row, None, stale)
        .await
        .expect("claim");
    assert!(
        matches!(second, WebhookClaim::InFlight),
        "a held event must not read as finished: {second:?}"
    );

    // The first worker rolls back and records the failure.
    let claimed_id = match first {
        WebhookClaim::Claimed { id, .. } => id,
        other => panic!("{other:?}"),
    };
    sawabona_core::db::repositories::transition_webhook_event(
        &pool,
        claimed_id,
        "failed",
        Some("rolled back"),
    )
    .await
    .expect("mark failed");

    // A later delivery picks it up, which is only possible because nothing
    // told the provider to stop sending it.
    let third = claim_webhook_event(&pool, &row, None, stale)
        .await
        .expect("claim");
    assert!(
        matches!(third, WebhookClaim::Claimed { .. }),
        "a rolled-back event must be reclaimable: {third:?}"
    );

    // And once it really is done, a replay is answered as one.
    let done_id = match third {
        WebhookClaim::Claimed { id, .. } => id,
        other => panic!("{other:?}"),
    };
    sawabona_core::db::repositories::transition_webhook_event(&pool, done_id, "succeeded", None)
        .await
        .expect("mark succeeded");
    let fourth = claim_webhook_event(&pool, &row, None, stale)
        .await
        .expect("claim");
    assert!(
        matches!(fourth, WebhookClaim::AlreadySucceeded),
        "a finished event must read as finished: {fourth:?}"
    );

    db.teardown().await;
}

/// Migrations replace the old indexes once, and never leave a gap.
///
/// The replacement used to be a drop followed by a create, on every start-up:
/// a window with no uniqueness at all, reopened each time an instance booted —
/// including the instant a second instance was booting beside it.
#[tokio::test]
#[serial]
async fn migrations_replace_the_old_indexes_once() {
    use sawabona_core::db::run_migrations;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let index_named = |name: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM pg_indexes WHERE tablename = 'checkout_intents' \
                   AND indexname = $1",
            )
            .bind(name)
            .fetch_one(&pool)
            .await
            .expect("count")
        }
    };

    // Put the superseded index back, as an older build left it.
    sqlx::query("DROP INDEX IF EXISTS uq_checkout_intents_account_session")
        .execute(&pool)
        .await
        .expect("drop new");
    sqlx::query(
        "CREATE UNIQUE INDEX IF NOT EXISTS uq_checkout_intents_session \
         ON checkout_intents(provider, session_id)",
    )
    .execute(&pool)
    .await
    .expect("legacy index");

    run_migrations(&pool).await.expect("first run");
    assert_eq!(index_named("uq_checkout_intents_account_session").await, 1);
    assert_eq!(
        index_named("uq_checkout_intents_session").await,
        0,
        "the old one is gone"
    );
    assert_eq!(index_named("idx_checkout_intents_open_debts").await, 1);
    assert_eq!(index_named("idx_checkout_intents_unfulfilled").await, 0);

    // A second start-up leaves the replacement alone.
    run_migrations(&pool).await.expect("second run");
    assert_eq!(index_named("uq_checkout_intents_account_session").await, 1);
    assert_eq!(index_named("idx_checkout_intents_open_debts").await, 1);

    db.teardown().await;
}

/// Two instances starting together do not race the schema.
///
/// This is a deploy: instances are started side by side on purpose. Without a
/// lock both see a table missing, both create it, and one deploy fails.
#[tokio::test]
#[serial]
async fn two_instances_can_migrate_at_once() {
    use sawabona_core::db::run_migrations;

    let db = TestDatabase::setup().await;
    let a = db.pool().clone();
    let b = db.pool().clone();

    let (first, second) = tokio::join!(run_migrations(&a), run_migrations(&b));
    first.expect("one instance migrated");
    second.expect("the other instance must wait, not fail");

    // And the lock is given back: a third start-up is not stuck behind them.
    run_migrations(db.pool()).await.expect("third run");

    db.teardown().await;
}

/// Two events for one purchase, and the first one failed.
///
/// A checkout event and the invoice that follows share a business key. Answering
/// the second "already done" because the first exists is right only if the first
/// finished: if it rolled back, the customer has paid, no licence was minted,
/// and there is no third event coming.
#[tokio::test]
#[serial]
async fn a_failed_purchase_is_taken_over_by_the_next_event() {
    use sawabona_core::db::repositories::{
        claim_webhook_event, transition_webhook_event, WebhookClaim,
    };

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let stale = chrono::Duration::minutes(10);
    let purchase = format!("pi_shared_{}", Uuid::new_v4().simple());
    let checkout = event(
        "Stripe",
        &format!("evt_checkout_{}", Uuid::new_v4().simple()),
    );
    let invoice = event(
        "Stripe",
        &format!("evt_invoice_{}", Uuid::new_v4().simple()),
    );

    // The checkout event takes the purchase.
    let first = claim_webhook_event(&pool, &checkout, Some(&purchase), stale)
        .await
        .expect("claim");
    let first_id = match first {
        WebhookClaim::Claimed { id, .. } => id,
        other => panic!("{other:?}"),
    };

    // The invoice arrives while it is still being worked on.
    let during = claim_webhook_event(&pool, &invoice, Some(&purchase), stale)
        .await
        .expect("claim");
    assert!(
        matches!(during, WebhookClaim::InFlight),
        "nothing is decided yet: {during:?}"
    );

    // The checkout rolls back.
    transition_webhook_event(&pool, first_id, "failed", Some("rolled back"))
        .await
        .expect("fail it");

    // The invoice can now complete the purchase — on the same row, so no
    // second licence is possible.
    let after = claim_webhook_event(&pool, &invoice, Some(&purchase), stale)
        .await
        .expect("claim");
    let taken = match after {
        WebhookClaim::Claimed { id, .. } => id,
        other => panic!("a failed purchase must be reclaimable: {other:?}"),
    };
    assert_eq!(taken, first_id, "one purchase, one row");

    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webhook_event_logs WHERE business_key = $1")
            .bind(&purchase)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(
        rows, 1,
        "a second row would be a second licence waiting to happen"
    );

    // Once it really is done, both events read as done.
    transition_webhook_event(&pool, taken, "succeeded", None)
        .await
        .expect("succeed");
    for reported in [&checkout, &invoice] {
        let replay = claim_webhook_event(&pool, reported, Some(&purchase), stale)
            .await
            .expect("claim");
        assert!(
            matches!(
                replay,
                WebhookClaim::DuplicateBusiness | WebhookClaim::AlreadySucceeded
            ),
            "a finished purchase must read as finished: {replay:?}"
        );
    }

    db.teardown().await;
}

/// Migrating needs no second connection.
///
/// The lock used to take a slot from the application pool and then ask that
/// same pool for another. With one connection configured there is no second
/// slot, and the migration waits for one the lock holder will never release.
#[tokio::test]
#[serial]
async fn migrations_run_on_a_single_connection_pool() {
    use sawabona_core::db::run_migrations;

    let db = TestDatabase::setup().await;
    let url = db.url().to_string();
    let one = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(10))
        .connect(&url)
        .await
        .expect("single-connection pool");

    run_migrations(&one)
        .await
        .expect("a one-connection deployment must migrate");
    // And the slot is still usable afterwards.
    sqlx::query_scalar::<_, i32>("SELECT 1")
        .fetch_one(&one)
        .await
        .expect("the pool must not be starved");

    one.close().await;
    db.teardown().await;
}

/// Two instances, two connections, no starvation.
#[tokio::test]
#[serial]
async fn two_migrations_share_a_two_connection_pool() {
    use sawabona_core::db::run_migrations;

    let db = TestDatabase::setup().await;
    let url = db.url().to_string();
    let two = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .acquire_timeout(std::time::Duration::from_secs(20))
        .connect(&url)
        .await
        .expect("two-connection pool");

    let (a, b) = tokio::join!(run_migrations(&two), run_migrations(&two));
    a.expect("first");
    b.expect("second");

    two.close().await;
    db.teardown().await;
}

/// Two replacement events racing for one failed purchase: exactly one wins.
///
/// Reading the row and then updating it is two statements with nothing holding
/// a lock between them. Both events read `failed`, both wrote, and both were
/// told they owned the purchase — two workers fulfilling one payment.
#[tokio::test]
#[serial]
async fn only_one_event_can_take_over_a_failed_purchase() {
    use sawabona_core::db::repositories::{
        claim_webhook_event, transition_webhook_event, WebhookClaim,
    };

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let stale = chrono::Duration::minutes(10);
    let purchase = format!("pi_race_{}", Uuid::new_v4().simple());
    let opener = event("Stripe", &format!("evt_open_{}", Uuid::new_v4().simple()));
    let one = event("Stripe", &format!("evt_one_{}", Uuid::new_v4().simple()));
    let two = event("Stripe", &format!("evt_two_{}", Uuid::new_v4().simple()));

    // A purchase that failed and is waiting for whichever event comes back.
    let opened = claim_webhook_event(&pool, &opener, Some(&purchase), stale)
        .await
        .expect("claim");
    let opened_id = match opened {
        WebhookClaim::Claimed { id, .. } => id,
        other => panic!("{other:?}"),
    };
    transition_webhook_event(&pool, opened_id, "failed", Some("rolled back"))
        .await
        .expect("fail it");

    // Two distinct events arrive together.
    let (a, b) = tokio::join!(
        claim_webhook_event(&pool, &one, Some(&purchase), stale),
        claim_webhook_event(&pool, &two, Some(&purchase), stale),
    );
    let outcomes = [a.expect("claim"), b.expect("claim")];

    let claimed: Vec<_> = outcomes
        .iter()
        .filter(|o| matches!(o, WebhookClaim::Claimed { .. }))
        .collect();
    assert_eq!(
        claimed.len(),
        1,
        "exactly one worker may own the purchase: {outcomes:?}"
    );
    assert!(
        outcomes.iter().any(|o| matches!(o, WebhookClaim::InFlight)),
        "the other must be told to come back: {outcomes:?}"
    );

    // And still one row, so still one licence.
    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webhook_event_logs WHERE business_key = $1")
            .bind(&purchase)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(rows, 1, "one purchase, one row");

    db.teardown().await;
}

/// Two ISVs, the same provider-local identifiers, two separate payments.
///
/// An event id and a payment reference are unique WITHIN a payment account. Two
/// ISVs collecting on their own accounts can hand out the same ones — a
/// reference is picked by whoever raises the transaction. Scoped globally, the
/// second ISV's payment is filed as a duplicate of the first's and never
/// delivered.
#[tokio::test]
#[serial]
async fn two_accounts_may_share_a_provider_event_id() {
    use sawabona_core::db::repositories::{claim_webhook_event, WebhookClaim};

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let stale = chrono::Duration::minutes(10);
    let shared_id = format!("evt_shared_{}", Uuid::new_v4().simple());

    let mut theirs = event("Stripe", &shared_id);
    theirs.provider_account = "isv-one".to_string();
    let mut ours = event("Stripe", &shared_id);
    ours.provider_account = "isv-two".to_string();

    let first = claim_webhook_event(&pool, &theirs, None, stale)
        .await
        .expect("claim");
    let second = claim_webhook_event(&pool, &ours, None, stale)
        .await
        .expect("claim");

    assert!(matches!(first, WebhookClaim::Claimed { .. }), "{first:?}");
    assert!(
        matches!(second, WebhookClaim::Claimed { .. }),
        "a second ISV's payment must not read as a duplicate of the first's: {second:?}"
    );

    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webhook_event_logs WHERE event_id = $1")
            .bind(&shared_id)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(rows, 2, "two payments, two rows");

    db.teardown().await;
}

/// An event processed before payment accounts existed is not processed twice.
///
/// Its account was never recorded. Labelling those rows as the engine owner's
/// would say a payment that arrived on an ISV's URL was ours — so when that
/// ISV's provider redelivers it, the scope no longer matches, the event reads
/// as new, and a licence is minted a second time for money taken once.
#[tokio::test]
#[serial]
async fn a_replay_of_a_pre_account_event_is_still_a_replay() {
    use sawabona_core::db::repositories::{claim_webhook_event, WebhookClaim};
    use sawabona_core::db::run_migrations;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // The previous schema: a succeeded row with no account at all.
    sqlx::query("ALTER TABLE webhook_event_logs DROP COLUMN IF EXISTS provider_account")
        .execute(&pool)
        .await
        .expect("undo the column");
    let event_id = format!("evt_before_accounts_{}", Uuid::new_v4().simple());
    let purchase = format!("stripe:sub_before_{}:plan", Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO webhook_event_logs \
           (id, provider, event_id, event_type, payload, business_key, status, \
            processed, attempts, created_at) \
         VALUES ($1, 'Stripe', $2, 'checkout.session.completed', '{}'::jsonb, $3, \
                 'succeeded', true, 0, NOW())",
    )
    .bind(Uuid::new_v4())
    .bind(&event_id)
    .bind(&purchase)
    .execute(&pool)
    .await
    .expect("legacy row");

    run_migrations(&pool).await.expect("migrate");

    // Redelivered on the ISV's own URL, which is a different account from the
    // one the backfill could have guessed.
    let mut redelivery = event("Stripe", &event_id);
    redelivery.provider_account = "isv-who-was-paid".to_string();
    let again = claim_webhook_event(
        &pool,
        &redelivery,
        Some(&purchase),
        chrono::Duration::minutes(10),
    )
    .await
    .expect("claim");
    assert!(
        matches!(again, WebhookClaim::AlreadySucceeded),
        "a payment delivered once must not be delivered again: {again:?}"
    );

    // A DIFFERENT event for the same purchase is the same answer.
    let mut sibling = event(
        "Stripe",
        &format!("evt_sibling_{}", Uuid::new_v4().simple()),
    );
    sibling.provider_account = "isv-who-was-paid".to_string();
    let sibling_claim = claim_webhook_event(
        &pool,
        &sibling,
        Some(&purchase),
        chrono::Duration::minutes(10),
    )
    .await
    .expect("claim");
    assert!(
        matches!(sibling_claim, WebhookClaim::AlreadySucceeded),
        "the purchase is delivered, whichever event says so: {sibling_claim:?}"
    );

    // And an unrelated payment on that account is unaffected.
    let mut fresh = event("Stripe", &format!("evt_fresh_{}", Uuid::new_v4().simple()));
    fresh.provider_account = "isv-who-was-paid".to_string();
    let fresh_claim = claim_webhook_event(
        &pool,
        &fresh,
        Some(&format!("stripe:sub_new_{}:plan", Uuid::new_v4().simple())),
        chrono::Duration::minutes(10),
    )
    .await
    .expect("claim");
    assert!(
        matches!(fresh_claim, WebhookClaim::Claimed { .. }),
        "the guard must not swallow new payments: {fresh_claim:?}"
    );

    db.teardown().await;
}

// ── Legacy account scope: derived, or quarantined ───────────────────────────
//
// Every pre-accounts row carried `@legacy`, and every read that authorised
// something accepted it from any account. The migration replaces that wildcard
// with a derived answer where product ownership settles it, and with
// `@unreconciled` — which matches nobody — where it does not.
//
// A pre-accounts row lives in the per-provider table it was written to before
// `provider_price_mappings` existed. The migration derives its account THERE,
// then copies it into the unified table every read uses — so the row is planted
// where an old database holds it, and checked where the engine reads it.

/// A Stripe price mapping as a database written before accounts held it.
async fn plant_legacy_stripe_mapping(pool: &sqlx::PgPool, product: Uuid, plan: Uuid, price: &str) {
    sqlx::query(
        "INSERT INTO stripe_product_mappings \
           (id, product_id, offer_product_id, plan_id, stripe_price_id, billing_interval, \
            provider_account, created_at) \
         VALUES ($1, $2, $2, $3, $4, 'month', '@legacy', NOW())",
    )
    .bind(Uuid::new_v4())
    .bind(product)
    .bind(plan)
    .bind(price)
    .execute(pool)
    .await
    .expect("legacy mapping");
}

/// The account the migrated row carries, where the engine reads it.
async fn unified_account(pool: &sqlx::PgPool, price: &str) -> String {
    sqlx::query_scalar(
        "SELECT provider_account FROM provider_price_mappings \
          WHERE provider = 'stripe' AND price_id = $1",
    )
    .bind(price)
    .fetch_one(pool)
    .await
    .expect("the legacy row is carried into provider_price_mappings")
}

/// A mapping whose product belongs to the engine owner derives to `@owner`.
#[tokio::test]
#[serial]
async fn a_legacy_mapping_is_given_the_account_that_collects_for_its_product() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Legacy".to_string(), product.id, "team", 4900);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    let price = format!("price_legacy_{}", Uuid::new_v4().simple());
    plant_legacy_stripe_mapping(&pool, product.id, plan.id, &price).await;

    sawabona_core::db::run_migrations(&pool)
        .await
        .expect("migrations");

    let account = unified_account(&pool, &price).await;
    assert_eq!(
        account, "@owner",
        "a product the engine owner sells derives to the owner's account, so \
         the price keeps resolving without being readable by anybody else"
    );
}

/// A mapping whose product has no owner is quarantined, not handed to anyone.
#[tokio::test]
#[serial]
async fn an_underivable_legacy_mapping_is_quarantined() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let product = insert_test_product(&pool).await.expect("product");
    let plan = Plan::new("Orphan".to_string(), product.id, "team", 4900);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    let price = format!("price_orphan_{}", Uuid::new_v4().simple());
    plant_legacy_stripe_mapping(&pool, product.id, plan.id, &price).await;
    // `tenant_id` is NOT NULL with a default, so an ownerless product is made
    // by dropping the constraint for this row — which is what a database
    // predating the column looks like after the ALTER.
    sqlx::query("ALTER TABLE products ALTER COLUMN tenant_id DROP NOT NULL")
        .execute(&pool)
        .await
        .expect("relax");
    sqlx::query("UPDATE products SET tenant_id = NULL WHERE id = $1")
        .bind(product.id)
        .execute(&pool)
        .await
        .expect("orphan it");

    let migrated = sawabona_core::db::run_migrations(&pool).await;

    let account = unified_account(&pool, &price).await;
    assert_eq!(
        account,
        sawabona_core::models::UNRECONCILED_PAYMENT_ACCOUNT,
        "a row whose account cannot be derived matches nobody until an operator \
         says whose it is — calling it the owner's would attribute somebody \
         else's historical sale to us"
    );
    assert!(
        get_product_by_stripe_price_id(&pool, "@owner", &price)
            .await
            .expect("lookup")
            .is_none(),
        "and the engine owner must not be able to sell from it either"
    );
    // The NOT NULL is restored for whatever runs next in this database.
    sqlx::query("UPDATE products SET tenant_id = 'deftnt' WHERE tenant_id IS NULL")
        .execute(&pool)
        .await
        .expect("restore");
    sqlx::query("ALTER TABLE products ALTER COLUMN tenant_id SET NOT NULL")
        .execute(&pool)
        .await
        .expect("restore");
    migrated.expect("migrations");
}

/// A provider secret in the shape the engine stores.
///
/// **Not a placeholder.** `run_migrations` deletes any config row whose secret
/// it cannot decode — the pre-2026-05-13 format was lossy and is cleared rather
/// than migrated — so a row holding the string `"sealed"` is gone before any
/// later step in the same run can see it. A test that seeds one is testing an
/// absent ISV without meaning to.
fn sealed_secret(plain: &str) -> String {
    use sawabona_core::crypto::encryption::{encode_encrypted_secret, encrypt_at_rest};
    encode_encrypted_secret(&encrypt_at_rest(plain.as_bytes(), None).expect("encrypt"))
        .expect("encode")
}

/// A linkage older than the ISV's credentials is quarantined, not attributed.
///
/// The subscription was paid for when the ISV had no payment account of their
/// own, so the engine owner collected it. Today the ISV HAS an account, and
/// today's configuration is therefore the wrong answer for a payment taken
/// before it existed. `created_at` says the credentials are newer than the
/// linkage, and a row that was deleted and re-created would say the same — so
/// the answer is not certain and the row waits for an operator.
#[tokio::test]
#[serial]
async fn a_linkage_older_than_the_isvs_credentials_is_quarantined() {
    use sawabona_core::db::repositories::{
        licenses_for_subscription, record_license_subscription, upsert_tenant_stripe_config,
    };

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let isv = format!("isv{}", Uuid::new_v4().simple());
    let product = insert_test_product(&pool).await.expect("product");
    sqlx::query("UPDATE products SET tenant_id = $2 WHERE id = $1")
        .bind(product.id)
        .bind(&isv)
        .execute(&pool)
        .await
        .expect("ownership");
    let plan = Plan::new("Sub".to_string(), product.id, "team", 4900);
    PlanRepository::create(&pool, &plan).await.expect("plan");

    let license = sawabona_core::models::License::with_tenant(
        "buyer".to_string(),
        &format!("saw_{}", Uuid::new_v4().simple()),
        product.id,
        plan.id,
        5,
        30,
    );
    sawabona_core::db::repositories::LicenseRepository::create(&pool, &license)
        .await
        .expect("licence");

    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    record_license_subscription(&pool, license.id, "Stripe", "@owner", &subscription)
        .await
        .expect("linkage");
    // Back when no account was recorded, and dated before the ISV existed.
    sqlx::query(
        "UPDATE license_subscriptions SET provider_account = '@legacy', \
                created_at = NOW() - INTERVAL '400 days' WHERE license_id = $1",
    )
    .bind(license.id)
    .execute(&pool)
    .await
    .expect("mark legacy");

    // The ISV supplies their own credentials TODAY — after the payment.
    upsert_tenant_stripe_config(&pool, &isv, true, &sealed_secret("sk_test_isv"), None)
        .await
        .expect("isv config");

    sawabona_core::db::run_migrations(&pool)
        .await
        .expect("migrations");

    let account: String = sqlx::query_scalar(
        "SELECT provider_account FROM license_subscriptions WHERE license_id = $1",
    )
    .bind(license.id)
    .fetch_one(&pool)
    .await
    .expect("account");
    assert_eq!(
        account,
        sawabona_core::models::UNRECONCILED_PAYMENT_ACCOUNT,
        "credentials newer than the payment cannot say who took it"
    );

    for asking in ["@owner", isv.as_str()] {
        let reached = licenses_for_subscription(&pool, "Stripe", asking, &subscription)
            .await
            .expect("read");
        assert!(
            reached.is_empty(),
            "a quarantined linkage must be actionable by nobody, {asking} included"
        );
    }
}

/// The same linkage, when the ISV's credentials are OLDER, is attributed to them.
#[tokio::test]
#[serial]
async fn a_linkage_newer_than_the_isvs_credentials_goes_to_the_isv() {
    use sawabona_core::db::repositories::{
        licenses_for_subscription, record_license_subscription, upsert_tenant_stripe_config,
    };

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let isv = format!("isv{}", Uuid::new_v4().simple());
    upsert_tenant_stripe_config(&pool, &isv, true, &sealed_secret("sk_test_isv"), None)
        .await
        .expect("isv config");
    sqlx::query(
        "UPDATE stripe_config SET created_at = NOW() - INTERVAL '400 days' \
                  WHERE tenant_id = $1",
    )
    .bind(&isv)
    .execute(&pool)
    .await
    .expect("age the config");

    let product = insert_test_product(&pool).await.expect("product");
    sqlx::query("UPDATE products SET tenant_id = $2 WHERE id = $1")
        .bind(product.id)
        .bind(&isv)
        .execute(&pool)
        .await
        .expect("ownership");
    let plan = Plan::new("Sub".to_string(), product.id, "team", 4900);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    let license = sawabona_core::models::License::with_tenant(
        "buyer".to_string(),
        &format!("saw_{}", Uuid::new_v4().simple()),
        product.id,
        plan.id,
        5,
        30,
    );
    sawabona_core::db::repositories::LicenseRepository::create(&pool, &license)
        .await
        .expect("licence");

    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    record_license_subscription(&pool, license.id, "Stripe", "@owner", &subscription)
        .await
        .expect("linkage");
    sqlx::query(
        "UPDATE license_subscriptions SET provider_account = '@legacy' \
                  WHERE license_id = $1",
    )
    .bind(license.id)
    .execute(&pool)
    .await
    .expect("mark legacy");

    sawabona_core::db::run_migrations(&pool)
        .await
        .expect("migrations");

    let reached = licenses_for_subscription(&pool, "Stripe", &isv, &subscription)
        .await
        .expect("read");
    assert!(
        reached.iter().any(|l| l.license_id == license.id),
        "the ISV held credentials before this payment, so it is theirs and \
         their cancellation must still reach it"
    );
    let by_owner = licenses_for_subscription(&pool, "Stripe", "@owner", &subscription)
        .await
        .expect("read");
    assert!(by_owner.is_empty(), "and it is no longer the owner's");
}

// ── The two writers that used to disagree with the API ──────────────────────

/// Every product row holds a key code the API would also accept.
///
/// The rule lived in three places and two of them wrote values the third
/// refuses: `Product::new` took 16 characters of the slug and the migration
/// backfilled `LEFT(slug, 16)`, against a limit of 8. On 2026-08-24 that was
/// 680 rows out of 741. This is the sweep that says it cannot come back — it
/// checks the WHOLE table, not a row this test made.
#[tokio::test]
#[serial]
async fn no_product_holds_a_key_code_the_api_would_refuse() {
    use sawabona_core::key_generation::is_valid_key_slug;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // A product created the way the constructor does it, from a slug far over
    // the limit — the exact shape that produced the 680.
    let long = format!("way-too-long-a-slug-{}", Uuid::new_v4().simple());
    let product =
        sawabona_core::models::Product::new("Long".to_string(), long.clone(), "1.0.0".to_string());
    assert!(
        is_valid_key_slug(&product.key_slug),
        "the constructor must not invent a code the API refuses: {:?}",
        product.key_slug
    );
    sawabona_core::db::repositories::ProductRepository::create(&pool, &product)
        .await
        .expect("product");

    // And a row already holding a bad one, as a database written by the old
    // rule does.
    sqlx::query("UPDATE products SET key_slug = LEFT(slug, 16) WHERE id = $1")
        .bind(product.id)
        .execute(&pool)
        .await
        .expect("write the old shape back");

    sawabona_core::db::run_migrations(&pool)
        .await
        .expect("migrations");

    let offenders: Vec<(String, String)> =
        sqlx::query_as("SELECT slug, key_slug FROM products ORDER BY slug")
            .fetch_all(&pool)
            .await
            .expect("read products")
            .into_iter()
            .filter(|(_, code): &(String, String)| !is_valid_key_slug(code))
            .collect();
    assert!(
        offenders.is_empty(),
        "{} product row(s) hold a code the API would refuse: {:?}",
        offenders.len(),
        offenders
    );
}

/// A tenant whose secret could not be read keeps its ACCOUNT.
///
/// The purge used to delete the row. The linkage backfill then found no
/// configuration for that tenant and derived `@owner` — recording us as having
/// collected money that settled with the ISV, with nothing left to say
/// otherwise.
#[tokio::test]
#[serial]
async fn an_unreadable_secret_does_not_hand_the_isvs_history_to_the_owner() {
    use sawabona_core::db::repositories::{
        licenses_for_subscription, record_license_subscription, upsert_tenant_stripe_config,
    };

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let isv = format!("isv{}", Uuid::new_v4().simple());
    // Written in the pre-2026-05-13 shape: not decodable, so the purge sweeps it.
    upsert_tenant_stripe_config(&pool, &isv, true, "sk_live_plaintext_not_a_cipher", None)
        .await
        .expect("isv config");
    sqlx::query(
        "UPDATE stripe_config SET created_at = NOW() - INTERVAL '400 days' \
                  WHERE tenant_id = $1",
    )
    .bind(&isv)
    .execute(&pool)
    .await
    .expect("age the config");

    let product = insert_test_product(&pool).await.expect("product");
    sqlx::query("UPDATE products SET tenant_id = $2 WHERE id = $1")
        .bind(product.id)
        .bind(&isv)
        .execute(&pool)
        .await
        .expect("ownership");
    let plan = Plan::new("Sub".to_string(), product.id, "team", 4900);
    PlanRepository::create(&pool, &plan).await.expect("plan");
    let license = sawabona_core::models::License::with_tenant(
        "buyer".to_string(),
        &format!("saw_{}", Uuid::new_v4().simple()),
        product.id,
        plan.id,
        5,
        30,
    );
    sawabona_core::db::repositories::LicenseRepository::create(&pool, &license)
        .await
        .expect("licence");

    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    record_license_subscription(&pool, license.id, "Stripe", "@owner", &subscription)
        .await
        .expect("linkage");
    sqlx::query(
        "UPDATE license_subscriptions SET provider_account = '@legacy' \
                  WHERE license_id = $1",
    )
    .bind(license.id)
    .execute(&pool)
    .await
    .expect("mark legacy");

    sawabona_core::db::run_migrations(&pool)
        .await
        .expect("migrations");

    // The secret is gone — nothing can be signed or charged on it.
    let secret: Option<String> =
        sqlx::query_scalar("SELECT secret_key_encrypted FROM stripe_config WHERE tenant_id = $1")
            .bind(&isv)
            .fetch_optional(&pool)
            .await
            .expect("read config");
    assert_eq!(
        secret.as_deref(),
        Some(""),
        "the row must survive with an empty secret, not disappear"
    );

    // And the history is still theirs.
    let account: String = sqlx::query_scalar(
        "SELECT provider_account FROM license_subscriptions WHERE license_id = $1",
    )
    .bind(license.id)
    .fetch_one(&pool)
    .await
    .expect("account");
    assert_eq!(
        account, isv,
        "their credentials predate the payment, so the payment is theirs — an \
         unreadable secret must not move it to us"
    );
    assert!(
        licenses_for_subscription(&pool, "Stripe", "@owner", &subscription)
            .await
            .expect("read")
            .is_empty(),
        "and the engine owner must not be able to act on it"
    );
}
