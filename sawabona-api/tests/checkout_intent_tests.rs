//! What a payment may be delivered against, driven through the real webhook.
//!
//! Every test here signs a payload the way the provider does and posts it to
//! `/api/v1/webhooks/stripe`. Calling the resolver directly would prove the
//! resolver right and say nothing about whether the handler asks it — which is
//! exactly how the checkout record came to be written, stamped on the payment,
//! and then never read.

mod common;

use actix_web::{test, web};
use hmac::{Hmac, KeyInit, Mac};
use serde_json::json;
use serial_test::serial;
use sha2::Sha256;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

use sawabona_api::routes::create_router;
use sawabona_api::services::TenantService;
use sawabona_api::state::AppState;
use sawabona_core::challenge::{
    ChallengeConfig, ChallengeEngine, ChallengeParameters, InMemoryChallengeStorage,
    OperationConfig,
};
use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{
    attach_provider_session, checkout_intent_state_by_id, create_checkout_intent,
    paid_unfulfilled_page, CheckoutIntentState, LicenseRepository, PlanRepository,
    ProductRepository,
};
use sawabona_core::models::{Plan, Product, StripeConfig};
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};

type HmacSha256 = Hmac<Sha256>;

/// Migrations run once per test binary.
static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

/// A session reference nothing else in the database can collide with.
///
/// These tests share one database with every other suite and do not truncate
/// it, so a fixed string passes once and then fails on the unique index for
/// the rest of the repository's life.
fn session(label: &str) -> String {
    format!("cs_{label}_{}", Uuid::new_v4().simple())
}

/// A fabricated secret. Only its shape matters: it is the value both the
/// engine and this test sign with.
const WEBHOOK_SECRET: &str = "whsec_testtesttesttesttesttesttest01";

async fn test_state() -> AppState {
    test_state_with(|_| {}).await
}

/// Stripe's API, for the one call these tests cause: a full refund cancels
/// the subscription that funded the sale (`DELETE /v1/subscriptions/{id}`).
/// Without it that call went to the real Stripe with a made-up key, failed,
/// and the refund event was refused for a retry.
static STRIPE_API: tokio::sync::OnceCell<wiremock::MockServer> = tokio::sync::OnceCell::const_new();

/// Stripe's answer to the cancellation a full refund now asks for
/// (`DELETE /v1/subscriptions/{id}`), on a test's own Stripe stand-in.
async fn accept_subscription_cancel(server: &wiremock::MockServer) {
    use wiremock::matchers::{method, path_regex};
    wiremock::Mock::given(method("DELETE"))
        .and(path_regex(r"^/v1/subscriptions/[^/]+$"))
        .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(json!({
            "object": "subscription", "status": "canceled", "customer": "cus_test"
        })))
        .mount(server)
        .await;
}

async fn stripe_api() -> &'static wiremock::MockServer {
    STRIPE_API
        .get_or_init(|| async {
            use wiremock::matchers::{method, path_regex};
            let server = wiremock::MockServer::builder().start().await;
            wiremock::Mock::given(method("DELETE"))
                .and(path_regex(r"^/v1/subscriptions/[^/]+$"))
                .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(json!({
                    "object": "subscription", "status": "canceled", "customer": "cus_test"
                })))
                .mount(&server)
                .await;
            server
        })
        .await
}

async fn test_state_with(tweak: impl FnOnce(&mut Config)) -> AppState {
    // Only where a test has not pointed Stripe at its own stand-in already.
    if std::env::var("SAWABONA_PAYMENT__STRIPE__BASE_URL").is_err() {
        std::env::set_var(
            "SAWABONA_PAYMENT__STRIPE__BASE_URL",
            stripe_api().await.uri(),
        );
    }
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) =
        std::env::var("DATABASE_URL").or_else(|_| std::env::var("SAWABONA_DATABASE__URL"))
    {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);

    // The binary registers its providers at start-up; a test that skips this
    // step gets "provider not configured" from every webhook and proves
    // nothing about the ones it meant to exercise.
    let _ = sawabona_api::services::payment_bootstrap::register_configured_providers();

    tweak(&mut config);

    let db = create_pool(&config.database)
        .await
        .expect("test DB connection failed");
    // The schema, not just a connection: these tests read tables a fresh test
    // database does not have yet.
    //
    // ONCE per binary, not once per test. The whole migration set is some forty
    // statements; re-running it before each of thirty-six tests was most of
    // what this suite spent its time on, and it cannot have changed in between.
    MIGRATED
        .get_or_init(|| async {
            sawabona_core::db::run_migrations(&db)
                .await
                .expect("migrations");
        })
        .await;

    AppState {
        config: Arc::new(config.clone()),
        db: Arc::new(db.clone()),
        ip_whitelist: Arc::new(IpWhitelist::new(false)),
        totp_manager: Arc::new(
            TotpManager::new(
                "JBSWY3DPEBLW64TMMQ======".to_string(),
                "sawabona".to_string(),
                "Sawabona".to_string(),
            )
            .expect("TOTP init"),
        ),
        security_monitor: Arc::new(Mutex::new(SecurityMonitor::new(5, 300))),
        tenant_service: Arc::new(TenantService::new(config.tenancy.default_tenant.clone())),
        jwt_secret: Arc::new(config.jwt.secret.clone()),
        api_keys: Arc::new(config.api_keys.keys.clone()),
        admin_keys: Arc::new(config.api_keys.admin_keys.clone()),
        challenge_engine: Arc::new(
            ChallengeEngine::new(ChallengeConfig {
                version: "1.0".to_string(),
                challenge_type: "geometric".to_string(),
                target_set: "greek".to_string(),
                parameters: ChallengeParameters {
                    max_ops: 5,
                    min_ops: 1,
                    ttl_seconds: 120,
                    seed_range: [1_000_000, 9_999_999],
                    proof_version: 1,
                },
                operations: vec![OperationConfig {
                    r#type: "mirror_h".to_string(),
                    enabled: true,
                    weight: 100,
                    params: Default::default(),
                }],
                custom_sequences: Default::default(),
                security: Default::default(),
                monitoring: Default::default(),
            })
            .expect("challenge config"),
        ),
        challenge_storage: Arc::new(InMemoryChallengeStorage::new()),
        plan_pubsub: None,
        rate_limiter: Default::default(),
    }
}

/// Put a known webhook secret where the engine reads one.
async fn configure_stripe(pool: &sqlx::PgPool) {
    use sawabona_core::crypto::encryption::{encode_encrypted_secret, encrypt_at_rest};
    let seal = |plain: &str| {
        encode_encrypted_secret(&encrypt_at_rest(plain.as_bytes(), None).expect("encrypt"))
            .expect("encode")
    };
    sawabona_core::db::repositories::update_stripe_config(
        pool,
        &StripeConfig {
            id: Uuid::new_v4(),
            enabled: true,
            secret_key_encrypted: seal("sk_test_not_a_real_key"),
            webhook_secret: Some(seal(WEBHOOK_SECRET)),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        },
    )
    .await
    .expect("stripe config");
}

async fn seed_product_and_plan(pool: &sqlx::PgPool) -> (Uuid, Uuid) {
    let suffix = Uuid::new_v4().to_string();
    let short: String = suffix.chars().take(8).collect();
    let product = Product::new(
        format!("Intent {short}"),
        format!("intent-{short}"),
        "1.0.0".to_string(),
    );
    ProductRepository::create(pool, &product)
        .await
        .expect("product");
    let plan = Plan::new("Intent".to_string(), product.id, "team", 4900);
    PlanRepository::create(pool, &plan).await.expect("plan");
    (product.id, plan.id)
}

/// An intent as a checkout leaves it: recorded, then bound to its session.
async fn opened_intent(
    pool: &sqlx::PgPool,
    provider: &str,
    session: &str,
    tenant: &str,
) -> (Uuid, Uuid, Uuid) {
    let (product, plan) = seed_product_and_plan(pool).await;
    let id = create_checkout_intent(
        pool,
        provider,
        "@owner",
        tenant,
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
    attach_provider_session(pool, id, session)
        .await
        .expect("attach");
    (id, product, plan)
}

fn signature(body: &[u8]) -> (String, String) {
    let timestamp = chrono::Utc::now().timestamp().to_string();
    let mut mac = HmacSha256::new_from_slice(WEBHOOK_SECRET.as_bytes()).expect("hmac");
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    (
        format!(
            "t={},v1={}",
            timestamp,
            hex::encode(mac.finalize().into_bytes())
        ),
        timestamp,
    )
}

/// A `checkout.session.completed` exactly as Stripe shapes it.
fn paid_session(session_id: &str, metadata: serde_json::Value) -> serde_json::Value {
    json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": session_id,
            "object": "checkout.session",
            "customer": "cus_intent_tests",
            "metadata": metadata,
        }},
    })
}

/// POST the payload to the real route and return (status, body).
async fn deliver(state: &AppState, payload: &serde_json::Value) -> (u16, serde_json::Value) {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let body = serde_json::to_vec(payload).expect("payload");
    let (sig, _) = signature(&body);
    let req = test::TestRequest::post()
        .uri("/api/v1/webhooks/stripe")
        .insert_header(("Stripe-Signature", sig))
        .insert_header(("content-type", "application/json"))
        .set_payload(body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    (status, body)
}

async fn licenses_for(pool: &sqlx::PgPool, product: Uuid) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM licenses WHERE product_id = $1")
        .bind(product)
        .fetch_one(pool)
        .await
        .expect("count")
}

// ── The binding is checked, not assumed ─────────────────────────────────

/// A payment quoting a checkout nobody has a record of mints nothing.
///
/// The dangerous answer is not an error — it is "no intent, so this must be a
/// renewal", which sends the payment to the catalogue and mints against
/// today's tariff.
#[tokio::test]
#[serial]
async fn an_unknown_intent_never_falls_back_to_the_catalogue() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let (product, _plan) = seed_product_and_plan(&pool).await;

    let before = licenses_for(&pool, product).await;
    let (status, body) = deliver(
        &state,
        &paid_session(
            &session("unknown"),
            json!({"sawabona_intent_id": Uuid::new_v4().to_string()}),
        ),
    )
    .await;

    assert_eq!(status, 200, "the provider has nothing to retry: {body}");
    assert_eq!(
        body["status"], "paid_unfulfilled",
        "a payment for an unknown checkout is a debt, not a delivery: {body}"
    );
    assert_eq!(
        licenses_for(&pool, product).await,
        before,
        "no licence may be minted for a checkout the engine never opened"
    );
}

/// A checkout that never became payable cannot be paid for.
#[tokio::test]
#[serial]
async fn a_pending_intent_is_not_deliverable() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let (product, plan) = seed_product_and_plan(&pool).await;
    let intent = create_checkout_intent(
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

    let (status, body) = deliver(
        &state,
        &paid_session(
            &session("never_attached"),
            json!({"sawabona_intent_id": intent.to_string()}),
        ),
    )
    .await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        0,
        "a checkout with no session was never on sale"
    );
}

/// An intent belongs to the provider that opened it.
#[tokio::test]
#[serial]
async fn an_intent_from_another_provider_is_refused() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    // The SAME session reference on both sides, so the only thing left to
    // refuse on is the provider. Give the two different references and this
    // test passes with the provider check deleted.
    let paid = session("cross_provider");
    let (intent, product, _plan) = opened_intent(&pool, "paddle", &paid, "acme").await;

    let (status, body) = deliver(
        &state,
        &paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()})),
    )
    .await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        0,
        "a Stripe payment must not deliver a Paddle checkout"
    );
}

/// When the payment names a session too, it must be the intent's own.
#[tokio::test]
#[serial]
async fn a_mismatched_session_is_refused() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let (intent, product, _plan) =
        opened_intent(&pool, "stripe", &session("real_one"), "acme").await;

    let (status, body) = deliver(
        &state,
        &paid_session(
            &session("somebody_else"),
            json!({"sawabona_intent_id": intent.to_string()}),
        ),
    )
    .await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        0,
        "an intent bound to one session must not answer a payment for another"
    );
}

// ── What was sold is what is delivered ──────────────────────────────────

/// The happy path, and the settlement that must land with it.
#[tokio::test]
#[serial]
async fn a_delivered_purchase_settles_its_intent() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let paid = session("happy");
    let (intent, product, _plan) = opened_intent(&pool, "stripe", &paid, "acme").await;

    let (status, body) = deliver(
        &state,
        &paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()})),
    )
    .await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        1,
        "the purchase must be delivered"
    );
    match checkout_intent_state_by_id(&pool, intent)
        .await
        .expect("state")
    {
        CheckoutIntentState::Fulfilled(_) => {}
        other => panic!("a delivered purchase must leave a settled intent: {other:?}"),
    }
    let queue = paid_unfulfilled_page(&pool, 200, 0, None)
        .await
        .expect("queue");
    assert!(
        !queue.iter().any(|i| i.id == intent),
        "a delivered purchase must never be queued for refund"
    );
}

/// Withdrawing a plan does not un-sell what was already bought.
#[tokio::test]
#[serial]
async fn a_withdrawn_plan_still_delivers_a_paid_checkout() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let paid = session("withdrawn");
    let (intent, product, plan) = opened_intent(&pool, "stripe", &paid, "acme").await;

    let mut row = PlanRepository::get_by_id(&pool, plan)
        .await
        .unwrap()
        .unwrap();
    row.is_active = false;
    PlanRepository::update(&pool, &row).await.expect("withdraw");

    let (status, body) = deliver(
        &state,
        &paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()})),
    )
    .await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        1,
        "the plan was on sale when the customer paid; the money is not returned by refusing"
    );
}

/// The stored tenant decides, not the payload.
#[tokio::test]
#[serial]
async fn the_stored_tenant_decides_not_the_metadata() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let tenant = format!("acme{}", Uuid::new_v4().simple());
    let paid = session("tenant_claim");
    let (intent, product, _plan) = opened_intent(&pool, "stripe", &paid, &tenant).await;

    let (status, body) = deliver(
        &state,
        &paid_session(
            &paid,
            json!({
                "sawabona_intent_id": intent.to_string(),
                "sawabona_tenant": "somebody-else",
            }),
        ),
    )
    .await;

    assert_eq!(status, 200, "{body}");
    let owner: Option<String> =
        sqlx::query_scalar("SELECT tenant_id FROM licenses WHERE product_id = $1 LIMIT 1")
            .bind(product)
            .fetch_optional(&pool)
            .await
            .expect("owner");
    assert_eq!(
        owner.as_deref(),
        Some(tenant.as_str()),
        "the licence belongs to whoever opened the checkout"
    );
}

/// A redelivered webhook delivers once.
#[tokio::test]
#[serial]
async fn a_redelivered_payment_delivers_once() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let paid = session("replay");
    let (intent, product, _plan) = opened_intent(&pool, "stripe", &paid, "acme").await;
    let payload = paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()}));

    let (first, _) = deliver(&state, &payload).await;
    let (second, body) = deliver(&state, &payload).await;

    assert_eq!(first, 200);
    assert_eq!(second, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        1,
        "one payment, one licence, however many times it is redelivered"
    );
    let _ = LicenseRepository::get_by_id(&pool, Uuid::nil()).await;
}

// ── Whose debts an operator may see ─────────────────────────────────────

const OPERATOR_KEY: &str = "refund-queue-operator-unbound";
const ISV_A_KEY: &str = "refund-queue-isv-a";
const ISV_B_KEY: &str = "refund-queue-isv-b";

/// Three admin keys: one for the engine operator, bound to nothing, and one
/// each for two ISVs, bound to their own tenant.
async fn state_with_two_isvs(tenant_a: &str, tenant_b: &str) -> AppState {
    let (a, b) = (tenant_a.to_string(), tenant_b.to_string());
    test_state_with(move |cfg| {
        for key in [OPERATOR_KEY, ISV_A_KEY, ISV_B_KEY] {
            cfg.api_keys.keys.push(key.to_string());
            cfg.api_keys.admin_keys.push(key.to_string());
        }
        cfg.api_keys.key_tenants.insert(ISV_A_KEY.to_string(), a);
        cfg.api_keys.key_tenants.insert(ISV_B_KEY.to_string(), b);
    })
    .await
}

/// A debt already queued for refund, belonging to one tenant.
async fn a_debt_for(pool: &sqlx::PgPool, tenant: &str) -> Uuid {
    let (intent, _product, _plan) = opened_intent(pool, "stripe", &session("debt"), tenant).await;
    sawabona_core::db::repositories::mark_paid_unfulfilled(pool, intent, "the plan was withdrawn")
        .await
        .expect("queue it");
    intent
}

async fn queue_for(state: &AppState, key: &str) -> Vec<Uuid> {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::get()
        .uri("/api/v1/admin/refund-queue?limit=200")
        .insert_header(("Authorization", format!("ApiKey {key}")))
        .to_request();
    let body: serde_json::Value = test::call_and_read_body_json(&app, req).await;
    body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|i| i["intent_id"].as_str()?.parse().ok())
        .collect()
}

async fn record_refund_as(state: &AppState, key: &str, intent: Uuid, reference: &str) -> u16 {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/admin/refund-queue/{intent}/refunded"))
        .insert_header(("Authorization", format!("ApiKey {key}")))
        .set_json(json!({ "refund_reference": reference }))
        .to_request();
    test::call_service(&app, req).await.status().as_u16()
}

/// An ISV sees its own outstanding debts and nobody else's.
///
/// Admin says what a key may DO. It does not say whose rows it may do it to —
/// and a queue row names a tenant, an amount, and what was bought.
#[tokio::test]
#[serial]
async fn an_isv_sees_only_its_own_debts() {
    let tenant_a = format!("isva{}", Uuid::new_v4().simple());
    let tenant_b = format!("isvb{}", Uuid::new_v4().simple());
    let state = state_with_two_isvs(&tenant_a, &tenant_b).await;
    let pool = state.db.as_ref().clone();
    let debt_a = a_debt_for(&pool, &tenant_a).await;
    let debt_b = a_debt_for(&pool, &tenant_b).await;

    let seen_by_a = queue_for(&state, ISV_A_KEY).await;
    assert!(seen_by_a.contains(&debt_a), "an ISV must see its own debt");
    assert!(
        !seen_by_a.contains(&debt_b),
        "an ISV must not see another ISV's customers, amounts or purchases"
    );

    let seen_by_b = queue_for(&state, ISV_B_KEY).await;
    assert!(seen_by_b.contains(&debt_b));
    assert!(!seen_by_b.contains(&debt_a));

    // The engine operator answers for every tenant, so its key is bound to none.
    let seen_by_operator = queue_for(&state, OPERATOR_KEY).await;
    assert!(
        seen_by_operator.contains(&debt_a) && seen_by_operator.contains(&debt_b),
        "the operator's own key must see both"
    );
}

/// An ISV cannot close another ISV's debt.
#[tokio::test]
#[serial]
async fn an_isv_cannot_refund_another_isvs_debt() {
    let tenant_a = format!("isva{}", Uuid::new_v4().simple());
    let tenant_b = format!("isvb{}", Uuid::new_v4().simple());
    let state = state_with_two_isvs(&tenant_a, &tenant_b).await;
    let pool = state.db.as_ref().clone();
    let debt_a = a_debt_for(&pool, &tenant_a).await;
    let debt_b = a_debt_for(&pool, &tenant_b).await;

    assert_eq!(
        record_refund_as(&state, ISV_B_KEY, debt_a, "re_not_mine").await,
        400,
        "another tenant's debt must be as unreachable as one that does not exist"
    );
    assert!(
        queue_for(&state, ISV_A_KEY).await.contains(&debt_a),
        "the debt must still be owed"
    );

    assert_eq!(
        record_refund_as(&state, ISV_A_KEY, debt_a, "re_mine").await,
        200,
        "an ISV must be able to close its own debt"
    );
    assert!(!queue_for(&state, ISV_A_KEY).await.contains(&debt_a));

    // And the operator can close either.
    assert_eq!(
        record_refund_as(&state, OPERATOR_KEY, debt_b, "re_operator").await,
        200
    );
    assert!(!queue_for(&state, OPERATOR_KEY).await.contains(&debt_b));
}

// ── A payment nothing here explains ─────────────────────────────────────

async fn incidents(pool: &sqlx::PgPool) -> Vec<(String, Option<String>, Option<Uuid>)> {
    sqlx::query_as::<_, (String, Option<String>, Option<Uuid>)>(
        "SELECT event_id, session_reference, attempted_intent_id FROM payment_incidents \
          WHERE resolved_at IS NULL",
    )
    .fetch_all(pool)
    .await
    .expect("incidents")
}

/// A payment aimed at somebody else's checkout leaves that checkout alone.
///
/// The candidate row is still an open purchase waiting for its own money.
/// Writing this payment's failure onto it settles a sale that never happened,
/// and the customer who does pay for it then finds it already closed.
#[tokio::test]
#[serial]
async fn a_mismatched_payment_never_touches_the_intent_it_aimed_at() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let paid = session("cross_provider_untouched");
    let (intent, product, _plan) = opened_intent(&pool, "paddle", &paid, "acme").await;

    let payload = paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()}));
    let event_id = payload["id"].as_str().expect("event id").to_string();
    let (status, body) = deliver(&state, &payload).await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(licenses_for(&pool, product).await, 0);
    match checkout_intent_state_by_id(&pool, intent)
        .await
        .expect("state")
    {
        CheckoutIntentState::Open(_) => {}
        other => panic!("another provider's payment must leave this intent open: {other:?}"),
    }

    // And the payment itself is written down, against the provider that sent it.
    let recorded = incidents(&pool).await;
    let mine = recorded
        .iter()
        .find(|(e, _, _)| *e == event_id)
        .expect("the payment must be recorded for an operator");
    assert_eq!(
        mine.2,
        Some(intent),
        "what it aimed at is kept, for the record"
    );
}

/// An unexplained payment reaches the operator's list.
#[tokio::test]
#[serial]
async fn an_unknown_payment_reaches_the_operator() {
    let state = test_state_with(|cfg| {
        cfg.api_keys.keys.push(OPERATOR_KEY.to_string());
        cfg.api_keys.admin_keys.push(OPERATOR_KEY.to_string());
    })
    .await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    let payload = paid_session(
        &session("nobody_knows"),
        json!({"sawabona_intent_id": Uuid::new_v4().to_string()}),
    );
    let event_id = payload["id"].as_str().expect("event id").to_string();
    let (status, _) = deliver(&state, &payload).await;
    assert_eq!(status, 200);

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::get()
        .uri("/api/v1/admin/refund-queue?limit=200")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .to_request();
    let body: serde_json::Value = test::call_and_read_body_json(&app, req).await;
    let listed = body["unexplained_payments"].as_array().expect("section");
    assert!(
        listed.iter().any(|i| i["event_id"] == event_id.as_str()),
        "a payment nothing explains must be on the list a person reads: {body}"
    );
}

/// A payment is never acknowledged unless it was written down.
///
/// `200` tells the provider there is nothing left to send. Saying it while the
/// record failed leaves the money in the provider's dashboard and nowhere else.
#[tokio::test]
#[serial]
async fn a_payment_that_cannot_be_recorded_is_not_acknowledged() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    // Take the record away from under it.
    sqlx::query("ALTER TABLE payment_incidents RENAME TO payment_incidents_hidden")
        .execute(&pool)
        .await
        .expect("hide");

    let (status, _) = deliver(
        &state,
        &paid_session(
            &session("unwritable"),
            json!({"sawabona_intent_id": Uuid::new_v4().to_string()}),
        ),
    )
    .await;

    sqlx::query("ALTER TABLE payment_incidents_hidden RENAME TO payment_incidents")
        .execute(&pool)
        .await
        .expect("restore");

    assert_eq!(
        status, 503,
        "an unrecorded payment must be left for the provider to send again"
    );
}

/// A reference that is present and unreadable is not a renewal.
///
/// The catalogue path prices from the catalogue as it stands now. A payment
/// whose checkout reference was mangled belongs to a checkout — we just cannot
/// say which — so sending it there sells something at a price nobody agreed.
#[tokio::test]
#[serial]
async fn a_malformed_reference_is_not_priced_from_the_catalogue() {
    use sawabona_core::db::repositories::insert_provider_price_mapping;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let (product, plan) = seed_product_and_plan(&pool).await;

    // A mapping that WOULD resolve, so the test fails if the payment falls
    // through to the catalogue instead of being refused.
    let price_id = format!("price_{}", Uuid::new_v4().simple());
    insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        product,
        product,
        plan,
        &price_id,
        Some("month"),
        false,
        None,
        Some(4900),
        Some("EUR"),
    )
    .await
    .expect("mapping");

    let event_id = format!("evt_{}", Uuid::new_v4());
    let payload = json!({
        "id": event_id,
        "object": "event",
        "type": "invoice.payment_succeeded",
        "data": {"object": {
            "id": format!("in_{}", Uuid::new_v4().simple()),
            "object": "invoice",
            "customer": "cus_malformed_ref",
            "metadata": {"sawabona_intent_id": "not-a-uuid"},
            "lines": {"data": [{"price": {"id": price_id}}]},
        }},
    });

    let (status, body) = deliver(&state, &payload).await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        0,
        "a mangled reference must not be sold from today's catalogue"
    );
    assert!(
        incidents(&pool)
            .await
            .iter()
            .any(|(e, _, _)| *e == event_id),
        "the payment must be recorded for investigation"
    );
}

/// A checkout that says nothing about what it sold is a debt, not a retry.
#[tokio::test]
#[serial]
async fn an_intent_naming_no_product_becomes_one_debt() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let paid = session("empty_members");
    let (intent, _product, _plan) = opened_intent(&pool, "stripe", &paid, "acme").await;
    sqlx::query("UPDATE checkout_intents SET members = '[]'::jsonb WHERE id = $1")
        .bind(intent)
        .execute(&pool)
        .await
        .expect("empty it");

    let payload = paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()}));
    let (status, body) = deliver(&state, &payload).await;
    assert_eq!(status, 200, "{body}");
    match checkout_intent_state_by_id(&pool, intent)
        .await
        .expect("state")
    {
        CheckoutIntentState::PaidUnfulfilled(_) => {}
        other => panic!("the money arrived and nothing can be delivered: {other:?}"),
    }

    // Redelivered, it stays one debt.
    let (again, _) = deliver(&state, &payload).await;
    assert_eq!(again, 200);
    let owed = paid_unfulfilled_page(&pool, 200, 0, None)
        .await
        .expect("queue");
    assert_eq!(
        owed.iter().filter(|i| i.id == intent).count(),
        1,
        "one payment owes one refund, however many times it is redelivered"
    );
}

/// A stored purchase whose contents cannot be parsed is the same answer.
#[tokio::test]
#[serial]
async fn an_intent_with_an_unreadable_purchase_becomes_a_debt() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let paid = session("garbled_members");
    let (intent, product, _plan) = opened_intent(&pool, "stripe", &paid, "acme").await;
    sqlx::query(
        "UPDATE checkout_intents SET members = '[{\"product_id\": \"nonsense\"}]'::jsonb \
          WHERE id = $1",
    )
    .bind(intent)
    .execute(&pool)
    .await
    .expect("garble it");

    let (status, body) = deliver(
        &state,
        &paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()})),
    )
    .await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(licenses_for(&pool, product).await, 0);
    match checkout_intent_state_by_id(&pool, intent)
        .await
        .expect("state")
    {
        CheckoutIntentState::PaidUnfulfilled(_) => {}
        other => panic!("an unreadable purchase must become a debt: {other:?}"),
    }
}

/// A plan that belongs to another product cannot be delivered, ever.
#[tokio::test]
#[serial]
async fn a_plan_that_belongs_elsewhere_becomes_a_debt_not_a_retry() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let (product_a, _plan_a) = seed_product_and_plan(&pool).await;
    let (_product_b, plan_b) = seed_product_and_plan(&pool).await;

    // A checkout naming product A and a plan belonging to product B.
    let paid = session("crossed_plan");
    let intent = create_checkout_intent(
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
        &[(product_a, plan_b)],
        48,
    )
    .await
    .expect("intent");
    attach_provider_session(&pool, intent, &paid)
        .await
        .expect("attach");

    let (status, body) = deliver(
        &state,
        &paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()})),
    )
    .await;

    assert_eq!(
        status, 200,
        "no retry can fix a plan that belongs to another product: {body}"
    );
    assert_eq!(licenses_for(&pool, product_a).await, 0);
    match checkout_intent_state_by_id(&pool, intent)
        .await
        .expect("state")
    {
        CheckoutIntentState::PaidUnfulfilled(_) => {}
        other => panic!("the customer paid; somebody owes them: {other:?}"),
    }
}

// ── One payment, one record ─────────────────────────────────────────────

/// A matched failure is written once, on the intent that owes it.
///
/// An incident beside it would put the same payment on the operator's list
/// twice, and the second copy names no tenant and no amount.
#[tokio::test]
#[serial]
async fn a_matched_failure_is_recorded_once() {
    let state = test_state_with(|cfg| {
        cfg.api_keys.keys.push(OPERATOR_KEY.to_string());
        cfg.api_keys.admin_keys.push(OPERATOR_KEY.to_string());
    })
    .await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let paid = session("recorded_once");
    let (intent, product, plan) = seed_intent_never_payable(&pool, &paid).await;

    let payload = paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()}));
    let event_id = payload["id"].as_str().expect("event id").to_string();
    let (status, body) = deliver(&state, &payload).await;
    assert_eq!(status, 200, "{body}");
    let _ = (product, plan);

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::get()
        .uri("/api/v1/admin/refund-queue?limit=200")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .to_request();
    let listed: serde_json::Value = test::call_and_read_body_json(&app, req).await;

    let debts = listed["items"].as_array().expect("items");
    assert_eq!(
        debts
            .iter()
            .filter(|i| i["intent_id"] == intent.to_string().as_str())
            .count(),
        1,
        "one payment owes one refund: {listed}"
    );
    assert!(
        !listed["unexplained_payments"]
            .as_array()
            .expect("section")
            .iter()
            .any(|i| i["event_id"] == event_id.as_str()),
        "a payment we can explain must not also be filed as unexplained"
    );
}

/// A recorded intent whose session was never attached.
async fn seed_intent_never_payable(pool: &sqlx::PgPool, session_id: &str) -> (Uuid, Uuid, Uuid) {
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
        48,
    )
    .await
    .expect("intent");
    // Bound to the session, but never made payable: the payment matches it and
    // still cannot be delivered.
    sqlx::query("UPDATE checkout_intents SET session_id = $2 WHERE id = $1")
        .bind(id)
        .bind(session_id)
        .execute(pool)
        .await
        .expect("bind");
    (id, product, plan)
}

/// A second event for a delivered purchase never becomes a debt.
///
/// A checkout is paid and the invoice follows. Both name the same checkout, and
/// the second must not turn a delivered sale into money owed back.
#[tokio::test]
#[serial]
async fn a_follow_up_event_for_a_delivered_purchase_owes_nothing() {
    let state = test_state_with(|cfg| {
        cfg.api_keys.keys.push(OPERATOR_KEY.to_string());
        cfg.api_keys.admin_keys.push(OPERATOR_KEY.to_string());
    })
    .await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let paid = session("then_the_invoice");
    let (intent, product, _plan) = opened_intent(&pool, "stripe", &paid, "acme").await;

    let (first, _) = deliver(
        &state,
        &paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()})),
    )
    .await;
    assert_eq!(first, 200);
    assert_eq!(licenses_for(&pool, product).await, 1);

    // A DIFFERENT event, same checkout: `paid_session` mints a new event id.
    let (second, body) = deliver(
        &state,
        &paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()})),
    )
    .await;
    assert_eq!(second, 200, "{body}");
    assert_eq!(
        body["duplicate"], true,
        "the purchase is already delivered: {body}"
    );

    match checkout_intent_state_by_id(&pool, intent)
        .await
        .expect("state")
    {
        CheckoutIntentState::Fulfilled(_) => {}
        other => panic!("a delivered purchase must stay delivered: {other:?}"),
    }
    assert_eq!(
        licenses_for(&pool, product).await,
        1,
        "and one licence, not two"
    );

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::get()
        .uri("/api/v1/admin/refund-queue?limit=200")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .to_request();
    let listed: serde_json::Value = test::call_and_read_body_json(&app, req).await;
    assert!(
        listed["unexplained_payments"]
            .as_array()
            .expect("section")
            .is_empty()
            || !listed["unexplained_payments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["attempted_intent_id"] == intent.to_string().as_str()),
        "a delivered purchase must not be filed as an unexplained payment: {listed}"
    );
}

/// A state the engine cannot leave is not acknowledged.
#[tokio::test]
#[serial]
async fn a_debt_that_cannot_be_written_is_not_acknowledged() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let paid = session("unknown_state");
    let (intent, _product, _plan) = opened_intent(&pool, "stripe", &paid, "acme").await;
    // Expired, so the payment is matched and refused; and in a status nothing
    // knows how to settle.
    sqlx::query(
        "UPDATE checkout_intents \
            SET status = 'something_nobody_wrote', expires_at = NOW() - INTERVAL '1 hour' \
          WHERE id = $1",
    )
    .bind(intent)
    .execute(&pool)
    .await
    .expect("corrupt it");

    let (status, _) = deliver(
        &state,
        &paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()})),
    )
    .await;

    assert_eq!(
        status, 503,
        "an outcome the engine cannot record must be left for the provider to resend"
    );
}

/// A payment another worker is holding is not answered for.
///
/// The first worker has committed nothing. Telling the provider `200` here is a
/// promise about work that may be about to roll back — and the provider never
/// sends it again.
#[tokio::test]
#[serial]
async fn a_payment_held_by_another_worker_is_not_acknowledged() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let paid = session("held_elsewhere");
    let (intent, product, _plan) = opened_intent(&pool, "stripe", &paid, "acme").await;
    let payload = paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()}));
    let event_id = payload["id"].as_str().expect("event id").to_string();

    // Another worker claimed it a moment ago and is still working.
    sqlx::query(
        "INSERT INTO webhook_event_logs \
           (id, provider, event_id, event_type, payload, status, processed, attempts, \
            claimed_at, created_at) \
         VALUES ($1, 'Stripe', $2, 'checkout.session.completed', '{}'::jsonb, \
                 'processing', false, 0, NOW(), NOW())",
    )
    .bind(Uuid::new_v4())
    .bind(&event_id)
    .execute(&pool)
    .await
    .expect("somebody else's claim");

    let (status, _) = deliver(&state, &payload).await;
    assert_eq!(
        status, 503,
        "nothing is decided yet; the provider must be able to send it again"
    );
    assert_eq!(
        licenses_for(&pool, product).await,
        0,
        "and this request must not have delivered it either"
    );
}

/// One payment described twice is one debt, with both events attached.
///
/// A provider announces a payment more than once — the checkout completing, then
/// the invoice for it. Keyed on the event, each becomes its own refund
/// obligation, and an operator either pays the same money back twice or spends
/// the morning working out that they are the same.
#[tokio::test]
#[serial]
async fn one_payment_described_twice_is_one_debt() {
    let state = test_state_with(|cfg| {
        cfg.api_keys.keys.push(OPERATOR_KEY.to_string());
        cfg.api_keys.admin_keys.push(OPERATOR_KEY.to_string());
    })
    .await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    // One payment, two events, both quoting a checkout nothing knows.
    let payment = format!("pi_{}", Uuid::new_v4().simple());
    let unknown = Uuid::new_v4().to_string();
    let checkout = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": session("described_twice"),
            "object": "checkout.session",
            "payment_intent": payment,
            "metadata": {"sawabona_intent_id": unknown},
        }},
    });
    let invoice = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "invoice.payment_succeeded",
        "data": {"object": {
            "id": format!("in_{}", Uuid::new_v4().simple()),
            "object": "invoice",
            "payment_intent": payment,
            "metadata": {"sawabona_intent_id": unknown},
        }},
    });
    let first_event = checkout["id"].as_str().expect("id").to_string();
    let second_event = invoice["id"].as_str().expect("id").to_string();

    assert_eq!(deliver(&state, &checkout).await.0, 200);
    assert_eq!(deliver(&state, &invoice).await.0, 200);

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::get()
        .uri("/api/v1/admin/refund-queue?limit=200")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .to_request();
    let body: serde_json::Value = test::call_and_read_body_json(&app, req).await;
    let listed: Vec<_> = body["unexplained_payments"]
        .as_array()
        .expect("section")
        .iter()
        .filter(|i| i["payment_key"] == payment.as_str())
        .collect();

    assert_eq!(listed.len(), 1, "one payment is one refund obligation");
    let events: Vec<&str> = listed[0]["event_ids"]
        .as_array()
        .expect("events")
        .iter()
        .filter_map(|e| e.as_str())
        .collect();
    assert!(
        events.contains(&first_event.as_str()) && events.contains(&second_event.as_str()),
        "both events must be attached to it: {:?}",
        events
    );
    assert_eq!(
        listed[0]["needs_manual_verification"], false,
        "the provider named the payment, so this one was matched, not guessed"
    );
}

/// A payment the provider does not name is never merged with another.
///
/// Deciding two of them are "probably the same" would silently stop owing a
/// real second payment. They stay separate and say they need a person.
#[tokio::test]
#[serial]
async fn payments_with_no_identifier_are_never_merged() {
    let state = test_state_with(|cfg| {
        cfg.api_keys.keys.push(OPERATOR_KEY.to_string());
        cfg.api_keys.admin_keys.push(OPERATOR_KEY.to_string());
    })
    .await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    // No `payment_intent` anywhere: two payments, indistinguishable to us.
    let unknown = Uuid::new_v4().to_string();
    let mut ids = vec![];
    for _ in 0..2 {
        let payload = paid_session(
            &session("nameless"),
            json!({"sawabona_intent_id": unknown.clone()}),
        );
        ids.push(payload["id"].as_str().expect("id").to_string());
        assert_eq!(deliver(&state, &payload).await.0, 200);
    }

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::get()
        .uri("/api/v1/admin/refund-queue?limit=200")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .to_request();
    let body: serde_json::Value = test::call_and_read_body_json(&app, req).await;
    let mine: Vec<_> = body["unexplained_payments"]
        .as_array()
        .expect("section")
        .iter()
        .filter(|i| ids.iter().any(|e| i["event_id"] == e.as_str()))
        .collect();

    assert_eq!(mine.len(), 2, "two payments nobody can match stay two");
    assert!(
        mine.iter().all(|i| i["needs_manual_verification"] == true),
        "and each says a person has to check it: {mine:?}"
    );
}

// ── Two ISVs, two payment accounts ──────────────────────────────────────

/// Give one ISV its own Stripe credentials, signed with the same test secret.
async fn configure_stripe_for(pool: &sqlx::PgPool, tenant: &str) {
    use sawabona_core::crypto::encryption::{encode_encrypted_secret, encrypt_at_rest};
    let seal = |plain: &str| {
        encode_encrypted_secret(&encrypt_at_rest(plain.as_bytes(), None).expect("encrypt"))
            .expect("encode")
    };
    sawabona_core::db::repositories::upsert_tenant_stripe_config(
        pool,
        tenant,
        true,
        &seal("sk_test_not_a_real_key"),
        Some(&seal(WEBHOOK_SECRET)),
    )
    .await
    .expect("tenant stripe config");
}

/// POST to one ISV's own webhook URL.
async fn deliver_to_tenant(
    state: &AppState,
    tenant: &str,
    payload: &serde_json::Value,
) -> (u16, serde_json::Value) {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let body = serde_json::to_vec(payload).expect("payload");
    let (sig, _) = signature(&body);
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/webhooks/stripe/t/{tenant}"))
        .insert_header(("Stripe-Signature", sig))
        .insert_header(("content-type", "application/json"))
        .set_payload(body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    (status, body)
}

/// The same identifiers from two ISVs are two payments, not one.
///
/// An event id and a payment reference are unique WITHIN a provider account.
/// Two ISVs collecting on their own accounts can hand out the same ones, and
/// scoped globally the second one's payment is filed as a duplicate of the
/// first's — money taken, nothing delivered, nothing owed.
#[tokio::test]
#[serial]
async fn two_isv_accounts_owe_separately_for_the_same_identifiers() {
    let state = test_state_with(|cfg| {
        cfg.api_keys.keys.push(OPERATOR_KEY.to_string());
        cfg.api_keys.admin_keys.push(OPERATOR_KEY.to_string());
    })
    .await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    let two = format!("isvtwo{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    configure_stripe_for(&pool, &two).await;

    // Identical in every provider-local way, and quoting a checkout neither
    // account has — so both end up as obligations.
    let event_id = format!("evt_{}", Uuid::new_v4());
    let payment = format!("pi_{}", Uuid::new_v4().simple());
    let payload = json!({
        "id": event_id,
        "object": "event",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": session("shared_by_two"),
            "object": "checkout.session",
            "payment_intent": payment,
            "metadata": {"sawabona_intent_id": Uuid::new_v4().to_string()},
        }},
    });

    let (first, a) = deliver_to_tenant(&state, &one, &payload).await;
    let (second, b) = deliver_to_tenant(&state, &two, &payload).await;
    assert_eq!(first, 200, "{a}");
    assert_eq!(
        second, 200,
        "the second ISV's payment must be processed, not dismissed: {b}"
    );

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::get()
        .uri("/api/v1/admin/refund-queue?limit=200")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .to_request();
    let listed: serde_json::Value = test::call_and_read_body_json(&app, req).await;
    let owed: Vec<_> = listed["unexplained_payments"]
        .as_array()
        .expect("section")
        .iter()
        .filter(|i| i["payment_key"] == payment.as_str())
        .collect();

    assert_eq!(
        owed.len(),
        2,
        "two accounts, two payments, two debts: {owed:?}"
    );
    let accounts: Vec<&str> = owed
        .iter()
        .filter_map(|i| i["provider_account"].as_str())
        .collect();
    assert!(
        accounts.contains(&one.as_str()) && accounts.contains(&two.as_str()),
        "and each names the account it came from: {accounts:?}"
    );
}

/// A webhook URL that owns no payment account is refused.
///
/// Reading configuration falls back to the engine owner's row when a tenant has
/// none. On the way OUT that is right — an ISV who supplied nothing sells
/// through us. On the way IN it means one genuine owner-signed event, replayed
/// at `/t/<anything>`, verifies under any account name a caller invents; and
/// each invented name reads as a new account, so each replay mints again.
#[tokio::test]
#[serial]
async fn an_unconfigured_tenant_url_cannot_borrow_the_owners_credentials() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let paid = session("borrowed");
    let (intent, product, _plan) = opened_intent(&pool, "stripe", &paid, "acme").await;
    let payload = paid_session(&paid, json!({"sawabona_intent_id": intent.to_string()}));

    let events_before = webhook_rows(&pool).await;

    // The same signed event, at a tenant URL nobody configured.
    let (status, _) = deliver_to_tenant(&state, "not-an-isv", &payload).await;
    assert_eq!(
        status, 404,
        "an address with no payment account behind it must not accept payments"
    );
    assert_eq!(licenses_for(&pool, product).await, 0, "and mint nothing");
    assert_eq!(
        webhook_rows(&pool).await,
        events_before,
        "nor write a webhook row under an account somebody invented"
    );
    assert!(
        incidents(&pool).await.is_empty()
            || !incidents(&pool)
                .await
                .iter()
                .any(|(_, _, i)| *i == Some(intent)),
        "nor an incident"
    );

    // The same event on the shared URL is accepted, because that account exists.
    let (shared, body) = deliver(&state, &payload).await;
    assert_eq!(shared, 200, "{body}");
    assert_eq!(licenses_for(&pool, product).await, 1);
}

async fn webhook_rows(pool: &sqlx::PgPool) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM webhook_event_logs")
        .fetch_one(pool)
        .await
        .expect("count")
}

/// Two accounts using the same session reference each answer only their own.
#[tokio::test]
#[serial]
async fn two_accounts_may_share_a_session_reference() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let one = format!("isvone{}", Uuid::new_v4().simple());
    let two = format!("isvtwo{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    configure_stripe_for(&pool, &two).await;

    // The same session reference, opened on each account.
    let shared_session = session("same_reference");
    let (product_one, plan_one) = seed_product_and_plan(&pool).await;
    let (product_two, plan_two) = seed_product_and_plan(&pool).await;
    let intent_one = open_intent_on(&pool, &one, &shared_session, product_one, plan_one).await;
    let intent_two = open_intent_on(&pool, &two, &shared_session, product_two, plan_two).await;

    // A payment on the first account, naming only the session.
    let payload = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": shared_session,
            "object": "checkout.session",
        }},
    });
    let (status, body) = deliver_to_tenant(&state, &one, &payload).await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, product_one).await,
        1,
        "the account that was paid delivers its own purchase"
    );
    assert_eq!(
        licenses_for(&pool, product_two).await,
        0,
        "and never the other account's"
    );
    match checkout_intent_state_by_id(&pool, intent_two)
        .await
        .expect("state")
    {
        CheckoutIntentState::Open(_) => {}
        other => panic!("the other account's checkout must be untouched: {other:?}"),
    }
    match checkout_intent_state_by_id(&pool, intent_one)
        .await
        .expect("state")
    {
        CheckoutIntentState::Fulfilled(_) => {}
        other => panic!("its own must be settled: {other:?}"),
    }
}

/// An intent opened on a named payment account, bound to a session.
async fn open_intent_on(
    pool: &sqlx::PgPool,
    account: &str,
    session_id: &str,
    product: Uuid,
    plan: Uuid,
) -> Uuid {
    let id = create_checkout_intent(
        pool,
        "stripe",
        account,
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
    attach_provider_session(pool, id, session_id)
        .await
        .expect("attach");
    id
}

/// Two accounts, the same subscription reference: each affects only its own.
///
/// A subscription reference belongs to one payment account. Matching on it
/// alone, one ISV's cancellation reaches another ISV's customer and cuts off
/// software somebody is still paying for.
#[tokio::test]
#[serial]
async fn a_cancellation_reaches_only_its_own_account() {
    use sawabona_core::db::repositories::{licenses_for_subscription, record_license_subscription};

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    let two = format!("isvtwo{}", Uuid::new_v4().simple());
    let shared_ref = format!("sub_{}", Uuid::new_v4().simple());

    let mine = seed_license_for(&pool, &one).await;
    let theirs = seed_license_for(&pool, &two).await;
    record_license_subscription(&pool, mine, "Stripe", &one, &shared_ref)
        .await
        .expect("mine");
    record_license_subscription(&pool, theirs, "Stripe", &two, &shared_ref)
        .await
        .expect("theirs");

    let reached = licenses_for_subscription(&pool, "Stripe", &one, &shared_ref)
        .await
        .expect("read");
    let ids: Vec<Uuid> = reached.iter().map(|l| l.license_id).collect();
    assert!(ids.contains(&mine), "its own licence must be reached");
    assert!(
        !ids.contains(&theirs),
        "another account's customer must never be cut off by this one"
    );

    // A row from before accounts were recorded is reachable by NEITHER.
    //
    // It used to be reachable by both, so an old cancellation still cut
    // something off. Read the other way, that is an ISV suspending another
    // ISV's customer by quoting a subscription reference they chose — and
    // `@legacy` marks rows whose account nobody has established, which is
    // exactly the case that must not authorise anything. The migration derives
    // a real account for these where the product's owner settles it and
    // quarantines the rest for an operator.
    let old = seed_license_for(&pool, &one).await;
    record_license_subscription(&pool, old, "Stripe", "@legacy", &shared_ref)
        .await
        .expect("legacy");
    for asking in [&one, &two] {
        let reached = licenses_for_subscription(&pool, "Stripe", asking, &shared_ref)
            .await
            .expect("read");
        assert!(
            !reached.iter().any(|l| l.license_id == old),
            "an unattributed subscription must not be actionable by {asking}"
        );
    }
}

/// A licence to hang a subscription on.
async fn seed_license_for(pool: &sqlx::PgPool, tenant: &str) -> Uuid {
    use sawabona_core::db::repositories::LicenseRepository;
    let (product, plan) = seed_product_and_plan(pool).await;
    let license = sawabona_core::models::License::with_tenant(
        tenant.to_string(),
        &format!("saw_{}", Uuid::new_v4().simple()),
        product,
        plan,
        5,
        30,
    );
    LicenseRepository::create(pool, &license)
        .await
        .expect("licence");
    license.id
}

// ── A licence's lifecycle stays inside the account that funded it ───────────
//
// The three acts that change a licence after it is sold — a renewal extending
// it, a subscription ending suspending it, a reversal revoking it — are all
// driven by a reference the PROVIDER issued: an invoice's subscription id, a
// payment id. Those are unique within one payment account and nowhere else, so
// two ISVs can and do hold the same string. Every test below gives them the
// same one deliberately and asserts the other ISV's customer is untouched.

/// A product, plan and current price, sold by one named account.
async fn seed_priced_product_for(pool: &sqlx::PgPool, account: &str) -> (Uuid, Uuid, String) {
    let (product, plan) = seed_product_and_plan(pool).await;
    let price_id = format!("price_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        // A standalone sale: the product is its own offer.
        pool,
        "stripe",
        account,
        product,
        product,
        plan,
        &price_id,
        Some("month"),
        false,
        None,
        Some(4900),
        Some("EUR"),
    )
    .await
    .expect("mapping");
    (product, plan, price_id)
}

/// A licence funded by `account`, already active, with a known expiry.
async fn seed_funded_license(
    pool: &sqlx::PgPool,
    account: &str,
    product: Uuid,
    plan: Uuid,
    expires_at: chrono::DateTime<chrono::Utc>,
) -> Uuid {
    let license = sawabona_core::models::License::with_tenant(
        format!("buyer{}", Uuid::new_v4().simple()),
        &format!("saw_{}", Uuid::new_v4().simple()),
        product,
        plan,
        5,
        30,
    );
    LicenseRepository::create(pool, &license)
        .await
        .expect("licence");
    sqlx::query("UPDATE licenses SET expires_at = $2, status = 'active' WHERE id = $1")
        .bind(license.id)
        .bind(expires_at)
        .execute(pool)
        .await
        .expect("expiry");
    let _ = account;
    license.id
}

async fn license_status(pool: &sqlx::PgPool, id: Uuid) -> String {
    sqlx::query_scalar::<_, String>("SELECT status FROM licenses WHERE id = $1")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("status")
}

async fn license_expiry(pool: &sqlx::PgPool, id: Uuid) -> chrono::DateTime<chrono::Utc> {
    sqlx::query_scalar::<_, chrono::DateTime<chrono::Utc>>(
        "SELECT expires_at FROM licenses WHERE id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("expiry")
}

/// Two accounts, one subscription reference: the renewal extends only the payer's.
///
/// The lookup takes (provider, account, reference). Handed the account where the
/// provider goes and the provider where the account goes, it matches neither
/// argument and returns nothing — so the renewal branch is skipped, the invoice
/// falls through to the licence-CREATING path, and a customer who renewed is
/// sold a second licence while the one they hold still expires on schedule.
#[tokio::test]
#[serial]
async fn a_renewal_extends_only_the_account_that_was_paid() {
    use sawabona_core::db::repositories::record_license_subscription;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    let two = format!("isvtwo{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    configure_stripe_for(&pool, &two).await;

    let shared_sub = format!("sub_{}", Uuid::new_v4().simple());
    let expiry = chrono::Utc::now() + chrono::Duration::days(3);

    let (product_one, plan_one, price_one) = seed_priced_product_for(&pool, &one).await;
    let (product_two, plan_two, _price_two) = seed_priced_product_for(&pool, &two).await;
    let mine = seed_funded_license(&pool, &one, product_one, plan_one, expiry).await;
    let theirs = seed_funded_license(&pool, &two, product_two, plan_two, expiry).await;
    record_license_subscription(&pool, mine, "Stripe", &one, &shared_sub)
        .await
        .expect("mine");
    record_license_subscription(&pool, theirs, "Stripe", &two, &shared_sub)
        .await
        .expect("theirs");

    let paid_through = chrono::Utc::now() + chrono::Duration::days(33);
    let invoice = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "invoice.payment_succeeded",
        "data": {"object": {
            "id": format!("in_{}", Uuid::new_v4().simple()),
            "object": "invoice",
            "payment_intent": format!("pi_{}", Uuid::new_v4().simple()),
            "subscription": shared_sub,
            "lines": {"data": [{
                "price": {"id": price_one},
                "period": {"end": paid_through.timestamp()},
            }]},
        }},
    });

    let (status, body) = deliver_to_tenant(&state, &one, &invoice).await;
    assert_eq!(status, 200, "{body}");

    assert!(
        license_expiry(&pool, mine).await > expiry,
        "the renewing account's licence must be extended"
    );
    assert_eq!(
        license_expiry(&pool, theirs).await.timestamp(),
        expiry.timestamp(),
        "the other account's customer was never paid for and must not move"
    );
    assert_eq!(
        licenses_for(&pool, product_one).await,
        1,
        "a renewal extends the licence; it must not mint a second one"
    );
    assert_eq!(
        licenses_for(&pool, product_two).await,
        1,
        "and must mint nothing in the other account either"
    );
}

/// Two accounts, one subscription reference: the ending suspends only the payer's.
#[tokio::test]
#[serial]
async fn a_subscription_end_suspends_only_its_own_account() {
    use sawabona_core::db::repositories::record_license_subscription;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    let two = format!("isvtwo{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    configure_stripe_for(&pool, &two).await;

    let shared_sub = format!("sub_{}", Uuid::new_v4().simple());
    let expiry = chrono::Utc::now() + chrono::Duration::days(30);
    let (product_one, plan_one, _p1) = seed_priced_product_for(&pool, &one).await;
    let (product_two, plan_two, _p2) = seed_priced_product_for(&pool, &two).await;
    let mine = seed_funded_license(&pool, &one, product_one, plan_one, expiry).await;
    let theirs = seed_funded_license(&pool, &two, product_two, plan_two, expiry).await;
    record_license_subscription(&pool, mine, "Stripe", &one, &shared_sub)
        .await
        .expect("mine");
    record_license_subscription(&pool, theirs, "Stripe", &two, &shared_sub)
        .await
        .expect("theirs");

    let ended = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "customer.subscription.deleted",
        "data": {"object": {
            "id": shared_sub,
            "object": "subscription",
            "status": "canceled",
        }},
    });

    let (status, body) = deliver_to_tenant(&state, &one, &ended).await;
    assert_eq!(status, 200, "{body}");

    assert_eq!(
        license_status(&pool, mine).await,
        "suspended",
        "the cancelling account's own licence must be cut off"
    );
    assert_eq!(
        license_status(&pool, theirs).await,
        "active",
        "and the other ISV's customer, who is still paying, must keep working \
         software"
    );
}

/// Two accounts, one payment reference: the refund revokes only the payer's.
///
/// The size of the reversal is settled on the ISV's OWN credentials. Read back
/// on the engine owner's, Stripe answers "no such payment" for every ISV
/// refund, which sizes all of them as partial and leaves a fully refunded
/// licence valid — and spends our API key on their traffic.
#[tokio::test]
#[serial]
async fn a_full_refund_revokes_only_the_account_that_was_paid() {
    use base64::Engine as _;
    use sawabona_core::db::repositories::record_license_purchase;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let one = format!("isvone{}", Uuid::new_v4().simple());
    let two = format!("isvtwo{}", Uuid::new_v4().simple());
    let payment = format!("pi_{}", Uuid::new_v4().simple());

    // The ISV's own key, distinct from the owner's, so the request the engine
    // makes says out loud whose credentials it used.
    let isv_key = format!("sk_test_isv_{}", Uuid::new_v4().simple());

    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/payment_intents/{payment}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": payment,
            "object": "payment_intent",
            "latest_charge": {"id": "ch_x", "object": "charge", "amount": 4900,
                              "currency": "eur"},
        })))
        .mount(&provider_api)
        .await;
    std::env::set_var("SAWABONA_PAYMENT__STRIPE__BASE_URL", provider_api.uri());

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe_key_for(&pool, &one, &isv_key).await;
    configure_stripe_for(&pool, &two).await;

    let expiry = chrono::Utc::now() + chrono::Duration::days(30);
    let (product_one, plan_one, _p1) = seed_priced_product_for(&pool, &one).await;
    let (product_two, plan_two, _p2) = seed_priced_product_for(&pool, &two).await;
    let mine = seed_funded_license(&pool, &one, product_one, plan_one, expiry).await;
    let theirs = seed_funded_license(&pool, &two, product_two, plan_two, expiry).await;
    record_license_purchase(&pool, mine, "Stripe", &one, &payment)
        .await
        .expect("mine");
    record_license_purchase(&pool, theirs, "Stripe", &two, &payment)
        .await
        .expect("theirs");

    // `amount_refunded` and NO `amount`, so the payload cannot size the
    // reversal on its own and the engine has to ask the provider — which is the
    // path that used to ask the wrong account.
    let refunded = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "charge.refunded",
        "data": {"object": {
            "id": format!("ch_{}", Uuid::new_v4().simple()),
            "object": "charge",
            "payment_intent": payment,
            "amount_refunded": 4900,
        }},
    });

    let (status, body) = deliver_to_tenant(&state, &one, &refunded).await;
    std::env::remove_var("SAWABONA_PAYMENT__STRIPE__BASE_URL");
    assert_eq!(status, 200, "{body}");

    let asked = provider_api.received_requests().await.expect("recorded");
    let receipt_call = asked
        .iter()
        .find(|r| r.url.path() == format!("/v1/payment_intents/{payment}"))
        .expect("the engine must read the payment back to size the reversal");
    let auth = receipt_call
        .headers
        .get("authorization")
        .expect("credentials")
        .to_str()
        .expect("ascii");
    let decoded = String::from_utf8(
        base64::engine::general_purpose::STANDARD
            .decode(auth.trim_start_matches("Basic "))
            .expect("base64"),
    )
    .expect("utf8");
    assert!(
        decoded.starts_with(&isv_key),
        "the payment must be read back on the ISV's own credentials, not the \
         engine owner's: {decoded}"
    );

    assert_eq!(
        license_status(&pool, mine).await,
        "revoked",
        "a full refund undoes the sale it paid for"
    );
    assert_eq!(
        license_status(&pool, theirs).await,
        "active",
        "and never another account's, which nobody refunded"
    );
}

/// Put a NAMED secret key where the engine reads one for `tenant`.
async fn configure_stripe_key_for(pool: &sqlx::PgPool, tenant: &str, api_key: &str) {
    use sawabona_core::crypto::encryption::{encode_encrypted_secret, encrypt_at_rest};
    let seal = |plain: &str| {
        encode_encrypted_secret(&encrypt_at_rest(plain.as_bytes(), None).expect("encrypt"))
            .expect("encode")
    };
    sawabona_core::db::repositories::upsert_tenant_stripe_config(
        pool,
        tenant,
        true,
        &seal(api_key),
        Some(&seal(WEBHOOK_SECRET)),
    )
    .await
    .expect("tenant stripe config");
}

// ── `@legacy` is a mark, never a permission ────────────────────────────────
//
// Rows written before payment accounts were recorded carried `@legacy`, and
// every read that authorised something accepted it from ANY account so old
// renewals and cancellations kept working. Read from the other side, that made
// each legacy row a wildcard an ISV could claim by naming its reference — and
// none of those references is secret or random. The tests below are that ISV:
// they reuse a legacy price id, session id, subscription reference and payment
// reference on purpose, and assert nothing is minted, extended, suspended or
// revoked.

/// A row of `table` forced back to the pre-accounts mark.
async fn mark_legacy(pool: &sqlx::PgPool, table: &str, column: &str, value: &str) {
    sqlx::query(&format!(
        "UPDATE {table} SET provider_account = '@legacy' WHERE {column} = $1"
    ))
    .bind(value)
    .execute(pool)
    .await
    .expect("mark legacy");
}

/// A legacy PRICE cannot be sold by an account that does not own it.
#[tokio::test]
#[serial]
async fn an_isv_cannot_mint_from_a_legacy_price_mapping() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let attacker = format!("isvbad{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &attacker).await;

    // Somebody else's product, on a mapping that predates payment accounts.
    let (product, _plan, price_id) = seed_priced_product_for(&pool, "@owner").await;
    mark_legacy(
        &pool,
        "stripe_product_mappings",
        "stripe_price_id",
        &price_id,
    )
    .await;

    let invoice = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "invoice.payment_succeeded",
        "data": {"object": {
            "id": format!("in_{}", Uuid::new_v4().simple()),
            "object": "invoice",
            "subscription": format!("sub_{}", Uuid::new_v4().simple()),
            "lines": {"data": [{"price": {"id": price_id}}]},
        }},
    });

    let (status, body) = deliver_to_tenant(&state, &attacker, &invoice).await;
    // 503 (the mapping resolves nothing, so the provider is asked to retry) or
    // 200 with the payment filed as a debt are both correct refusals. Minting
    // is the only wrong answer.
    assert!(status == 200 || status == 503, "{status}: {body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        0,
        "a legacy price must not sell somebody else's product to whoever quotes it"
    );
}

/// A legacy CHECKOUT cannot be claimed by an account that did not open it.
///
/// It used to be adopted on the strength of the provider plus the session id.
/// Neither is unique across accounts — the provider issues one session id per
/// account — so the pair proves nothing about whose checkout it is.
#[tokio::test]
#[serial]
async fn an_isv_cannot_adopt_a_legacy_checkout() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let attacker = format!("isvbad{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &attacker).await;

    let paid = session("legacy_claim");
    let (intent, product, _plan) = opened_intent(&pool, "stripe", &paid, "acme").await;
    sqlx::query("UPDATE checkout_intents SET provider_account = '@legacy' WHERE id = $1")
        .bind(intent)
        .execute(&pool)
        .await
        .expect("mark legacy");

    // Both doors: by session id, and by the intent id carried in metadata.
    let by_session = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "checkout.session.completed",
        "data": {"object": {"id": paid, "object": "checkout.session"}},
    });
    let (s1, b1) = deliver_to_tenant(&state, &attacker, &by_session).await;
    assert_eq!(s1, 200, "{b1}");
    assert_eq!(
        licenses_for(&pool, product).await,
        0,
        "naming a legacy checkout's session must not deliver it to the namer"
    );

    let by_id = paid_session(
        &session("legacy_claim_by_id"),
        json!({"sawabona_intent_id": intent.to_string()}),
    );
    let (s2, b2) = deliver_to_tenant(&state, &attacker, &by_id).await;
    assert_eq!(s2, 200, "{b2}");
    assert_eq!(
        licenses_for(&pool, product).await,
        0,
        "nor must quoting its id in metadata, which the payer controls"
    );

    match checkout_intent_state_by_id(&pool, intent)
        .await
        .expect("state")
    {
        CheckoutIntentState::Open(_) => {}
        other => panic!("the legacy checkout must be left untouched: {other:?}"),
    }
    let still_legacy: String =
        sqlx::query_scalar("SELECT provider_account FROM checkout_intents WHERE id = $1")
            .bind(intent)
            .fetch_one(&pool)
            .await
            .expect("account");
    assert_eq!(
        still_legacy, "@legacy",
        "and must not have been re-stamped with the claimant's account"
    );
}

/// A legacy SUBSCRIPTION cannot be cancelled by an account that does not fund it.
#[tokio::test]
#[serial]
async fn an_isv_cannot_suspend_a_legacy_subscription() {
    use sawabona_core::db::repositories::record_license_subscription;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let attacker = format!("isvbad{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &attacker).await;

    let shared_sub = format!("sub_{}", Uuid::new_v4().simple());
    let expiry = chrono::Utc::now() + chrono::Duration::days(30);
    let (product, plan, _price) = seed_priced_product_for(&pool, "@owner").await;
    let victim = seed_funded_license(&pool, "@owner", product, plan, expiry).await;
    record_license_subscription(&pool, victim, "Stripe", "@owner", &shared_sub)
        .await
        .expect("linkage");
    mark_legacy(
        &pool,
        "license_subscriptions",
        "subscription_ref",
        &shared_sub,
    )
    .await;

    let ended = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "customer.subscription.deleted",
        "data": {"object": {"id": shared_sub, "object": "subscription",
                            "status": "canceled"}},
    });
    let (status, body) = deliver_to_tenant(&state, &attacker, &ended).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        license_status(&pool, victim).await,
        "active",
        "quoting a legacy subscription reference must not cut off a customer \
         who is still paying somebody else"
    );

    // And the trimming path, which is a different handler on the same lookup.
    let scheduled = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "customer.subscription.updated",
        "data": {"object": {
            "id": shared_sub,
            "object": "subscription",
            "cancel_at_period_end": true,
            "current_period_end": (chrono::Utc::now() - chrono::Duration::days(1)).timestamp(),
        }},
    });
    let (s2, b2) = deliver_to_tenant(&state, &attacker, &scheduled).await;
    assert_eq!(s2, 200, "{b2}");
    assert!(
        license_expiry(&pool, victim).await.timestamp() == expiry.timestamp(),
        "nor may it pull their expiry back to yesterday"
    );
}

/// A legacy PAYMENT cannot be reversed by an account that did not take it.
#[tokio::test]
#[serial]
async fn an_isv_cannot_revoke_a_legacy_purchase() {
    use sawabona_core::db::repositories::record_license_purchase;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let attacker = format!("isvbad{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &attacker).await;

    let payment = format!("pi_{}", Uuid::new_v4().simple());
    let expiry = chrono::Utc::now() + chrono::Duration::days(30);
    let (product, plan, _price) = seed_priced_product_for(&pool, "@owner").await;
    let victim = seed_funded_license(&pool, "@owner", product, plan, expiry).await;
    record_license_purchase(&pool, victim, "Stripe", "@owner", &payment)
        .await
        .expect("linkage");
    mark_legacy(&pool, "license_purchases", "purchase_ref", &payment).await;

    // A chargeback: whole payment by definition, so nothing else stands between
    // the lookup and revocation.
    let disputed = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "charge.dispute.created",
        "data": {"object": {
            "id": format!("dp_{}", Uuid::new_v4().simple()),
            "object": "dispute",
            "payment_intent": payment,
            "amount": 4900,
        }},
    });
    let (status, body) = deliver_to_tenant(&state, &attacker, &disputed).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        license_status(&pool, victim).await,
        "active",
        "quoting a legacy payment reference must not revoke somebody else's \
         customer — revocation also tombstones the key, so it cannot be undone"
    );
}

// ── A price id belongs to an account, not to the engine ────────────────────
//
// Stripe generates its price ids, but a Flutterwave plan id and our own Mollie
// identifiers are chosen by hand, and `standard-monthly` is a name two sellers
// will both pick. Resolving one globally matched both their mapping rows, the
// engine could not say whose money it was, and it withdrew the price from BOTH
// of them: each ISV made the other's offer unsellable by choosing a name, and
// the message blamed a misconfiguration neither of them had.

/// A tenant, its own Stripe account, and a product it sells at `price_id`.
async fn seller_of(pool: &sqlx::PgPool, price_id: &str, amount_minor: i64) -> (String, Uuid, Uuid) {
    let tenant = format!("isv{}", Uuid::new_v4().simple());
    configure_stripe_for(pool, &tenant).await;
    let (product, plan) = seed_product_and_plan(pool).await;
    sqlx::query("UPDATE products SET tenant_id = $2 WHERE id = $1")
        .bind(product)
        .bind(&tenant)
        .execute(pool)
        .await
        .expect("ownership");
    sawabona_core::db::repositories::insert_provider_price_mapping(
        pool,
        "stripe",
        &tenant,
        product,
        product,
        plan,
        price_id,
        Some("month"),
        false,
        None,
        Some(amount_minor),
        Some("EUR"),
    )
    .await
    .expect("mapping");
    (tenant, product, plan)
}

async fn open_checkout(state: &AppState, seller: &str, price_id: &str) -> (u16, serde_json::Value) {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/checkout")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .set_json(json!({
            "provider": "stripe",
            "price_id": price_id,
            "seller": seller,
            "tenant": format!("buyer{}", Uuid::new_v4().simple()),
            "seats": 1,
            "one_off": false,
            "success_url": "https://example.test/ok",
            "cancel_url": "https://example.test/no",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    (status, body)
}

/// Two ISVs, the same provider-local price id, both able to sell.
#[tokio::test]
#[serial]
async fn two_sellers_may_share_a_price_id_and_both_keep_selling() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": format!("cs_{}", Uuid::new_v4().simple()),
            "url": "https://checkout.test/session",
        })))
        .mount(&provider_api)
        .await;
    std::env::set_var("SAWABONA_PAYMENT__STRIPE__BASE_URL", provider_api.uri());

    let state = test_state_with(|cfg| cfg.api_keys.keys.push(OPERATOR_KEY.to_string())).await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    // The collision, chosen the way a human chooses one.
    let shared_price = format!("standard-monthly-{}", Uuid::new_v4().simple());
    let (one, _product_one, _plan_one) = seller_of(&pool, &shared_price, 4900).await;
    let (two, _product_two, _plan_two) = seller_of(&pool, &shared_price, 9900).await;

    let (first, a) = open_checkout(&state, &one, &shared_price).await;
    let (second, b) = open_checkout(&state, &two, &shared_price).await;
    std::env::remove_var("SAWABONA_PAYMENT__STRIPE__BASE_URL");

    assert_eq!(
        first, 200,
        "the first seller's own price must open a checkout: {a}"
    );
    assert_eq!(
        second, 200,
        "and so must the second's — a price id is one account's, so sharing the \
         string is not a conflict: {b}"
    );

    // Each checkout is recorded against the account that will collect for it.
    let accounts: Vec<String> = sqlx::query_scalar(
        "SELECT provider_account FROM checkout_intents WHERE session_id IS NOT NULL \
           AND provider_account IN ($1, $2) ORDER BY provider_account",
    )
    .bind(&one)
    .bind(&two)
    .fetch_all(&pool)
    .await
    .expect("intents");
    assert!(
        accounts.contains(&one) && accounts.contains(&two),
        "each checkout must be stamped with its own seller's account: {accounts:?}"
    );
}

/// A caller may not move somebody else's price into their own shop.
///
/// `seller` decides which account is opened, so it must be checked against the
/// product's real owner rather than believed.
#[tokio::test]
#[serial]
async fn a_seller_cannot_open_a_checkout_for_another_sellers_price() {
    let state = test_state_with(|cfg| cfg.api_keys.keys.push(OPERATOR_KEY.to_string())).await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    let price = format!("price_{}", Uuid::new_v4().simple());
    let (owner_of_it, _p, _pl) = seller_of(&pool, &price, 4900).await;
    let outsider = format!("isv{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &outsider).await;

    let (status, body) = open_checkout(&state, &outsider, &price).await;
    assert_eq!(
        status, 400,
        "a price the caller does not sell must not open a checkout: {body}"
    );
    assert_ne!(
        body["reason"], "price_seller_mismatch_unreachable",
        "sanity: {body}"
    );

    // And the real seller is untouched by the attempt.
    let still = sawabona_core::db::repositories::current_mapping_for_checkout(
        &pool,
        "stripe",
        &owner_of_it,
        &price,
    )
    .await
    .expect("lookup");
    assert!(
        matches!(
            still,
            sawabona_core::db::repositories::CheckoutPrice::OnSale(_)
        ),
        "the seller who does own it must still be selling: {still:?}"
    );
}

/// Repricing one seller's prepaid price leaves the other's alone.
#[tokio::test]
#[serial]
async fn repricing_one_sellers_price_leaves_the_others_alone() {
    use sawabona_core::db::repositories::{provider_price_mappings, reprice_prepaid_mapping};

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let shared_price = format!("annual-pass-{}", Uuid::new_v4().simple());

    // Prepaid on both sides: repricing is only ever allowed on a period bought
    // outright, because nothing renews at it.
    let mut sellers = Vec::new();
    for amount in [4900_i64, 9900] {
        let tenant = format!("isv{}", Uuid::new_v4().simple());
        configure_stripe_for(&pool, &tenant).await;
        let (product, plan) = seed_product_and_plan(&pool).await;
        sawabona_core::db::repositories::insert_provider_price_mapping(
            &pool,
            "stripe",
            &tenant,
            product,
            product,
            plan,
            &shared_price,
            None,
            true,
            Some(365),
            Some(amount),
            Some("EUR"),
        )
        .await
        .expect("mapping");
        sellers.push((tenant, amount));
    }

    let changed = reprice_prepaid_mapping(
        &pool,
        "stripe",
        &sellers[0].0,
        &shared_price,
        1900,
        "EUR",
        None,
    )
    .await
    .expect("reprice");
    assert!(changed, "the seller's own price must be corrigible");

    let theirs = provider_price_mappings(&pool, "stripe", &sellers[1].0, &shared_price)
        .await
        .expect("read");
    assert_eq!(
        theirs.len(),
        1,
        "the other seller still has exactly one price"
    );
    assert_eq!(
        theirs[0].amount_minor,
        Some(sellers[1].1),
        "and it must still be the amount they set — correcting a typo in one \
         shop must not silently change what the other's next buyer pays"
    );
}

/// Superseding one seller's tariff leaves the other's on sale.
#[tokio::test]
#[serial]
async fn superseding_one_sellers_tariff_leaves_the_others_on_sale() {
    use sawabona_core::db::repositories::{
        current_price_for, insert_stripe_product_mapping, supersede_stripe_price_mapping,
    };

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let shared_price = format!("standard-monthly-{}", Uuid::new_v4().simple());

    let mut sellers = Vec::new();
    for _ in 0..2 {
        let tenant = format!("isv{}", Uuid::new_v4().simple());
        configure_stripe_for(&pool, &tenant).await;
        let (product, plan) = seed_product_and_plan(&pool).await;
        insert_stripe_product_mapping(&pool, &tenant, product, plan, &shared_price, "month")
            .await
            .expect("mapping");
        sellers.push((tenant, product, plan));
    }

    let replacement = format!("standard-monthly-v2-{}", Uuid::new_v4().simple());
    supersede_stripe_price_mapping(
        &pool,
        &sellers[0].0,
        sellers[0].1,
        sellers[0].2,
        &replacement,
        "month",
    )
    .await
    .expect("supersede");

    assert_eq!(
        current_price_for(
            &pool,
            "stripe",
            &sellers[0].0,
            sellers[0].1,
            sellers[0].2,
            "month",
            false
        )
        .await
        .expect("read"),
        Some(replacement),
        "the seller who changed their tariff sells the new price"
    );
    assert_eq!(
        current_price_for(
            &pool,
            "stripe",
            &sellers[1].0,
            sellers[1].1,
            sellers[1].2,
            "month",
            false
        )
        .await
        .expect("read"),
        Some(shared_price),
        "and the other seller's price must still be current — retiring a tariff \
         in one shop must not empty the other's shelf"
    );
}

/// A bound credential IS the seller; nothing has to be sent.
///
/// This is the shape the vendor storefront uses: the key is narrowed to the
/// vendor with `X-Act-As-Tenant`, and the body names the vendor's CUSTOMER.
/// Requiring `seller` in the body as well would be a second copy of something
/// the credential already says — and the credential is the better source,
/// because a bound key cannot widen itself.
#[tokio::test]
#[serial]
async fn an_acting_credential_sells_on_its_own_account_without_saying_so() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": format!("cs_{}", Uuid::new_v4().simple()),
            "url": "https://checkout.test/session",
        })))
        .mount(&provider_api)
        .await;
    std::env::set_var("SAWABONA_PAYMENT__STRIPE__BASE_URL", provider_api.uri());

    let state = test_state_with(|cfg| cfg.api_keys.keys.push(OPERATOR_KEY.to_string())).await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    let price = format!("standard-monthly-{}", Uuid::new_v4().simple());
    let (vendor, _product, _plan) = seller_of(&pool, &price, 4900).await;

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/checkout")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .insert_header(("X-Act-As-Tenant", vendor.clone()))
        .set_json(json!({
            "provider": "stripe",
            "price_id": price,
            // The vendor's CUSTOMER, which is the only party the body names.
            "tenant": vendor,
            "seats": 1,
            "success_url": "https://example.test/ok",
            "cancel_url": "https://example.test/no",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    std::env::remove_var("SAWABONA_PAYMENT__STRIPE__BASE_URL");

    assert_eq!(
        status, 200,
        "the credential already says who is selling: {body}"
    );
    let stamped: Option<String> = sqlx::query_scalar(
        "SELECT provider_account FROM checkout_intents WHERE provider_account = $1 LIMIT 1",
    )
    .bind(&vendor)
    .fetch_optional(&pool)
    .await
    .expect("intent");
    assert_eq!(
        stamped.as_deref(),
        Some(vendor.as_str()),
        "and the checkout is recorded on that vendor's account"
    );
}

/// A bound credential may not sell for somebody else by saying so.
#[tokio::test]
#[serial]
async fn a_bound_credential_cannot_name_another_seller() {
    let state = test_state_with(|cfg| cfg.api_keys.keys.push(OPERATOR_KEY.to_string())).await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    let price = format!("price_{}", Uuid::new_v4().simple());
    let (other_vendor, _p, _pl) = seller_of(&pool, &price, 4900).await;
    let mine = format!("isv{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &mine).await;

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/checkout")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .insert_header(("X-Act-As-Tenant", mine.clone()))
        .set_json(json!({
            "provider": "stripe",
            "price_id": price,
            "seller": other_vendor,
            "tenant": mine,
            "seats": 1,
            "success_url": "https://example.test/ok",
            "cancel_url": "https://example.test/no",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;

    assert_eq!(
        status, 403,
        "a narrowed credential naming another vendor must be refused, not \
         quietly narrowed back: {body}"
    );
    assert_eq!(body["reason"], "seller_not_allowed", "{body}");
}

/// An unbound gateway with nothing to say sells the engine owner's catalogue.
///
/// The shape the framework's own checkout client uses: an unbound `ApiKey`, no
/// act-as header, no `seller`. Those deployments have no ISV selling through
/// them, and their mappings are stamped with the owner's account.
#[tokio::test]
#[serial]
async fn an_unbound_gateway_with_no_seller_sells_as_the_owner() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": format!("cs_{}", Uuid::new_v4().simple()),
            "url": "https://checkout.test/session",
        })))
        .mount(&provider_api)
        .await;
    std::env::set_var("SAWABONA_PAYMENT__STRIPE__BASE_URL", provider_api.uri());

    let state = test_state_with(|cfg| cfg.api_keys.keys.push(OPERATOR_KEY.to_string())).await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    // An owner-owned product, mapped the way the operator endpoint maps one.
    let (product, plan, price) = seed_priced_product_for(&pool, "@owner").await;
    let _ = (product, plan);

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/checkout")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .set_json(json!({
            "provider": "stripe",
            "price_id": price,
            "tenant": format!("buyer{}", Uuid::new_v4().simple()),
            "seats": 1,
            "success_url": "https://example.test/ok",
            "cancel_url": "https://example.test/no",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    std::env::remove_var("SAWABONA_PAYMENT__STRIPE__BASE_URL");

    assert_eq!(
        status, 200,
        "a gateway selling the engine owner's own catalogue sends no seller \
         and must keep working: {body}"
    );
}

/// A vendor sells to its own customer: two different parties, one sale.
///
/// The storefront's shape. The key is narrowed to the vendor with
/// `X-Act-As-Tenant`; `tenant` in the body is the vendor's CUSTOMER, and the
/// two are deliberately different.
///
/// This answered 403 until the buyer stopped being run through
/// `authorized_tenant` — a check that compares the body against the
/// credential's scope. That is right where the body names the ACTOR (the
/// billing portal) and wrong where it names the buyer: it refused every ISV
/// sale, and nothing noticed because no test drove both sides of the call.
#[tokio::test]
#[serial]
async fn a_vendor_sells_to_its_own_customer() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": format!("cs_{}", Uuid::new_v4().simple()),
            "url": "https://checkout.test/session",
        })))
        .mount(&provider_api)
        .await;
    std::env::set_var("SAWABONA_PAYMENT__STRIPE__BASE_URL", provider_api.uri());

    let state = test_state_with(|cfg| cfg.api_keys.keys.push(OPERATOR_KEY.to_string())).await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    let price = format!("standard-monthly-{}", Uuid::new_v4().simple());
    let (vendor, _product, _plan) = seller_of(&pool, &price, 4900).await;
    let customer = format!("customer{}", Uuid::new_v4().simple());

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/checkout")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .insert_header(("X-Act-As-Tenant", vendor.clone()))
        .set_json(json!({
            "provider": "stripe",
            "price_id": price,
            "tenant": customer,
            "seats": 1,
            "success_url": "https://example.test/ok",
            "cancel_url": "https://example.test/no",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    std::env::remove_var("SAWABONA_PAYMENT__STRIPE__BASE_URL");

    assert_eq!(
        status, 200,
        "a vendor must be able to sell to its customer: {body}"
    );

    // Recorded on the VENDOR's account, for the CUSTOMER's tenant — both, and
    // not one standing in for the other.
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT provider_account, tenant_id FROM checkout_intents \
          WHERE provider_account = $1 AND tenant_id = $2",
    )
    .bind(&vendor)
    .bind(&customer)
    .fetch_optional(&pool)
    .await
    .expect("intent");
    let (account, buyer) = row.expect("the checkout must be recorded");
    assert_eq!(account, vendor, "the vendor's account collects");
    assert_eq!(buyer, customer, "and the licence is for their customer");
}

/// A buyer may not be ANOTHER vendor selling on this engine.
///
/// The buyer is free text, which is what a customer namespace is. Naming a
/// different vendor's tenant would file a licence under them for a product they
/// do not own — nothing stolen, but a row they cannot explain.
#[tokio::test]
#[serial]
async fn a_buyer_may_not_be_another_vendor() {
    let state = test_state_with(|cfg| cfg.api_keys.keys.push(OPERATOR_KEY.to_string())).await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    let price = format!("standard-monthly-{}", Uuid::new_v4().simple());
    let (vendor, _product, _plan) = seller_of(&pool, &price, 4900).await;
    let other_vendor = format!("isv{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &other_vendor).await;

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/checkout")
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .insert_header(("X-Act-As-Tenant", vendor.clone()))
        .set_json(json!({
            "provider": "stripe",
            "price_id": price,
            "tenant": other_vendor,
            "seats": 1,
            "success_url": "https://example.test/ok",
            "cancel_url": "https://example.test/no",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;

    assert_eq!(status, 400, "{body}");
    assert_eq!(body["reason"], "buyer_is_another_vendor", "{body}");
}

// ── A lifecycle event is acknowledged only when its effects are durable ─────
//
// These mint nothing, which used to read as "nothing can be lost here": the
// handlers swallowed their errors, the event was marked succeeded whatever
// happened, and a claim that failed outright was waved through. All three ended
// in 200 — and 200 is the one answer that stops the provider sending it again.
//
// This is where a subscription is cut off and a refunded licence is revoked.

/// Make one row's write fail, and nothing else's.
///
/// A trigger scoped to a single id, not a table lock: a lock makes every other
/// session in the suite wait and turns the test into a race with a timeout.
/// This fails instantly, only for the row named, and the `DROP` puts the
/// database back exactly as it was.
struct FailingWrite {
    pool: sqlx::PgPool,
    name: String,
    table: String,
}

impl FailingWrite {
    async fn on(pool: &sqlx::PgPool, table: &str, column: &str, id: Uuid) -> Self {
        let name = format!("t_fail_{}", Uuid::new_v4().simple());
        sqlx::query(&format!(
            "CREATE OR REPLACE FUNCTION {name}() RETURNS trigger AS $$ \
             BEGIN RAISE EXCEPTION 'induced failure for the test'; END; $$ LANGUAGE plpgsql"
        ))
        .execute(pool)
        .await
        .expect("create the trigger function");
        sqlx::query(&format!(
            "CREATE TRIGGER {name} BEFORE UPDATE OR INSERT ON {table} \
             FOR EACH ROW WHEN (NEW.{column} = '{id}') EXECUTE FUNCTION {name}()"
        ))
        .execute(pool)
        .await
        .expect("create the trigger");
        Self {
            pool: pool.clone(),
            name,
            table: table.to_string(),
        }
    }

    /// Put it back. Called explicitly rather than on drop: dropping cannot
    /// await, and a trigger left behind would fail every later test on the row.
    async fn lift(self) {
        let _ = sqlx::query(&format!(
            "DROP TRIGGER IF EXISTS {} ON {}",
            self.name, self.table
        ))
        .execute(&self.pool)
        .await;
        let _ = sqlx::query(&format!("DROP FUNCTION IF EXISTS {}()", self.name))
            .execute(&self.pool)
            .await;
    }
}

/// A cancellation that could not suspend is refused, not acknowledged.
#[tokio::test]
#[serial]
async fn a_cancellation_that_cannot_suspend_is_not_acknowledged() {
    use sawabona_core::db::repositories::record_license_subscription;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let isv = format!("isvend{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &isv).await;

    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    let expiry = chrono::Utc::now() + chrono::Duration::days(30);
    let (product, plan, _price) = seed_priced_product_for(&pool, &isv).await;
    let license = seed_funded_license(&pool, &isv, product, plan, expiry).await;
    record_license_subscription(&pool, license, "Stripe", &isv, &subscription)
        .await
        .expect("linkage");

    let ended = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "customer.subscription.deleted",
        "data": {"object": {"id": subscription, "object": "subscription",
                            "status": "canceled"}},
    });

    let broken = FailingWrite::on(&pool, "licenses", "id", license).await;
    let (status, body) = deliver_to_tenant(&state, &isv, &ended).await;
    broken.lift().await;

    assert_eq!(
        status, 503,
        "a suspension that did not commit must not be acknowledged — 200 is the \
         one answer that stops the provider sending it again: {body}"
    );
    assert_eq!(body["reason"], "lifecycle_incomplete", "{body}");
    assert_eq!(
        license_status(&pool, license).await,
        "active",
        "sanity: nothing was suspended, which is why the event was refused"
    );

    // And the redelivery works, because the claim was left non-terminal.
    let (retry, retry_body) = deliver_to_tenant(&state, &isv, &ended).await;
    assert_eq!(retry, 200, "the redelivery must succeed: {retry_body}");
    assert_eq!(
        license_status(&pool, license).await,
        "suspended",
        "and the customer is finally cut off"
    );
}

/// A reversal that could not revoke is refused, not acknowledged.
#[tokio::test]
#[serial]
async fn a_reversal_that_cannot_revoke_is_not_acknowledged() {
    use sawabona_core::db::repositories::record_license_purchase;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let isv = format!("isvrev{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &isv).await;

    let payment = format!("pi_{}", Uuid::new_v4().simple());
    let expiry = chrono::Utc::now() + chrono::Duration::days(30);
    let (product, plan, _price) = seed_priced_product_for(&pool, &isv).await;
    let license = seed_funded_license(&pool, &isv, product, plan, expiry).await;
    record_license_purchase(&pool, license, "Stripe", &isv, &payment)
        .await
        .expect("linkage");

    // A chargeback: the whole payment by definition, so nothing stands between
    // the lookup and the revocation.
    let disputed = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "charge.dispute.created",
        "data": {"object": {
            "id": format!("dp_{}", Uuid::new_v4().simple()),
            "object": "dispute",
            "payment_intent": payment,
            "amount": 4900,
        }},
    });

    let broken = FailingWrite::on(&pool, "licenses", "id", license).await;
    let (status, body) = deliver_to_tenant(&state, &isv, &disputed).await;
    broken.lift().await;

    assert_eq!(
        status, 503,
        "a revocation that did not commit must not be acknowledged: {body}"
    );
    assert_eq!(body["reason"], "lifecycle_incomplete", "{body}");
    assert_eq!(
        license_status(&pool, license).await,
        "active",
        "sanity: still valid, which is why the event was refused"
    );

    let (retry, retry_body) = deliver_to_tenant(&state, &isv, &disputed).await;
    assert_eq!(retry, 200, "the redelivery must succeed: {retry_body}");
    assert_eq!(
        license_status(&pool, license).await,
        "revoked",
        "and the sale is finally undone"
    );
}

/// A claim that cannot be recorded is refused, not "proceeded" with.
///
/// Without the claim there is no idempotency gate and no row saying the event
/// was seen. Proceeding meant doing the work unguarded and then acknowledging
/// it — the one combination that can both repeat an effect and lose it.
#[tokio::test]
#[serial]
async fn an_event_whose_claim_fails_is_not_acknowledged() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let isv = format!("isvclm{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &isv).await;

    // The gate keys on the event id, so the trigger can name this one row and
    // leave every other event in the suite alone.
    let event_id = Uuid::new_v4();
    let ended = json!({
        "id": format!("evt_{}", event_id.simple()),
        "object": "event",
        "type": "customer.subscription.deleted",
        "data": {"object": {"id": format!("sub_{}", Uuid::new_v4().simple()),
                            "object": "subscription", "status": "canceled"}},
    });

    let broken = FailingWrite::on(&pool, "webhook_event_logs", "event_id", event_id).await;
    // The row is keyed by the provider's event id, which is the text above.
    let _ = sqlx::query(&format!(
        "DROP TRIGGER IF EXISTS {} ON webhook_event_logs",
        broken.name
    ))
    .execute(&pool)
    .await;
    sqlx::query(&format!(
        "CREATE TRIGGER {} BEFORE INSERT ON webhook_event_logs \
         FOR EACH ROW WHEN (NEW.event_id = 'evt_{}') EXECUTE FUNCTION {}()",
        broken.name,
        event_id.simple(),
        broken.name
    ))
    .execute(&pool)
    .await
    .expect("re-target the trigger at the event id");

    let (status, body) = deliver_to_tenant(&state, &isv, &ended).await;
    broken.lift().await;

    assert_eq!(
        status, 503,
        "an event that could not be recorded must not be acknowledged: {body}"
    );
    assert_eq!(body["reason"], "idempotency_gate_unavailable", "{body}");
}

// ── Three answers that used to end in 200 ───────────────────────────────────

/// A claim held by another worker is not a delivery.
///
/// `InFlight` was grouped with "already succeeded" and answered 200. But an
/// in-flight claim has committed NOTHING: the worker holding it may roll back or
/// die, and 200 spends the provider's only retry on an event nobody completed.
#[tokio::test]
#[serial]
async fn an_event_held_by_another_worker_is_not_acknowledged() {
    use sawabona_core::db::repositories::record_license_subscription;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let isv = format!("isvfly{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &isv).await;

    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    let expiry = chrono::Utc::now() + chrono::Duration::days(30);
    let (product, plan, _price) = seed_priced_product_for(&pool, &isv).await;
    let license = seed_funded_license(&pool, &isv, product, plan, expiry).await;
    record_license_subscription(&pool, license, "Stripe", &isv, &subscription)
        .await
        .expect("linkage");

    let event_id = format!("evt_{}", Uuid::new_v4().simple());
    let ended = json!({
        "id": event_id,
        "object": "event",
        "type": "customer.subscription.deleted",
        "data": {"object": {"id": subscription, "object": "subscription",
                            "status": "canceled"}},
    });

    // A worker took it a moment ago and has committed nothing — exactly what a
    // process that is about to crash leaves behind.
    sqlx::query(
        "INSERT INTO webhook_event_logs \
           (id, provider, provider_account, event_id, event_type, payload, processed, \
            status, attempts, claimed_at, created_at) \
         VALUES ($1, 'Stripe', $2, $3, 'customer.subscription.deleted', '{}'::jsonb, \
                 FALSE, 'processing', 1, NOW(), NOW())",
    )
    .bind(Uuid::new_v4())
    .bind(&isv)
    .bind(&event_id)
    .execute(&pool)
    .await
    .expect("a claim somebody else is holding");

    let (status, body) = deliver_to_tenant(&state, &isv, &ended).await;

    assert_eq!(
        status, 503,
        "an in-flight claim has committed nothing, so 200 would say delivered \
         for work that may never land: {body}"
    );
    assert_eq!(body["reason"], "event_in_flight", "{body}");
    assert_eq!(
        license_status(&pool, license).await,
        "active",
        "sanity: nothing was cut off, which is why this must be retried"
    );
}

/// A full refund whose size cannot be read is refused, not decided.
///
/// The sizing returned a bool, so "the provider could not be asked" collapsed
/// into "partial" — and partial revokes nothing and marks the event SUCCEEDED.
/// A brief outage therefore turned a full refund into a permanent no-op.
#[tokio::test]
#[serial]
async fn a_refund_whose_size_is_unknown_is_not_acknowledged() {
    use sawabona_core::db::repositories::record_license_purchase;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let payment = format!("pi_{}", Uuid::new_v4().simple());

    // The provider is up but failing — a 500 on the read-back, which is what an
    // outage looks like from here.
    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/payment_intents/{payment}")))
        .respond_with(ResponseTemplate::new(500).set_body_json(json!({
            "error": {"message": "the provider is having a moment"}
        })))
        .mount(&provider_api)
        .await;
    std::env::set_var("SAWABONA_PAYMENT__STRIPE__BASE_URL", provider_api.uri());

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let isv = format!("isvunk{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &isv).await;

    let expiry = chrono::Utc::now() + chrono::Duration::days(30);
    let (product, plan, _price) = seed_priced_product_for(&pool, &isv).await;
    let license = seed_funded_license(&pool, &isv, product, plan, expiry).await;
    record_license_purchase(&pool, license, "Stripe", &isv, &payment)
        .await
        .expect("linkage");

    // `amount_refunded` and NO `amount`: the payload cannot size it, so the
    // engine must ask the provider — the call that is failing.
    let refunded = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "charge.refunded",
        "data": {"object": {
            "id": format!("ch_{}", Uuid::new_v4().simple()),
            "object": "charge",
            "payment_intent": payment,
            "amount_refunded": 4900,
        }},
    });

    let (status, body) = deliver_to_tenant(&state, &isv, &refunded).await;
    std::env::remove_var("SAWABONA_PAYMENT__STRIPE__BASE_URL");

    assert_eq!(
        status, 503,
        "an unreadable size is neither full nor partial — deciding either way is \
         worse than asking again: {body}"
    );
    assert_eq!(body["reason"], "lifecycle_incomplete", "{body}");
    assert_eq!(
        license_status(&pool, license).await,
        "active",
        "nothing is revoked on a guess"
    );

    // The row is left retryable rather than terminal.
    let terminal: Option<String> =
        sqlx::query_scalar("SELECT status FROM webhook_event_logs WHERE event_id = $1")
            .bind(refunded["id"].as_str().unwrap())
            .fetch_optional(&pool)
            .await
            .expect("read the event row");
    assert_ne!(
        terminal.as_deref(),
        Some("succeeded"),
        "an event that decided nothing must not be recorded as delivered"
    );
}

/// The dead-letter answer says "retry", and means it.
///
/// The `process_webhook` failure branch answered 200 with "Queued for retry" —
/// and nothing consumes `failed_webhook_events`: the purge task deletes those
/// rows after their retention and no worker reads them. The sentence was false
/// in the one direction that matters.
///
/// **Driven end to end now.** Stripe's `process_webhook` reads every field with
/// a default and cannot fail, so this branch was reachable only through a
/// provider that reads the payment back — and a payload with no event id was
/// acknowledged with an empty id, which the idempotency gate then shared with
/// every other id-less event on the account. The handler refuses an event with
/// no identifier before anything is claimed, through this branch: the row an
/// operator needs is written and the answer says "retry".
#[tokio::test]
#[serial]
async fn a_dead_letter_row_is_written_for_an_operator_to_read() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;

    let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM failed_webhook_events")
        .fetch_one(&pool)
        .await
        .expect("count");

    // A signed payload Stripe's crate parses into empty fields: no event id.
    let (status, body) = deliver(&state, &json!({"not_an_event": true, "object": "banana"})).await;

    assert_eq!(status, 503, "{body}");
    assert_eq!(body["reason"], json!("processing_failed"), "{body}");
    assert_eq!(body["recorded_for_inspection"], json!(true), "{body}");
    let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM failed_webhook_events")
        .fetch_one(&pool)
        .await
        .expect("count");
    assert_eq!(
        after,
        before + 1,
        "the refused event is kept for an operator"
    );
}

// ── The public catalogue ─────────────────────────────────────────────────────
//
// `GET /api/v1/catalogue` is unauthenticated and feeds the pricing page. Three
// things it got wrong, each visible to anybody: it listed every account's
// prices, it listed a bundle once per member, and a single prepaid price made it
// fail outright — `billing_interval` is not optional here, so one row with no
// cadence turned the endpoint into a 500.

/// A route test, because the shape only breaks at the boundary.
#[tokio::test]
#[serial]
async fn the_public_catalogue_shows_one_line_per_offer_on_the_owners_account() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();

    // The owner's own product, sold monthly.
    let (mine, my_plan) = seed_product_and_plan_named(&pool).await;
    let owned_price = format!("price_owner_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        mine.id,
        mine.id,
        my_plan.id,
        &owned_price,
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("the owner's offer");

    // An ISV's product, on their own account. Their tariff is theirs.
    let (theirs, their_plan) = seed_product_and_plan_named(&pool).await;
    let isv_price = format!("price_isv_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        &pool,
        "stripe",
        &format!("isv{}", Uuid::new_v4().simple()),
        theirs.id,
        theirs.id,
        their_plan.id,
        &isv_price,
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("the ISV's offer");

    // A bundle: one price, two members, and the container carries the plan.
    let (container, _c_plan) = seed_product_and_plan_named(&pool).await;
    let (member_a, a_plan) = seed_product_and_plan_named(&pool).await;
    let (member_b, b_plan) = seed_product_and_plan_named(&pool).await;
    let bundle_price = format!("price_bundle_{}", Uuid::new_v4().simple());
    for (product, plan) in [(&member_a, &a_plan), (&member_b, &b_plan)] {
        sawabona_core::db::repositories::insert_provider_price_mapping(
            &pool,
            "stripe",
            "@owner",
            container.id,
            product.id,
            plan.id,
            &bundle_price,
            Some("month"),
            false,
            None,
            None,
            None,
        )
        .await
        .expect("a bundle member");
    }

    // And a prepaid price, which used to make the whole endpoint 500.
    let prepaid_price = format!("price_prepaid_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        &pool,
        "stripe",
        "@owner",
        mine.id,
        mine.id,
        my_plan.id,
        &prepaid_price,
        None,
        true,
        Some(90),
        Some(4900),
        Some("EUR"),
    )
    .await
    .expect("a period paid once");

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::get()
        .uri("/api/v1/catalogue")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "the public catalogue must answer, prepaid rows and all: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let items = body["items"].as_array().expect("items").clone();
    let prices: Vec<&str> = items
        .iter()
        .filter_map(|i| i["price_id"].as_str())
        .collect();

    assert!(
        prices.contains(&owned_price.as_str()),
        "the owner's own price must be published: {prices:?}"
    );
    assert!(
        !prices.contains(&isv_price.as_str()),
        "an ISV's tariff must not appear on the owner's public page — that is \
         their pricing, published by us, without them: {prices:?}"
    );
    // **A period paid once is published too, and says so.** It used to be left
    // out, on the grounds that the shape could not express "90 days" — and the
    // cost of that was a catalogue which could not show the one market where a
    // subscription is not how people are paid. The shape says it now.
    let prepaid_lines: Vec<&serde_json::Value> = items
        .iter()
        .filter(|i| i["price_id"].as_str() == Some(prepaid_price.as_str()))
        .collect();
    assert_eq!(
        prepaid_lines.len(),
        1,
        "a period paid once belongs in the catalogue: {items:?}"
    );
    let prepaid_line = prepaid_lines[0];
    assert_eq!(
        prepaid_line["one_off"].as_bool(),
        Some(true),
        "the line has to say it does not renew, or a page renders it as a \
         subscription: {prepaid_line}"
    );
    assert_eq!(
        prepaid_line["days"].as_i64(),
        Some(90),
        "and how long it lasts, which is the only thing that stands in for a \
         cadence: {prepaid_line}"
    );
    assert!(
        prepaid_line["interval"].is_null(),
        "it has no cadence, and inventing one is the failure this used to avoid \
         by hiding the line: {prepaid_line}"
    );
    assert_eq!(
        prepaid_line["amount"].as_i64(),
        Some(4900),
        "its amount is the mapping's own — a prepaid period's price is not the \
         monthly one times three, so it cannot come from the plan: {prepaid_line}"
    );
    assert_eq!(
        prepaid_line["currency"].as_str(),
        Some("eur"),
        "and so is its currency: {prepaid_line}"
    );

    // The bundle is ONE line, and it names the thing that is for sale.
    let bundle_lines: Vec<&serde_json::Value> = items
        .iter()
        .filter(|i| i["price_id"].as_str() == Some(bundle_price.as_str()))
        .collect();
    assert_eq!(
        bundle_lines.len(),
        1,
        "a bundle price buys two products; listing it twice tells a reader each \
         one costs the whole bundle: {bundle_lines:?}"
    );
    assert_eq!(
        bundle_lines[0]["product"].as_str(),
        Some(container.slug.as_str()),
        "and the line names the offer, not one of its members"
    );

    // Every published line carries what a pricing page needs. `interval` is not
    // among them: a period paid once has no cadence, and that is now said with
    // a null rather than by withholding the line.
    for line in &items {
        for field in [
            "product", "plan", "tier", "currency", "price_id", "provider",
        ] {
            assert!(
                line[field].as_str().is_some(),
                "{field} is what a page renders; it cannot be absent: {line}"
            );
        }
        assert!(
            line["one_off"].as_bool().is_some(),
            "every line says whether it renews, or a page has to guess: {line}"
        );
        let renews = line["one_off"].as_bool() == Some(false);
        assert_eq!(
            line["interval"].as_str().is_some(),
            renews,
            "a renewing line names its cadence and a one-off line names none: \
             {line}"
        );
    }

    // ── The shape `scripts/check-published-prices.py` reads ──────────────────
    //
    // That script compares the published pages against this endpoint and the
    // engine's catalogue, and it is the reason a renamed field here is not a
    // free refactor: it indexes `["items"]`, then `product` and `plan` on each
    // line, and reads `one_off`, `interval`, `amount` and `machines_per_seat`
    // with `.get`. Renaming either of the first two makes it raise a KeyError;
    // renaming one of the others makes it silently compare `None` against every
    // published price and report agreement.
    //
    // The last four are asserted PRESENT, not non-null: a contract-priced plan
    // has no amount, an uncapped plan no machine count, and a period paid once
    // no cadence. All three are legitimately null.
    for line in &items {
        let object = line.as_object().expect("each line is an object");
        for keyed in ["product", "plan"] {
            assert!(
                object.get(keyed).and_then(|v| v.as_str()).is_some(),
                "check-published-prices.py indexes '{keyed}' directly and raises \
                 a KeyError without it: {line}"
            );
        }
        for optional in ["one_off", "interval", "amount", "machines_per_seat"] {
            assert!(
                object.contains_key(optional),
                "check-published-prices.py reads '{optional}' with .get, so its \
                 absence is not an error there — it compares None against every \
                 published price and reports agreement: {line}"
            );
        }
    }
}

/// The market list is reachable without a key, like the catalogue beside it.
///
/// Registering the route in the same scope as `/api/v1/catalogue` is not
/// enough: the middleware's public list is matched on the exact path, so a
/// route added beside a public one is private and a pricing page — which holds
/// no key — gets a 401. That is how it shipped once.
#[tokio::test]
#[serial]
async fn the_market_list_is_public_like_the_catalogue() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let req = test::TestRequest::get()
        .uri("/api/v1/catalogue/markets")
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "a pricing page reads this before it can offer mobile money, and it \
         holds no key: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(
        body["items"].is_array(),
        "the answer is a list, empty where no provider limits its markets: {body}"
    );
}

/// A product and a plan, returned as the whole rows this test needs.
async fn seed_product_and_plan_named(
    pool: &sqlx::PgPool,
) -> (sawabona_core::models::Product, sawabona_core::models::Plan) {
    let suffix: String = Uuid::new_v4().to_string().chars().take(8).collect();
    let product = Product::new(
        format!("Catalogue {suffix}"),
        format!("catalogue-{suffix}"),
        "1.0.0".to_string(),
    );
    ProductRepository::create(pool, &product)
        .await
        .expect("product");
    let plan = Plan::new("Team".to_string(), product.id, "team", 4900);
    PlanRepository::create(pool, &plan).await.expect("plan");
    (product, plan)
}

// ── A bundle under a product key ────────────────────────────────────────
//
// A key confined to products may sell a bundle only when every member is one
// of them. The check accepted a bundle as soon as one member was in scope, so
// a key for A opened a checkout for an A+B price and the payment minted B.

/// A vendor's bundle: a container and two members A and B, all owned by the
/// vendor, sold at one price on the vendor's own Stripe account.
async fn vendor_bundle(pool: &sqlx::PgPool) -> (String, String, String, String) {
    let vendor = format!("isv{}", Uuid::new_v4().simple());
    configure_stripe_for(pool, &vendor).await;
    let (container, _container_plan) = seed_product_and_plan_named(pool).await;
    let (member_a, a_plan) = seed_product_and_plan_named(pool).await;
    let (member_b, b_plan) = seed_product_and_plan_named(pool).await;
    for product in [&container, &member_a, &member_b] {
        sqlx::query("UPDATE products SET tenant_id = $2 WHERE id = $1")
            .bind(product.id)
            .bind(&vendor)
            .execute(pool)
            .await
            .expect("ownership");
    }
    let price = format!("price_bundle_{}", Uuid::new_v4().simple());
    for (product, plan) in [(&member_a, &a_plan), (&member_b, &b_plan)] {
        sawabona_core::db::repositories::insert_provider_price_mapping(
            pool,
            "stripe",
            &vendor,
            container.id,
            product.id,
            plan.id,
            &price,
            Some("month"),
            false,
            None,
            Some(9900),
            Some("EUR"),
        )
        .await
        .expect("a bundle member");
    }
    (vendor, price, member_a.slug, member_b.slug)
}

async fn open_bundle_checkout(
    state: &AppState,
    key: &str,
    vendor: &str,
    price: &str,
) -> (u16, serde_json::Value) {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/checkout")
        .insert_header(("Authorization", format!("ApiKey {key}")))
        .insert_header(("X-Act-As-Tenant", vendor.to_string()))
        .set_json(json!({
            "provider": "stripe",
            "price_id": price,
            "tenant": vendor,
            "seats": 1,
            "success_url": "https://example.test/ok",
            "cancel_url": "https://example.test/no",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    (status, body)
}

async fn intents_on(pool: &sqlx::PgPool, vendor: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM checkout_intents WHERE provider_account = $1")
        .bind(vendor)
        .fetch_one(pool)
        .await
        .expect("count")
}

/// A key for A alone may not sell a bundle of A and B.
#[tokio::test]
#[serial]
async fn a_product_key_cannot_sell_a_bundle_with_a_member_outside_it() {
    let bootstrap = test_state().await;
    let (vendor, price, slug_a, _slug_b) = vendor_bundle(bootstrap.db.as_ref()).await;
    let key = format!("bundle-a-only-{}", Uuid::new_v4().simple());
    let state = test_state_with(|cfg| {
        cfg.api_keys.product_keys.push(format!("{key}:{slug_a}"));
        cfg.api_keys.normalize();
    })
    .await;

    let (status, body) = open_bundle_checkout(&state, &key, &vendor, &price).await;

    assert_eq!(status, 403, "B is not this key's product: {body}");
    assert_eq!(
        intents_on(state.db.as_ref(), &vendor).await,
        0,
        "no checkout was recorded"
    );
}

/// A key holding every member of the bundle sells it.
#[tokio::test]
#[serial]
async fn a_product_key_holding_every_member_sells_the_bundle() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": format!("cs_{}", Uuid::new_v4().simple()),
            "url": "https://checkout.test/session",
        })))
        .mount(&provider_api)
        .await;

    let bootstrap = test_state().await;
    let (vendor, price, slug_a, slug_b) = vendor_bundle(bootstrap.db.as_ref()).await;
    let key = format!("bundle-a-and-b-{}", Uuid::new_v4().simple());
    let state = test_state_with(|cfg| {
        cfg.api_keys
            .product_keys
            .push(format!("{key}:{slug_a}+{slug_b}"));
        cfg.api_keys.normalize();
    })
    .await;

    std::env::set_var("SAWABONA_PAYMENT__STRIPE__BASE_URL", provider_api.uri());
    let (status, body) = open_bundle_checkout(&state, &key, &vendor, &price).await;
    std::env::remove_var("SAWABONA_PAYMENT__STRIPE__BASE_URL");

    assert_eq!(status, 200, "every member is this key's product: {body}");
    assert_eq!(intents_on(state.db.as_ref(), &vendor).await, 1);
}

/// A seller whose payment account is disabled opens no checkout, and the
/// engine owner's account is not used in its place.
#[tokio::test]
#[serial]
async fn a_disabled_payment_account_opens_no_checkout() {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "cs_never", "url": "https://checkout.test/never",
        })))
        .expect(0)
        .mount(&provider_api)
        .await;
    std::env::set_var("SAWABONA_PAYMENT__STRIPE__BASE_URL", provider_api.uri());

    let state = test_state_with(|cfg| cfg.api_keys.keys.push(OPERATOR_KEY.to_string())).await;
    let pool = state.db.as_ref().clone();
    configure_stripe(&pool).await;
    let price = format!("price_disabled_{}", Uuid::new_v4().simple());
    let (seller, _product, _plan) = seller_of(&pool, &price, 4900).await;
    {
        use sawabona_core::crypto::encryption::{encode_encrypted_secret, encrypt_at_rest};
        let seal = |plain: &str| {
            encode_encrypted_secret(&encrypt_at_rest(plain.as_bytes(), None).expect("encrypt"))
                .expect("encode")
        };
        sawabona_core::db::repositories::upsert_tenant_stripe_config(
            &pool,
            &seller,
            false,
            &seal("sk_test_not_a_real_key"),
            Some(&seal(WEBHOOK_SECRET)),
        )
        .await
        .expect("switch the account off");
    }

    let (status, body) = open_checkout(&state, &seller, &price).await;
    std::env::remove_var("SAWABONA_PAYMENT__STRIPE__BASE_URL");

    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], json!("payment_account_disabled"), "{body}");
    let intents: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM checkout_intents WHERE provider_account = $1")
            .bind(&seller)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(intents, 0, "no checkout recorded");
    provider_api.verify().await;
}

// ── A renewal that still quotes its checkout ────────────────────────────────

/// Stripe copies the checkout's metadata onto every invoice of the
/// subscription it opened, so the second invoice names an intent that was
/// delivered a month ago. Read as a duplicate, it extended nothing and the
/// customer was locked out having paid; read as what it is, a renewal, it
/// moves the expiry and mints nothing.
#[tokio::test]
#[serial]
async fn a_renewal_invoice_carrying_the_checkouts_intent_extends_the_licence() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;

    let (product, plan, price) = seed_priced_product_for(&pool, &one).await;
    let paid = session("renewing");
    let intent = create_checkout_intent(
        &pool,
        "stripe",
        &one,
        "buyer-renewing",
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
    attach_provider_session(&pool, intent, &paid)
        .await
        .expect("attach");
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    let metadata = json!({"sawabona_intent_id": intent.to_string()});

    // The checkout, as Stripe sends it for a subscription.
    let checkout = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": paid,
            "object": "checkout.session",
            "mode": "subscription",
            "subscription": subscription,
            "customer": "cus_renewing",
            "metadata": metadata,
        }},
    });
    let (status, body) = deliver_to_tenant(&state, &one, &checkout).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        1,
        "the checkout mints one licence"
    );
    let license_id = sqlx::query_scalar::<_, Uuid>("SELECT id FROM licenses WHERE product_id = $1")
        .bind(product)
        .fetch_one(&pool)
        .await
        .expect("licence");
    let first_expiry = license_expiry(&pool, license_id).await;

    // Redelivered, the checkout is still a duplicate: nothing is minted twice.
    let (status, body) = deliver_to_tenant(&state, &one, &checkout).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        1,
        "a redelivered checkout mints nothing"
    );

    // A month later: the invoice names the subscription, its price, its period
    // — and, under `subscription_details`, the intent the checkout stamped.
    let paid_through = chrono::Utc::now() + chrono::Duration::days(400);
    let renewal = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "invoice.payment_succeeded",
        "data": {"object": {
            "id": format!("in_{}", Uuid::new_v4().simple()),
            "object": "invoice",
            "payment_intent": format!("pi_{}", Uuid::new_v4().simple()),
            "subscription": subscription,
            "subscription_details": {"metadata": metadata},
            "lines": {"data": [{
                "price": {"id": price},
                "quantity": 1,
                "period": {"end": paid_through.timestamp()},
            }]},
        }},
    });
    let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["renewal"],
        json!(true),
        "an invoice for a funded subscription is a renewal, not a duplicate: {body}"
    );
    assert!(
        license_expiry(&pool, license_id).await > first_expiry,
        "the renewal must extend the licence"
    );
    assert_eq!(licenses_for(&pool, product).await, 1, "and mint nothing");

    // The same invoice again is the duplicate — of itself.
    let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["duplicate"], json!(true), "{body}");
}

// ── A reversal that arrives before the payment it reverses ──────────────────

/// A refund of a payment nobody has delivered yet is remembered, and the
/// payment, when it arrives, delivers nothing. The ordinary order — paid,
/// then refunded — still revokes. Replays of either change nothing.
#[tokio::test]
#[serial]
async fn a_refund_that_arrives_before_its_payment_blocks_the_delivery() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, _price) = seed_priced_product_for(&pool, &one).await;

    let open_checkout = |label: &str| {
        let pool = pool.clone();
        let one = one.clone();
        let paid = session(label);
        async move {
            let intent = create_checkout_intent(
                &pool,
                "stripe",
                &one,
                "buyer-reversed",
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
            attach_provider_session(&pool, intent, &paid)
                .await
                .expect("attach");
            (intent, paid)
        }
    };
    let refund_of = |payment: &str| {
        json!({
            "id": format!("evt_{}", Uuid::new_v4()),
            "object": "event",
            "type": "charge.refunded",
            "data": {"object": {
                "id": format!("ch_{}", Uuid::new_v4().simple()),
                "object": "charge",
                "payment_intent": payment,
                "amount": 4900,
                "amount_refunded": 4900,
            }},
        })
    };
    let payment_of = |paid: &str, intent: Uuid, payment: &str| {
        json!({
            "id": format!("evt_{}", Uuid::new_v4()),
            "object": "event",
            "type": "checkout.session.completed",
            "data": {"object": {
                "id": paid,
                "object": "checkout.session",
                "mode": "payment",
                "payment_status": "paid",
                "payment_intent": payment,
                "customer": "cus_reversed",
                "metadata": {"sawabona_intent_id": intent.to_string()},
            }},
        })
    };

    // Refund first. Nothing is linked to it — and it is written down.
    let (intent, paid) = open_checkout("reversed-first").await;
    let payment = format!("pi_{}", Uuid::new_v4().simple());
    let refund = refund_of(&payment);
    let (status, body) = deliver_to_tenant(&state, &one, &refund).await;
    assert_eq!(status, 200, "{body}");

    // The payment, late: acknowledged, nothing granted, the checkout closed.
    let late = payment_of(&paid, intent, &payment);
    let (status, body) = deliver_to_tenant(&state, &one, &late).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], json!("payment_reversed"), "{body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        0,
        "a reversed payment minted a licence"
    );
    match checkout_intent_state_by_id(&pool, intent)
        .await
        .expect("state")
    {
        CheckoutIntentState::Abandoned(i) => assert!(
            i.unfulfillable_reason
                .as_deref()
                .is_some_and(|r| r.contains("reversed")),
            "{:?}",
            i.unfulfillable_reason
        ),
        other => panic!("the checkout must be closed, not left open or owed: {other:?}"),
    }
    let queue = paid_unfulfilled_page(&pool, 200, 0, None)
        .await
        .expect("queue");
    assert!(
        !queue.iter().any(|i| i.id == intent),
        "money that went back is not a debt"
    );

    // Replays, in both orders, change nothing.
    for replay in [&refund, &late, &refund] {
        let (status, body) = deliver_to_tenant(&state, &one, replay).await;
        assert_eq!(status, 200, "{body}");
    }
    assert_eq!(licenses_for(&pool, product).await, 0);

    // The ordinary order, on a payment of its own: delivered, then revoked.
    let (intent_two, paid_two) = open_checkout("paid-first").await;
    let payment_two = format!("pi_{}", Uuid::new_v4().simple());
    let (status, body) = deliver_to_tenant(
        &state,
        &one,
        &payment_of(&paid_two, intent_two, &payment_two),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, product).await,
        1,
        "a payment nobody reversed delivers"
    );
    let (status, body) = deliver_to_tenant(&state, &one, &refund_of(&payment_two)).await;
    assert_eq!(status, 200, "{body}");
    let revoked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM licenses WHERE product_id = $1 AND status = 'revoked'",
    )
    .bind(product)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(
        revoked, 1,
        "a full refund after delivery revokes what it bought"
    );
}

// ── A transferred licence keeps what pays for it ────────────────────────────

/// Transfer revokes the source and mints a replacement. The subscription and
/// the payment that funded the source now fund the replacement too, so a
/// renewal extends it, a cancellation suspends it, and a refund revokes it.
#[tokio::test]
#[serial]
async fn a_transferred_licence_keeps_its_funding() {
    use sawabona_core::db::repositories::{record_license_purchase, record_license_subscription};
    use sawabona_core::services::LicenseService;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let (product, plan, price) = seed_priced_product_for(&pool, &one).await;
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    let payment = format!("pi_{}", Uuid::new_v4().simple());

    let transferred = |label: &str| {
        let pool = pool.clone();
        let one = one.clone();
        let subscription = subscription.clone();
        let payment = payment.clone();
        let config = state.config().license.clone();
        let label = label.to_string();
        async move {
            let source = seed_funded_license(&pool, &one, product, plan, expiry).await;
            record_license_subscription(&pool, source, "Stripe", &one, &subscription)
                .await
                .expect("sub");
            record_license_purchase(&pool, source, "Stripe", &one, &payment)
                .await
                .expect("purchase");
            let outcome = LicenseService::new(pool.clone())
                .transfer(
                    source,
                    &format!(
                        "newowner{label}{}",
                        &Uuid::new_v4().simple().to_string()[..6]
                    ),
                    "sold on",
                    &config,
                )
                .await
                .expect("transfer");
            assert_eq!(license_status(&pool, source).await, "revoked");
            (source, outcome.new_license.id)
        }
    };

    // Renewal, then cancellation.
    let (source, moved) = transferred("a").await;
    let paid_through = chrono::Utc::now() + chrono::Duration::days(33);
    let renewal = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "invoice.payment_succeeded",
        "data": {"object": {
            "id": format!("in_{}", Uuid::new_v4().simple()),
            "object": "invoice",
            "payment_intent": format!("pi_{}", Uuid::new_v4().simple()),
            "subscription": subscription,
            "lines": {"data": [{
                "price": {"id": price},
                "period": {"end": paid_through.timestamp()},
            }]},
        }},
    });
    let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["renewal"], json!(true), "{body}");
    assert!(
        license_expiry(&pool, moved).await > expiry,
        "the renewal must reach the transferred licence"
    );
    assert_eq!(
        license_expiry(&pool, source).await.timestamp(),
        expiry.timestamp(),
        "the revoked source stays where it was"
    );
    let ended = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "customer.subscription.deleted",
        "data": {"object": {"id": subscription, "object": "subscription", "status": "canceled"}},
    });
    let (status, body) = deliver_to_tenant(&state, &one, &ended).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(license_status(&pool, moved).await, "suspended");
    assert_eq!(license_status(&pool, source).await, "revoked");

    // A full refund, on a second transfer funded by the same payment.
    let (_source_two, moved_two) = transferred("b").await;
    let refund = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "charge.refunded",
        "data": {"object": {
            "id": format!("ch_{}", Uuid::new_v4().simple()),
            "object": "charge",
            "payment_intent": payment,
            "amount": 4900,
            "amount_refunded": 4900,
        }},
    });
    let (status, body) = deliver_to_tenant(&state, &one, &refund).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        license_status(&pool, moved_two).await,
        "revoked",
        "the refund must reach the transferred licence"
    );
}

// ── A pending replacement follows its subscription ──────────────────────────

/// A replacement minted pending is funded by the same subscription as its
/// source. A renewal spanning it extends it; the subscription's end suspends
/// it; and activating it afterwards is refused — nothing pays for it.
#[tokio::test]
#[serial]
async fn a_pending_replacement_follows_its_subscription() {
    use sawabona_core::db::repositories::record_license_subscription;
    const OPERATOR: &str = "operator-key-for-pending-replacements";

    let state = test_state_with(|cfg| {
        cfg.api_keys.keys.push(OPERATOR.to_string());
        cfg.api_keys.admin_keys.push(OPERATOR.to_string());
    })
    .await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let (product, plan, price) = seed_priced_product_for(&pool, &one).await;
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    let source = seed_funded_license(&pool, &one, product, plan, expiry).await;
    record_license_subscription(&pool, source, "Stripe", &one, &subscription)
        .await
        .expect("sub");

    let pending = sawabona_core::services::catalog::reissue_license(
        &pool,
        &state.config().license,
        source,
        true,
        None,
    )
    .await
    .expect("reissue")
    .license
    .id;
    assert_eq!(license_status(&pool, pending).await, "pending_activation");

    // A renewal while the replacement is still undelivered reaches it.
    let paid_through = chrono::Utc::now() + chrono::Duration::days(33);
    let renewal = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "invoice.payment_succeeded",
        "data": {"object": {
            "id": format!("in_{}", Uuid::new_v4().simple()),
            "object": "invoice",
            "payment_intent": format!("pi_{}", Uuid::new_v4().simple()),
            "subscription": subscription,
            "lines": {"data": [{
                "price": {"id": price},
                "period": {"end": paid_through.timestamp()},
            }]},
        }},
    });
    let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert!(
        license_expiry(&pool, pending).await > expiry,
        "the pending replacement keeps the paid term"
    );
    assert_eq!(license_status(&pool, pending).await, "pending_activation");

    // The subscription ends: both keys stop, the undelivered one included.
    let ended = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "customer.subscription.deleted",
        "data": {"object": {"id": subscription, "object": "subscription", "status": "canceled"}},
    });
    let (status, body) = deliver_to_tenant(&state, &one, &ended).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(license_status(&pool, source).await, "suspended");
    assert_eq!(license_status(&pool, pending).await, "suspended");

    // Switching the replacement on now is refused: nothing pays for it.
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{pending}/activate"))
        .insert_header(("Authorization", format!("ApiKey {OPERATOR}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status(),
        409,
        "a replacement whose funding ended was activated"
    );
    assert_eq!(license_status(&pool, pending).await, "suspended");
}

// ── Seats change on the same plan ───────────────────────────────────────────

/// A team that adds or removes seats keeps its plan; the invoice is the only
/// thing that says so. The ceiling follows the seat count — up, and down into
/// the over-cap grace — while an invoice that states no quantity leaves it
/// alone, and a redelivery is a duplicate.
#[tokio::test]
#[serial]
async fn a_seat_change_on_the_same_plan_resizes_the_ceiling() {
    use sawabona_core::db::repositories::record_license_subscription;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, price) = seed_priced_product_for(&pool, &one).await;
    sqlx::query("UPDATE plans SET max_devices = 2 WHERE id = $1")
        .bind(plan)
        .execute(&pool)
        .await
        .expect("two machines per seat");
    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let license = seed_funded_license(&pool, &one, product, plan, expiry).await;
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    record_license_subscription(&pool, license, "Stripe", &one, &subscription)
        .await
        .expect("sub");

    let ceiling = |pool: sqlx::PgPool| async move {
        sqlx::query_as::<_, (i32, Option<chrono::DateTime<chrono::Utc>>)>(
            "SELECT max_activations, over_cap_since FROM licenses WHERE id = $1",
        )
        .bind(license)
        .fetch_one(&pool)
        .await
        .expect("ceiling")
    };
    let invoice = |quantity: Option<i64>| {
        let mut line = json!({
            "price": {"id": price},
            "period": {"end": (chrono::Utc::now() + chrono::Duration::days(33)).timestamp()},
        });
        if let Some(q) = quantity {
            line["quantity"] = json!(q);
        }
        json!({
            "id": format!("evt_{}", Uuid::new_v4()),
            "object": "event",
            "type": "invoice.payment_succeeded",
            "data": {"object": {
                "id": format!("in_{}", Uuid::new_v4().simple()),
                "object": "invoice",
                "payment_intent": format!("pi_{}", Uuid::new_v4().simple()),
                "subscription": subscription,
                "lines": {"data": [line]},
            }},
        })
    };

    // Four seats on a two-machine plan: eight activations, same plan.
    let (status, body) = deliver_to_tenant(&state, &one, &invoice(Some(4))).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["plan_changed"], json!(0), "{body}");
    assert_eq!(body["seats_resized"], json!(1), "{body}");
    assert_eq!(ceiling(pool.clone()).await, (8, None));

    // Down to one seat with three machines on: two activations, and the
    // grace clock starts — nothing is kicked off.
    sqlx::query("UPDATE licenses SET current_activations = 3 WHERE id = $1")
        .bind(license)
        .execute(&pool)
        .await
        .expect("three machines on");
    let decrease = invoice(Some(1));
    let (status, body) = deliver_to_tenant(&state, &one, &decrease).await;
    assert_eq!(status, 200, "{body}");
    let (cap, over_since) = ceiling(pool.clone()).await;
    assert_eq!(cap, 2);
    assert!(
        over_since.is_some(),
        "a decrease below what is activated starts the grace"
    );
    assert_eq!(license_status(&pool, license).await, "active");

    // No quantity stated: the count is kept, not reset to one.
    let (status, body) = deliver_to_tenant(&state, &one, &invoice(None)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["seats_resized"], json!(0), "{body}");
    assert_eq!(ceiling(pool.clone()).await.0, 2);

    // The same invoice again is a duplicate and moves nothing.
    let (status, body) = deliver_to_tenant(&state, &one, &decrease).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["duplicate"], json!(true), "{body}");
    assert_eq!(ceiling(pool.clone()).await.0, 2);
}

// ── Renewals reach rights, and bundles that mix the two ─────────────────────

/// A product that delivers a right and no key, priced on `account`.
async fn seed_keyless_priced_product_for(
    pool: &sqlx::PgPool,
    account: &str,
) -> (Uuid, Uuid, String) {
    let short: String = Uuid::new_v4().simple().to_string()[..8].to_string();
    let mut product = Product::new(
        format!("Keyless {short}"),
        format!("keyless-{short}"),
        "1.0.0".to_string(),
    );
    product.issues_key = false;
    product.key_slug = String::new();
    ProductRepository::create(pool, &product)
        .await
        .expect("product");
    let plan = Plan::new("Keyless".to_string(), product.id, "team", 4900);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let price_id = format!("price_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        pool,
        "stripe",
        account,
        product.id,
        product.id,
        plan.id,
        &price_id,
        Some("month"),
        false,
        None,
        Some(4900),
        Some("EUR"),
    )
    .await
    .expect("mapping");
    (product.id, plan.id, price_id)
}

/// The one right an account holds on a product: (plan, expiry, status).
async fn right_on(
    pool: &sqlx::PgPool,
    product: Uuid,
) -> Vec<(Uuid, chrono::DateTime<chrono::Utc>, String)> {
    sqlx::query_as::<_, (Uuid, chrono::DateTime<chrono::Utc>, String)>(
        "SELECT plan_id, expires_at, status FROM usage_rights WHERE product_id = $1",
    )
    .bind(product)
    .fetch_all(pool)
    .await
    .expect("rights")
}

fn stripe_invoice(
    subscription: &str,
    price: &str,
    paid_through: chrono::DateTime<chrono::Utc>,
    payment: Option<&str>,
    metadata: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut object = json!({
        "id": format!("in_{}", Uuid::new_v4().simple()),
        "object": "invoice",
        "subscription": subscription,
        "lines": {"data": [{
            "price": {"id": price},
            "period": {"end": paid_through.timestamp()},
        }]},
    });
    // A paid invoice in this shape always names its payment; a caller that
    // has no use for the name gets one anyway, as Stripe would send it.
    object["payment_intent"] = json!(payment
        .map(str::to_string)
        .unwrap_or_else(|| format!("pi_{}", Uuid::new_v4().simple())));
    if let Some(metadata) = metadata {
        object["subscription_details"] = json!({"metadata": metadata});
    }
    json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "invoice.payment_succeeded",
        "data": {"object": object},
    })
}

/// A subscription that bought a right and no key renews the right: its term
/// moves, its plan follows the invoice's price, and no second right is made.
/// The invoice carries the checkout's metadata, as Stripe's do.
#[tokio::test]
#[serial]
async fn a_rights_only_subscription_renews_and_changes_plan() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, price) = seed_keyless_priced_product_for(&pool, &one).await;
    // A second plan of the same product, on its own price.
    let bigger = Plan::new("Bigger".to_string(), product, "bigger", 9900);
    PlanRepository::create(&pool, &bigger).await.expect("plan");
    let price_bigger = format!("price_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        &pool,
        "stripe",
        &one,
        product,
        product,
        bigger.id,
        &price_bigger,
        Some("month"),
        false,
        None,
        Some(9900),
        Some("EUR"),
    )
    .await
    .expect("mapping");

    let paid = session("rights-renewing");
    let intent = create_checkout_intent(
        &pool,
        "stripe",
        &one,
        "buyer-of-rights",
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
    attach_provider_session(&pool, intent, &paid)
        .await
        .expect("attach");
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    let metadata = json!({"sawabona_intent_id": intent.to_string()});
    let checkout = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": paid,
            "object": "checkout.session",
            "mode": "subscription",
            "subscription": subscription,
            "customer": "cus_rights",
            "metadata": metadata,
        }},
    });
    let (status, body) = deliver_to_tenant(&state, &one, &checkout).await;
    assert_eq!(status, 200, "{body}");
    let granted = right_on(&pool, product).await;
    assert_eq!(granted.len(), 1, "the checkout grants one right");
    assert_eq!(granted[0].0, plan);
    assert_eq!(licenses_for(&pool, product).await, 0, "and no key");
    let first_expiry = granted[0].1;

    // A month later. The invoice names the subscription, the price, the
    // period, and the intent — and it is a renewal, not "already delivered".
    let renewal = stripe_invoice(
        &subscription,
        &price,
        chrono::Utc::now() + chrono::Duration::days(400),
        Some(&format!("pi_{}", Uuid::new_v4().simple())),
        Some(metadata.clone()),
    );
    let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["renewal"], json!(true), "{body}");
    assert_eq!(body["rights_extended"], json!(1), "{body}");
    assert_eq!(body["extended"], json!(0), "{body}");
    let renewed = right_on(&pool, product).await;
    assert_eq!(renewed.len(), 1, "a renewal is not a second right");
    assert!(renewed[0].1 > first_expiry, "the renewal extends the right");
    assert_eq!(renewed[0].2, "active");

    // The same invoice again is a duplicate of itself.
    let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["duplicate"], json!(true), "{body}");

    // An invoice for the other price is a plan change.
    let upgrade = stripe_invoice(
        &subscription,
        &price_bigger,
        chrono::Utc::now() + chrono::Duration::days(430),
        Some(&format!("pi_{}", Uuid::new_v4().simple())),
        Some(metadata),
    );
    let (status, body) = deliver_to_tenant(&state, &one, &upgrade).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["rights_plan_changed"], json!(1), "{body}");
    let moved = right_on(&pool, product).await;
    assert_eq!(moved.len(), 1);
    assert_eq!(
        moved[0].0, bigger.id,
        "the right follows the invoice's plan"
    );
    assert_eq!(licenses_for(&pool, product).await, 0, "still no key");
}

/// A bundle of a key product and a keyless one is one price, one licence and
/// one right. Its renewal reaches both; its end reaches both.
#[tokio::test]
#[serial]
async fn a_mixed_bundle_renews_the_licence_and_the_right_together() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (keyed, keyed_plan) = seed_product_and_plan(&pool).await;
    let (keyless, keyless_plan, _own_price) = seed_keyless_priced_product_for(&pool, &one).await;
    let short: String = Uuid::new_v4().simple().to_string()[..8].to_string();
    let bundle = Product::new(
        format!("Bundle {short}"),
        format!("bundle-{short}"),
        "1.0.0".to_string(),
    );
    ProductRepository::create(&pool, &bundle)
        .await
        .expect("bundle");
    let price = format!("price_{}", Uuid::new_v4().simple());
    for (member, plan) in [(keyed, keyed_plan), (keyless, keyless_plan)] {
        sawabona_core::db::repositories::insert_provider_price_mapping(
            &pool,
            "stripe",
            &one,
            bundle.id,
            member,
            plan,
            &price,
            Some("month"),
            false,
            None,
            Some(9900),
            Some("EUR"),
        )
        .await
        .expect("member mapping");
    }

    let paid = session("mixed-bundle");
    let intent = create_checkout_intent(
        &pool,
        "stripe",
        &one,
        "buyer-of-both",
        None,
        false,
        Some("month"),
        None,
        Some(9900),
        Some("EUR"),
        1,
        &[(keyed, keyed_plan), (keyless, keyless_plan)],
        48,
    )
    .await
    .expect("intent");
    attach_provider_session(&pool, intent, &paid)
        .await
        .expect("attach");
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    let metadata = json!({"sawabona_intent_id": intent.to_string()});
    let checkout = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": paid,
            "object": "checkout.session",
            "mode": "subscription",
            "subscription": subscription,
            "customer": "cus_both",
            "metadata": metadata,
        }},
    });
    let (status, body) = deliver_to_tenant(&state, &one, &checkout).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        licenses_for(&pool, keyed).await,
        1,
        "one licence for the keyed member"
    );
    let rights = right_on(&pool, keyless).await;
    assert_eq!(rights.len(), 1, "one right for the keyless member");
    let license_id = sqlx::query_scalar::<_, Uuid>("SELECT id FROM licenses WHERE product_id = $1")
        .bind(keyed)
        .fetch_one(&pool)
        .await
        .expect("licence");
    let license_before = license_expiry(&pool, license_id).await;
    let right_before = rights[0].1;

    let renewal = stripe_invoice(
        &subscription,
        &price,
        chrono::Utc::now() + chrono::Duration::days(400),
        Some(&format!("pi_{}", Uuid::new_v4().simple())),
        Some(metadata),
    );
    let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["renewal"], json!(true), "{body}");
    assert_eq!(body["extended"], json!(1), "{body}");
    assert_eq!(body["rights_extended"], json!(1), "{body}");
    assert!(license_expiry(&pool, license_id).await > license_before);
    assert!(right_on(&pool, keyless).await[0].1 > right_before);
    assert_eq!(licenses_for(&pool, keyed).await, 1, "minted nothing");
    assert_eq!(right_on(&pool, keyless).await.len(), 1, "granted nothing");

    let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["duplicate"], json!(true), "{body}");

    let ended = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "customer.subscription.deleted",
        "data": {"object": {"id": subscription, "object": "subscription", "status": "canceled"}},
    });
    let (status, body) = deliver_to_tenant(&state, &one, &ended).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(license_status(&pool, license_id).await, "suspended");
    assert_eq!(right_on(&pool, keyless).await[0].2, "suspended");
}

// ── A refunded renewal ──────────────────────────────────────────────────────

/// Refund the twelfth invoice and the twelfth month goes back; the licence
/// stays, on the term it had before. A reversal that arrives before its
/// renewal leaves the renewal extending nothing. Replays change nothing.
#[tokio::test]
#[serial]
async fn a_refunded_renewal_gives_back_the_period_it_paid_for() {
    use sawabona_core::db::repositories::record_license_subscription;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, price) = seed_priced_product_for(&pool, &one).await;
    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let license = seed_funded_license(&pool, &one, product, plan, expiry).await;
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    record_license_subscription(&pool, license, "Stripe", &one, &subscription)
        .await
        .expect("sub");
    let refund_of = |payment: &str| {
        json!({
            "id": format!("evt_{}", Uuid::new_v4()),
            "object": "event",
            "type": "charge.refunded",
            "data": {"object": {
                "id": format!("ch_{}", Uuid::new_v4().simple()),
                "object": "charge",
                "payment_intent": payment,
                "amount": 4900,
                "amount_refunded": 4900,
            }},
        })
    };

    // Renewal, then its refund.
    let payment = format!("pi_{}", Uuid::new_v4().simple());
    let renewal = stripe_invoice(
        &subscription,
        &price,
        chrono::Utc::now() + chrono::Duration::days(33),
        Some(&payment),
        None,
    );
    let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["extended"], json!(1), "{body}");
    let extended_to = license_expiry(&pool, license).await;
    assert!(extended_to > expiry);

    let refund = refund_of(&payment);
    let (status, body) = deliver_to_tenant(&state, &one, &refund).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        license_status(&pool, license).await,
        "active",
        "a refunded renewal is not a refunded purchase: the licence stands"
    );
    assert_eq!(
        license_expiry(&pool, license).await.timestamp(),
        expiry.timestamp(),
        "the refunded month is taken back"
    );

    // Replays, both ways, change nothing.
    let (status, body) = deliver_to_tenant(&state, &one, &refund).await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["duplicate"], json!(true), "{body}");
    assert_eq!(
        license_expiry(&pool, license).await.timestamp(),
        expiry.timestamp()
    );

    // A refund that arrives BEFORE its renewal: the renewal extends nothing,
    // and is acknowledged.
    let early = format!("pi_{}", Uuid::new_v4().simple());
    let (status, body) = deliver_to_tenant(&state, &one, &refund_of(&early)).await;
    assert_eq!(status, 200, "{body}");
    let late = stripe_invoice(
        &subscription,
        &price,
        chrono::Utc::now() + chrono::Duration::days(60),
        Some(&early),
        None,
    );
    let (status, body) = deliver_to_tenant(&state, &one, &late).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], json!("payment_reversed"), "{body}");
    assert_eq!(body["renewal"], json!(false), "{body}");
    assert_eq!(
        license_expiry(&pool, license).await.timestamp(),
        expiry.timestamp(),
        "refunded money extends nothing"
    );
    let (status, body) = deliver_to_tenant(&state, &one, &late).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["duplicate"], json!(true), "{body}");

    // Money nobody reversed still extends: the licence is not stuck.
    let fresh = stripe_invoice(
        &subscription,
        &price,
        chrono::Utc::now() + chrono::Duration::days(90),
        Some(&format!("pi_{}", Uuid::new_v4().simple())),
        None,
    );
    let (status, body) = deliver_to_tenant(&state, &one, &fresh).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["extended"], json!(1), "{body}");
    assert!(license_expiry(&pool, license).await > extended_to);
}

/// A renewal arriving while its reversal is being written waits for it, and
/// then extends nothing. The reversal's transaction is the barrier: it holds
/// the payment's lock, writes itself down, and commits after a pause.
#[tokio::test]
#[serial]
async fn a_renewal_waits_for_the_reversal_that_holds_its_payment() {
    use sawabona_core::db::repositories::record_license_subscription;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, price) = seed_priced_product_for(&pool, &one).await;
    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let license = seed_funded_license(&pool, &one, product, plan, expiry).await;
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    record_license_subscription(&pool, license, "Stripe", &one, &subscription)
        .await
        .expect("sub");
    let payment = format!("pi_{}", Uuid::new_v4().simple());

    let holder = tokio::spawn({
        let pool = pool.clone();
        let one = one.clone();
        let payment = payment.clone();
        async move {
            let mut tx = pool.begin().await.expect("tx");
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
                .bind(sawabona_core::db::repositories::payment_lock_key(
                    "Stripe", &one, &payment,
                ))
                .execute(&mut *tx)
                .await
                .expect("lock");
            sqlx::query(
                "INSERT INTO payment_reversals \
                    (provider, provider_account, purchase_ref, kind, event_id) \
                 VALUES ('Stripe', $1, $2, 'refund', 'evt_held')",
            )
            .bind(&one)
            .bind(&payment)
            .execute(&mut *tx)
            .await
            .expect("record");
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            tx.commit().await.expect("commit");
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;

    let renewal = stripe_invoice(
        &subscription,
        &price,
        chrono::Utc::now() + chrono::Duration::days(33),
        Some(&payment),
        None,
    );
    let started = std::time::Instant::now();
    let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
    let waited = started.elapsed();
    holder.await.expect("holder");

    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], json!("payment_reversed"), "{body}");
    assert!(
        waited >= std::time::Duration::from_millis(500),
        "the renewal must wait for the reversal's lock, not read past it ({waited:?})"
    );
    assert_eq!(
        license_expiry(&pool, license).await.timestamp(),
        expiry.timestamp(),
        "nothing extended for reversed money"
    );
}

// ── A replacement cannot outrun a reversal or a cancellation ────────────────

/// A transfer or a reissue that starts while a reversal of the source's
/// payment is in flight waits for it, and is then refused. A reversal already
/// written, even before the source is revoked, refuses it outright.
#[tokio::test]
#[serial]
async fn a_replacement_waits_for_the_reversal_and_is_refused() {
    use sawabona_core::db::repositories::{record_license_purchase, record_license_subscription};
    use sawabona_core::services::LicenseService;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, _price) = seed_priced_product_for(&pool, &one).await;
    let expiry = chrono::Utc::now() + chrono::Duration::days(30);
    let config = state.config().license.clone();

    let funded = |pool: sqlx::PgPool, one: String| async move {
        let source = seed_funded_license(&pool, &one, product, plan, expiry).await;
        let subscription = format!("sub_{}", Uuid::new_v4().simple());
        let payment = format!("pi_{}", Uuid::new_v4().simple());
        record_license_subscription(&pool, source, "Stripe", &one, &subscription)
            .await
            .expect("sub");
        record_license_purchase(&pool, source, "Stripe", &one, &payment)
            .await
            .expect("purchase");
        (source, payment)
    };

    // The reversal in flight: lock held, reversal recorded, source revoked,
    // commit after a pause — what `handle_payment_reversed` does, slowed down.
    let (source, payment) = funded(pool.clone(), one.clone()).await;
    let holder = tokio::spawn({
        let pool = pool.clone();
        let one = one.clone();
        let payment = payment.clone();
        async move {
            let mut tx = pool.begin().await.expect("tx");
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
                .bind(sawabona_core::db::repositories::payment_lock_key(
                    "Stripe", &one, &payment,
                ))
                .execute(&mut *tx)
                .await
                .expect("lock");
            sqlx::query(
                "INSERT INTO payment_reversals \
                    (provider, provider_account, purchase_ref, kind, event_id) \
                 VALUES ('Stripe', $1, $2, 'refund', 'evt_held')",
            )
            .bind(&one)
            .bind(&payment)
            .execute(&mut *tx)
            .await
            .expect("record");
            sawabona_core::services::catalog::revoke_license(
                &pool,
                source,
                "payment refunded in full",
                None,
            )
            .await
            .expect("revoke");
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            tx.commit().await.expect("commit");
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let started = std::time::Instant::now();
    let outcome = LicenseService::new(pool.clone())
        .transfer(source, "newowner-waits", "sold on", &config)
        .await;
    let waited = started.elapsed();
    holder.await.expect("holder");
    assert!(
        outcome.is_err(),
        "a transfer that raced a reversal must be refused"
    );
    assert!(
        waited >= std::time::Duration::from_millis(500),
        "the transfer must wait for the reversal's lock, not read past it ({waited:?})"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>(
            "SELECT COUNT(*) FROM licenses WHERE product_id = $1 AND status <> 'revoked'",
        )
        .bind(product)
        .fetch_one(&pool)
        .await
        .expect("count"),
        0,
        "no replacement may be left in force"
    );

    // A reversal already recorded, the source not yet revoked: refused on the
    // record alone, by a transfer and by a reissue.
    let (source, payment) = funded(pool.clone(), one.clone()).await;
    sqlx::query(
        "INSERT INTO payment_reversals (provider, provider_account, purchase_ref, kind, event_id) \
         VALUES ('Stripe', $1, $2, 'chargeback', 'evt_recorded')",
    )
    .bind(&one)
    .bind(&payment)
    .execute(&pool)
    .await
    .expect("record");
    let refused = LicenseService::new(pool.clone())
        .transfer(source, "newowner-refused", "sold on", &config)
        .await
        .expect_err("a reversed payment funds no replacement");
    assert!(
        refused.to_string().contains("reversed"),
        "the refusal must say why: {refused}"
    );
    let refused = match sawabona_core::services::catalog::reissue_license(
        &pool, &config, source, false, None,
    )
    .await
    {
        Ok(_) => panic!("a reversed payment funds no reissue either"),
        Err(e) => e,
    };
    assert!(
        refused.to_string().contains("reversed"),
        "the refusal must say why: {refused}"
    );
    assert_eq!(
        license_status(&pool, source).await,
        "active",
        "refusing the replacement does not touch the source; the reversal does"
    );
}

/// A transfer that starts while the subscription is being ended waits for
/// it, and is then refused because its source is suspended.
#[tokio::test]
#[serial]
async fn a_transfer_waits_for_the_cancellation_that_holds_its_subscription() {
    use sawabona_core::db::repositories::record_license_subscription;
    use sawabona_core::services::LicenseService;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, _price) = seed_priced_product_for(&pool, &one).await;
    let expiry = chrono::Utc::now() + chrono::Duration::days(30);
    let source = seed_funded_license(&pool, &one, product, plan, expiry).await;
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    record_license_subscription(&pool, source, "Stripe", &one, &subscription)
        .await
        .expect("sub");

    let holder = tokio::spawn({
        let pool = pool.clone();
        let one = one.clone();
        let subscription = subscription.clone();
        async move {
            let mut tx = pool.begin().await.expect("tx");
            sqlx::query("SELECT pg_advisory_xact_lock(hashtext($1))")
                .bind(sawabona_core::db::repositories::subscription_lock_key(
                    "Stripe",
                    &one,
                    &subscription,
                ))
                .execute(&mut *tx)
                .await
                .expect("lock");
            sawabona_core::db::repositories::suspend_license_for_billing(&pool, source)
                .await
                .expect("suspend");
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            tx.commit().await.expect("commit");
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let started = std::time::Instant::now();
    let outcome = LicenseService::new(pool.clone())
        .transfer(
            source,
            "newowner-cancelled",
            "sold on",
            &state.config().license,
        )
        .await;
    let waited = started.elapsed();
    holder.await.expect("holder");
    assert!(
        outcome.is_err(),
        "the source is suspended by the time the transfer reads it"
    );
    assert!(
        waited >= std::time::Duration::from_millis(500),
        "the transfer must wait for the cancellation's lock ({waited:?})"
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM licenses WHERE product_id = $1")
            .bind(product)
            .fetch_one(&pool)
            .await
            .expect("count"),
        1,
        "no replacement was minted"
    );
}

// ── A plan change states no quantity ────────────────────────────────────────

/// A team of four moves plan on an invoice that states no quantity. The four
/// seats are kept — stored beside the link — and the new ceiling is four times
/// the new plan's allowance. A ceiling with no count beside it stays as it is:
/// nothing is read back off the plan's allowance, which an operator can edit.
#[tokio::test]
#[serial]
async fn a_plan_change_without_a_quantity_keeps_the_seats() {
    use sawabona_core::db::repositories::{record_license_subscription, set_subscription_seats};

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, small, _price_small) = seed_priced_product_for(&pool, &one).await;
    sqlx::query("UPDATE plans SET max_devices = 2 WHERE id = $1")
        .bind(small)
        .execute(&pool)
        .await
        .expect("two machines per seat");
    let mut big = Plan::new("Big".to_string(), product, "big", 9900);
    big.max_devices = Some(3);
    PlanRepository::create(&pool, &big).await.expect("plan");
    let price_big = format!("price_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        &pool,
        "stripe",
        &one,
        product,
        product,
        big.id,
        &price_big,
        Some("month"),
        false,
        None,
        Some(9900),
        Some("EUR"),
    )
    .await
    .expect("mapping");

    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let sized = |cap: i32, seats: Option<i32>| {
        let pool = pool.clone();
        let one = one.clone();
        async move {
            let license = seed_funded_license(&pool, &one, product, small, expiry).await;
            sqlx::query("UPDATE licenses SET max_activations = $2 WHERE id = $1")
                .bind(license)
                .bind(cap)
                .execute(&pool)
                .await
                .expect("cap");
            let subscription = format!("sub_{}", Uuid::new_v4().simple());
            record_license_subscription(&pool, license, "Stripe", &one, &subscription)
                .await
                .expect("sub");
            if let Some(seats) = seats {
                set_subscription_seats(&pool, license, seats)
                    .await
                    .expect("seats");
            }
            (license, subscription)
        }
    };
    let ceiling = |license: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_as::<
                _,
                (
                    Uuid,
                    i32,
                    Option<chrono::DateTime<chrono::Utc>>,
                    Option<i32>,
                ),
            >(
                "SELECT l.plan_id, l.max_activations, l.over_cap_since, s.seats \
                   FROM licenses l JOIN license_subscriptions s ON s.license_id = l.id \
                  WHERE l.id = $1",
            )
            .bind(license)
            .fetch_one(&pool)
            .await
            .expect("ceiling")
        }
    };
    let upgrade = |subscription: &str| {
        stripe_invoice(
            subscription,
            &price_big,
            chrono::Utc::now() + chrono::Duration::days(33),
            None,
            None,
        )
    };

    // Stored: four seats on a two-machine plan, moving to three machines.
    let (stored, subscription) = sized(8, Some(4)).await;
    let invoice = upgrade(&subscription);
    let (status, body) = deliver_to_tenant(&state, &one, &invoice).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["plan_changed"], json!(1), "{body}");
    assert_eq!(
        ceiling(stored).await,
        (big.id, 12, None, Some(4)),
        "four seats x three machines, no grace started, seats kept"
    );
    let (status, body) = deliver_to_tenant(&state, &one, &invoice).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["duplicate"], json!(true), "{body}");
    assert_eq!(ceiling(stored).await.1, 12);

    // Before the count was kept: a ceiling of eight, and no count. The plan
    // moves and the ceiling stays — eight is not read as "four seats on two
    // machines", because the plan's allowance is a row somebody can edit.
    let (legacy, subscription) = sized(8, None).await;
    let (status, body) = deliver_to_tenant(&state, &one, &upgrade(&subscription)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(ceiling(legacy).await, (big.id, 8, None, None));

    // A ceiling that is nobody's multiple — set by hand — the same way.
    // Never one seat.
    let (by_hand, subscription) = sized(7, None).await;
    let (status, body) = deliver_to_tenant(&state, &one, &upgrade(&subscription)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["plan_changed"], json!(1), "{body}");
    assert_eq!(ceiling(by_hand).await, (big.id, 7, None, None));
}

// ── What a payment did is what its reversal undoes ──────────────────────────
//
// Every renewal, upgrade and seat change writes down the terms it found and
// the terms it left, beside its payment. A reversal of that payment puts the
// grant on the terms the payments still standing owe it — recomputed, never
// restored from the previous aggregate. The same model `store_paid_transactions`
// keeps for the app stores, and the tests below are its mirror: both refund
// orders, replays, a shorter period nobody refunded, and a licence and a right
// ending on the same date.

fn refund_of(payment: &str) -> serde_json::Value {
    json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "charge.refunded",
        "data": {"object": {
            "id": format!("ch_{}", Uuid::new_v4().simple()),
            "object": "charge",
            "payment_intent": payment,
            "amount": 4900,
            "amount_refunded": 4900,
        }},
    })
}

/// A renewal invoice that states how many seats it bills.
fn stripe_invoice_for_seats(
    subscription: &str,
    price: &str,
    paid_through: chrono::DateTime<chrono::Utc>,
    payment: &str,
    seats: i64,
) -> serde_json::Value {
    let mut invoice = stripe_invoice(subscription, price, paid_through, Some(payment), None);
    invoice["data"]["object"]["lines"]["data"][0]["quantity"] = json!(seats);
    invoice
}

/// (plan, ceiling, stored seats, expiry) of a licence.
async fn license_terms(
    pool: &sqlx::PgPool,
    id: Uuid,
) -> (Uuid, i32, Option<i32>, chrono::DateTime<chrono::Utc>) {
    sqlx::query_as::<_, (Uuid, i32, Option<i32>, chrono::DateTime<chrono::Utc>)>(
        "SELECT l.plan_id, l.max_activations, s.seats, l.expires_at \
           FROM licenses l LEFT JOIN license_subscriptions s ON s.license_id = l.id \
          WHERE l.id = $1",
    )
    .bind(id)
    .fetch_one(pool)
    .await
    .expect("terms")
}

/// A keyless product bought on a subscription: the right it granted, with a
/// second plan on a second price for the upgrade tests.
///
/// (product, plan, price, bigger plan, its price, subscription, metadata)
async fn rights_subscription(
    state: &AppState,
    pool: &sqlx::PgPool,
    account: &str,
) -> (Uuid, Uuid, String, Uuid, String, String, serde_json::Value) {
    let (product, plan, price) = seed_keyless_priced_product_for(pool, account).await;
    let bigger = Plan::new("Bigger".to_string(), product, "bigger", 9900);
    PlanRepository::create(pool, &bigger).await.expect("plan");
    let price_bigger = format!("price_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        pool,
        "stripe",
        account,
        product,
        product,
        bigger.id,
        &price_bigger,
        Some("month"),
        false,
        None,
        Some(9900),
        Some("EUR"),
    )
    .await
    .expect("mapping");
    let paid = session("rights-terms");
    let intent = create_checkout_intent(
        pool,
        "stripe",
        account,
        "buyer-of-rights",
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
    attach_provider_session(pool, intent, &paid)
        .await
        .expect("attach");
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    let metadata = json!({"sawabona_intent_id": intent.to_string()});
    let checkout = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": paid,
            "object": "checkout.session",
            "mode": "subscription",
            "subscription": subscription,
            "customer": "cus_rights",
            "metadata": metadata,
        }},
    });
    let (status, body) = deliver_to_tenant(state, account, &checkout).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(right_on(pool, product).await.len(), 1);
    (
        product,
        plan,
        price,
        bigger.id,
        price_bigger,
        subscription,
        metadata,
    )
}

/// Two renewals paid, then both refunded — in either order, with replays, and
/// with a shorter period paid in between. What is left is what was paid for,
/// and a licence and a right end on the same date.
#[tokio::test]
#[serial]
async fn two_renewals_refunded_in_either_order_leave_what_was_paid() {
    use sawabona_core::db::repositories::record_license_subscription;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, price) = seed_priced_product_for(&pool, &one).await;
    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let first = chrono::Utc::now() + chrono::Duration::days(33);
    let second = chrono::Utc::now() + chrono::Duration::days(63);
    let shorter = chrono::Utc::now() + chrono::Duration::days(40);

    let subscribed = |pool: sqlx::PgPool, one: String| async move {
        let license = seed_funded_license(&pool, &one, product, plan, expiry).await;
        let subscription = format!("sub_{}", Uuid::new_v4().simple());
        record_license_subscription(&pool, license, "Stripe", &one, &subscription)
            .await
            .expect("sub");
        (license, subscription)
    };
    let renew = |subscription: &str, through: chrono::DateTime<chrono::Utc>| {
        let payment = format!("pi_{}", Uuid::new_v4().simple());
        (
            stripe_invoice(subscription, &price, through, Some(&payment), None),
            payment,
        )
    };

    // ── Newest refunded first, then the older ──────────────────────────
    let (license, subscription) = subscribed(pool.clone(), one.clone()).await;
    let (r1, p1) = renew(&subscription, first);
    let (r2, p2) = renew(&subscription, second);
    let (status, body) = deliver_to_tenant(&state, &one, &r1).await;
    assert_eq!(status, 200, "{body}");
    let after_first = license_expiry(&pool, license).await;
    let (status, body) = deliver_to_tenant(&state, &one, &r2).await;
    assert_eq!(status, 200, "{body}");
    let after_second = license_expiry(&pool, license).await;
    assert!(after_second > after_first && after_first > expiry);

    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&p2)).await;
    assert_eq!(status, 200);
    assert_eq!(
        license_expiry(&pool, license).await,
        after_first,
        "the second month goes back; the first is still paid"
    );
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&p1)).await;
    assert_eq!(status, 200);
    assert_eq!(
        license_expiry(&pool, license).await.timestamp(),
        expiry.timestamp(),
        "both months gone: the delivery's term is what is left"
    );
    assert_eq!(license_status(&pool, license).await, "active");
    let licence_final = license_expiry(&pool, license).await;

    // ── Oldest refunded first, then the newer ──────────────────────────
    let (license, subscription) = subscribed(pool.clone(), one.clone()).await;
    let (r1, p1) = renew(&subscription, first);
    let (r2, p2) = renew(&subscription, second);
    let (status, _) = deliver_to_tenant(&state, &one, &r1).await;
    assert_eq!(status, 200);
    let (status, _) = deliver_to_tenant(&state, &one, &r2).await;
    assert_eq!(status, 200);
    let after_second = license_expiry(&pool, license).await;

    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&p1)).await;
    assert_eq!(status, 200);
    assert_eq!(
        license_expiry(&pool, license).await,
        after_second,
        "the second payment reaches further and was not refunded — nothing moves"
    );
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&p2)).await;
    assert_eq!(status, 200);
    assert_eq!(
        license_expiry(&pool, license).await.timestamp(),
        expiry.timestamp(),
        "the first month was ALREADY refunded: its expiry is not restored"
    );
    // Replays of either refund change nothing.
    for refund in [refund_of(&p1), refund_of(&p2)] {
        let (status, _) = deliver_to_tenant(&state, &one, &refund).await;
        assert_eq!(status, 200);
        assert_eq!(
            license_expiry(&pool, license).await.timestamp(),
            expiry.timestamp()
        );
    }

    // ── A shorter period paid later, not refunded ──────────────────────
    let (license, subscription) = subscribed(pool.clone(), one.clone()).await;
    let (r1, _p1) = renew(&subscription, first);
    let (r2, p2) = renew(&subscription, second);
    let (r3, _p3) = renew(&subscription, shorter);
    for invoice in [&r1, &r2, &r3] {
        let (status, _) = deliver_to_tenant(&state, &one, invoice).await;
        assert_eq!(status, 200);
    }
    let after_second = license_expiry(&pool, license).await;
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&p2)).await;
    assert_eq!(status, 200);
    let left = license_expiry(&pool, license).await;
    assert!(
        left < after_second && left > after_first,
        "the furthest unrefunded payment decides: the shorter third, not the first ({left})"
    );

    // ── The same two refunds on a right, in the first order ────────────
    let (product, _plan, price, _bigger, _price_bigger, subscription, metadata) =
        rights_subscription(&state, &pool, &one).await;
    let right_expiry = |pool: sqlx::PgPool| async move { right_on(&pool, product).await[0].1 };
    // The same baseline as the licence's — on the right, and on the row its
    // delivery wrote: the ledger is what a refund recomputes from, and a
    // delivery that says it paid for a month is owed that month.
    sqlx::query("UPDATE usage_rights SET expires_at = $2 WHERE product_id = $1")
        .bind(product)
        .bind(expiry)
        .execute(&pool)
        .await
        .expect("baseline");
    sqlx::query(
        "UPDATE payment_terms SET expires_after = $2 \
          WHERE grant_kind = 'right' AND created_grant \
            AND grant_id = (SELECT id FROM usage_rights WHERE product_id = $1)",
    )
    .bind(product)
    .bind(expiry)
    .execute(&pool)
    .await
    .expect("baseline on the ledger");
    let renew_right = |through: chrono::DateTime<chrono::Utc>| {
        let payment = format!("pi_{}", Uuid::new_v4().simple());
        (
            stripe_invoice(
                &subscription,
                &price,
                through,
                Some(&payment),
                Some(metadata.clone()),
            ),
            payment,
        )
    };
    let (r1, p1) = renew_right(first);
    let (r2, p2) = renew_right(second);
    let (status, body) = deliver_to_tenant(&state, &one, &r1).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["rights_extended"], json!(1), "{body}");
    let right_after_first = right_expiry(pool.clone()).await;
    let (status, _) = deliver_to_tenant(&state, &one, &r2).await;
    assert_eq!(status, 200);
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&p2)).await;
    assert_eq!(status, 200);
    assert_eq!(right_expiry(pool.clone()).await, right_after_first);
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&p1)).await;
    assert_eq!(status, 200);
    let right_final = right_expiry(pool.clone()).await;
    assert_eq!(right_on(&pool, product).await[0].2, "active");
    assert_eq!(
        right_final.timestamp(),
        licence_final.timestamp(),
        "a licence and a right paid and refunded alike end on the same date"
    );
}

/// An upgrade that extended nothing, refunded: its plan and its seats go
/// back, the month another payment bought stays. A seat increase, refunded:
/// the seats go back. Then the month itself, refunded: the delivery's term is
/// what is left. The same for a right's plan.
#[tokio::test]
#[serial]
async fn a_refunded_upgrade_gives_back_its_plan_and_its_seats() {
    use sawabona_core::db::repositories::{record_license_subscription, set_subscription_seats};

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, small, price_small) = seed_priced_product_for(&pool, &one).await;
    sqlx::query("UPDATE plans SET max_devices = 2 WHERE id = $1")
        .bind(small)
        .execute(&pool)
        .await
        .expect("two machines per seat");
    let mut big = Plan::new("Big".to_string(), product, "big", 9900);
    big.max_devices = Some(3);
    PlanRepository::create(&pool, &big).await.expect("plan");
    let price_big = format!("price_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        &pool,
        "stripe",
        &one,
        product,
        product,
        big.id,
        &price_big,
        Some("month"),
        false,
        None,
        Some(9900),
        Some("EUR"),
    )
    .await
    .expect("mapping");

    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let license = seed_funded_license(&pool, &one, product, small, expiry).await;
    sqlx::query("UPDATE licenses SET max_activations = 8 WHERE id = $1")
        .bind(license)
        .execute(&pool)
        .await
        .expect("cap");
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    record_license_subscription(&pool, license, "Stripe", &one, &subscription)
        .await
        .expect("sub");
    set_subscription_seats(&pool, license, 4)
        .await
        .expect("seats");

    // The month, paid.
    let through = chrono::Utc::now() + chrono::Duration::days(33);
    let month = format!("pi_{}", Uuid::new_v4().simple());
    let (status, body) = deliver_to_tenant(
        &state,
        &one,
        &stripe_invoice(&subscription, &price_small, through, Some(&month), None),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (plan, cap, seats, paid_through) = license_terms(&pool, license).await;
    assert_eq!((plan, cap, seats), (small, 8, Some(4)));
    assert!(paid_through > expiry);

    // An upgrade for the same period: the plan moves, the term does not.
    let upgrade = format!("pi_{}", Uuid::new_v4().simple());
    let (status, body) = deliver_to_tenant(
        &state,
        &one,
        &stripe_invoice(&subscription, &price_big, through, Some(&upgrade), None),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["plan_changed"], json!(1), "{body}");
    assert_eq!(body["extended"], json!(0), "{body}");
    assert_eq!(
        license_terms(&pool, license).await,
        (big.id, 12, Some(4), paid_through)
    );

    // Refunded: the plan and its ceiling go back; the month is still paid.
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&upgrade)).await;
    assert_eq!(status, 200);
    assert_eq!(
        license_terms(&pool, license).await,
        (small, 8, Some(4), paid_through),
        "a refunded upgrade gives back its plan although it extended nothing"
    );
    assert_eq!(license_status(&pool, license).await, "active");

    // Two more seats on the same plan, for the same period; then refunded.
    let more = format!("pi_{}", Uuid::new_v4().simple());
    let (status, body) = deliver_to_tenant(
        &state,
        &one,
        &stripe_invoice_for_seats(&subscription, &price_small, through, &more, 6),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["seats_resized"], json!(1), "{body}");
    assert_eq!(
        license_terms(&pool, license).await,
        (small, 12, Some(6), paid_through)
    );
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&more)).await;
    assert_eq!(status, 200);
    assert_eq!(
        license_terms(&pool, license).await,
        (small, 8, Some(4), paid_through),
        "the refunded seats go back"
    );

    // The month itself, refunded last: the delivery's term, plan and seats.
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&month)).await;
    assert_eq!(status, 200);
    let (plan, cap, seats, left) = license_terms(&pool, license).await;
    assert_eq!((plan, cap, seats), (small, 8, Some(4)));
    assert_eq!(left.timestamp(), expiry.timestamp());

    // The same upgrade on a right.
    let (product, plan, price, bigger, price_bigger, subscription, metadata) =
        rights_subscription(&state, &pool, &one).await;
    let month = format!("pi_{}", Uuid::new_v4().simple());
    let (status, body) = deliver_to_tenant(
        &state,
        &one,
        &stripe_invoice(
            &subscription,
            &price,
            through,
            Some(&month),
            Some(metadata.clone()),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let paid_through = right_on(&pool, product).await[0].1;
    let upgrade = format!("pi_{}", Uuid::new_v4().simple());
    let (status, body) = deliver_to_tenant(
        &state,
        &one,
        &stripe_invoice(
            &subscription,
            &price_bigger,
            through,
            Some(&upgrade),
            Some(metadata.clone()),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["rights_plan_changed"], json!(1), "{body}");
    assert_eq!(right_on(&pool, product).await[0].0, bigger);
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&upgrade)).await;
    assert_eq!(status, 200);
    let after = right_on(&pool, product).await;
    assert_eq!(
        (after[0].0, after[0].1, after[0].2.as_str()),
        (plan, paid_through, "active"),
        "the right's refunded upgrade gives back its plan and keeps the paid month"
    );
}

/// A replacement — transferred or reissued — inherits every payment's terms,
/// so a renewal refunded after the replacement takes its month back from the
/// key that now holds it. And a transfer that races the refund waits for it.
#[tokio::test]
#[serial]
async fn a_replacement_inherits_the_terms_of_its_source() {
    use sawabona_core::db::repositories::{
        apply_owed_license_terms_in_tx, lock_funding_in_tx, payment_lock_key,
        record_license_purchase, record_license_subscription, record_payment_reversal_in_tx,
        subscription_lock_key,
    };
    use sawabona_core::services::LicenseService;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, price) = seed_priced_product_for(&pool, &one).await;
    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let config = state.config().license.clone();

    let renewed = |pool: sqlx::PgPool, one: String, state: AppState, price: String| async move {
        let source = seed_funded_license(&pool, &one, product, plan, expiry).await;
        let subscription = format!("sub_{}", Uuid::new_v4().simple());
        record_license_subscription(&pool, source, "Stripe", &one, &subscription)
            .await
            .expect("sub");
        record_license_purchase(
            &pool,
            source,
            "Stripe",
            &one,
            &format!("pi_{}", Uuid::new_v4().simple()),
        )
        .await
        .expect("purchase");
        let payment = format!("pi_{}", Uuid::new_v4().simple());
        let (status, body) = deliver_to_tenant(
            &state,
            &one,
            &stripe_invoice(
                &subscription,
                &price,
                chrono::Utc::now() + chrono::Duration::days(33),
                Some(&payment),
                None,
            ),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(license_expiry(&pool, source).await > expiry);
        (source, subscription, payment)
    };

    // Transferred, then the renewal refunded.
    let (source, _, payment) =
        renewed(pool.clone(), one.clone(), state.clone(), price.clone()).await;
    let moved = LicenseService::new(pool.clone())
        .transfer(source, "newowner-renewed", "sold on", &config)
        .await
        .expect("transfer");
    let replacement = moved.new_license.id;
    assert!(license_expiry(&pool, replacement).await > expiry);
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&payment)).await;
    assert_eq!(status, 200);
    assert_eq!(
        license_expiry(&pool, replacement).await.timestamp(),
        expiry.timestamp(),
        "the refunded month is taken from the key that holds it now"
    );
    assert_eq!(license_status(&pool, replacement).await, "active");
    assert_eq!(license_status(&pool, source).await, "revoked");

    // Reissued — the source stays — then the renewal refunded: both lose it.
    let (source, _, payment) =
        renewed(pool.clone(), one.clone(), state.clone(), price.clone()).await;
    let reissued =
        sawabona_core::services::catalog::reissue_license(&pool, &config, source, false, None)
            .await
            .expect("reissue")
            .license
            .id;
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&payment)).await;
    assert_eq!(status, 200);
    for id in [source, reissued] {
        assert_eq!(
            license_expiry(&pool, id).await.timestamp(),
            expiry.timestamp()
        );
        assert_eq!(license_status(&pool, id).await, "active");
    }

    // A transfer that starts while the renewal's refund is being applied
    // waits for it, and its replacement carries the recomputed term.
    let (source, subscription, payment) =
        renewed(pool.clone(), one.clone(), state.clone(), price.clone()).await;
    let holder = tokio::spawn({
        let pool = pool.clone();
        let one = one.clone();
        let payment = payment.clone();
        let subscription = subscription.clone();
        async move {
            let mut tx = pool.begin().await.expect("tx");
            record_payment_reversal_in_tx(&mut tx, "Stripe", &one, &payment, "refund", "evt_held")
                .await
                .expect("record");
            lock_funding_in_tx(
                &mut tx,
                &[subscription_lock_key("Stripe", &one, &subscription)],
            )
            .await
            .expect("lock");
            let _ = payment_lock_key("Stripe", &one, &payment);
            apply_owed_license_terms_in_tx(&mut tx, source)
                .await
                .expect("recompute");
            tokio::time::sleep(std::time::Duration::from_millis(800)).await;
            tx.commit().await.expect("commit");
        }
    });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let started = std::time::Instant::now();
    let moved = LicenseService::new(pool.clone())
        .transfer(source, "newowner-racing", "sold on", &config)
        .await
        .expect("a refunded renewal does not refuse a transfer; a refunded purchase does");
    let waited = started.elapsed();
    holder.await.expect("holder");
    assert!(
        waited >= std::time::Duration::from_millis(500),
        "the transfer must wait for the reversal's subscription lock ({waited:?})"
    );
    assert_eq!(
        license_expiry(&pool, moved.new_license.id)
            .await
            .timestamp(),
        expiry.timestamp(),
        "the replacement was copied from the recomputed source"
    );
    // And a replay of the refund through the handler finds the replacement's
    // inherited terms already reversed: nothing more to take.
    let (status, _) = deliver_to_tenant(&state, &one, &refund_of(&payment)).await;
    assert_eq!(status, 200);
    assert_eq!(
        license_expiry(&pool, moved.new_license.id)
            .await
            .timestamp(),
        expiry.timestamp()
    );
}

/// A licence sized before seat counts were kept, on a plan whose allowance an
/// operator has since changed, moves plan on a quantity-less invoice: its
/// ceiling is not re-derived from the edited plan, and no count is invented.
#[tokio::test]
#[serial]
async fn a_legacy_licence_keeps_its_paid_seats_when_the_old_plan_changed() {
    use sawabona_core::db::repositories::record_license_subscription;

    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, small, _price_small) = seed_priced_product_for(&pool, &one).await;
    sqlx::query("UPDATE plans SET max_devices = 2 WHERE id = $1")
        .bind(small)
        .execute(&pool)
        .await
        .expect("two machines per seat");
    let mut big = Plan::new("Big".to_string(), product, "big", 9900);
    big.max_devices = Some(3);
    PlanRepository::create(&pool, &big).await.expect("plan");
    let price_big = format!("price_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        &pool,
        "stripe",
        &one,
        product,
        product,
        big.id,
        &price_big,
        Some("month"),
        false,
        None,
        Some(9900),
        Some("EUR"),
    )
    .await
    .expect("mapping");

    // Four seats bought on two machines each: a ceiling of eight, and no
    // count stored — the link predates the column.
    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let license = seed_funded_license(&pool, &one, product, small, expiry).await;
    sqlx::query("UPDATE licenses SET max_activations = 8 WHERE id = $1")
        .bind(license)
        .execute(&pool)
        .await
        .expect("cap");
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    record_license_subscription(&pool, license, "Stripe", &one, &subscription)
        .await
        .expect("sub");
    // The operator then doubles the small plan's allowance. Read off the
    // edited plan, eight activations would now "be" two seats — and the big
    // plan would be sized to six, cutting two paid seats.
    sqlx::query("UPDATE plans SET max_devices = 4 WHERE id = $1")
        .bind(small)
        .execute(&pool)
        .await
        .expect("edited");

    let (status, body) = deliver_to_tenant(
        &state,
        &one,
        &stripe_invoice(
            &subscription,
            &price_big,
            chrono::Utc::now() + chrono::Duration::days(33),
            Some(&format!("pi_{}", Uuid::new_v4().simple())),
            None,
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["plan_changed"], json!(1), "{body}");
    let (plan, cap, seats, _) = license_terms(&pool, license).await;
    assert_eq!(
        (plan, cap, seats),
        (big.id, 8, None),
        "the plan moves, the paid ceiling stays, and no seat count is guessed"
    );
}

// ── One connection per lifecycle event ──────────────────────────────────────

/// Every lifecycle handler does its work on one connection. With a pool of
/// exactly one, a handler that held it and asked for a second would wait for
/// the acquire timeout and answer 503; each of these answers 200 inside it.
#[tokio::test]
#[serial]
async fn a_lifecycle_event_needs_one_connection() {
    use sawabona_core::db::repositories::{record_license_purchase, record_license_subscription};

    // Seeded through an ordinary pool; the events go through a pool of one.
    let wide = test_state().await;
    let pool = wide.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, small, price_small) = seed_priced_product_for(&pool, &one).await;
    let big = Plan::new("Big".to_string(), product, "big", 9900);
    PlanRepository::create(&pool, &big).await.expect("plan");
    let price_big = format!("price_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        &pool,
        "stripe",
        &one,
        product,
        product,
        big.id,
        &price_big,
        Some("month"),
        false,
        None,
        Some(9900),
        Some("EUR"),
    )
    .await
    .expect("mapping");
    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let license = seed_funded_license(&pool, &one, product, small, expiry).await;
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    let purchase = format!("pi_{}", Uuid::new_v4().simple());
    record_license_subscription(&pool, license, "Stripe", &one, &subscription)
        .await
        .expect("sub");
    record_license_purchase(&pool, license, "Stripe", &one, &purchase)
        .await
        .expect("purchase");
    let (right_product, _plan, right_price, _bigger, right_price_bigger, right_sub, metadata) =
        rights_subscription(&wide, &pool, &one).await;

    let narrow = test_state_with(|c| {
        c.database.max_connections = 1;
        c.database.connection_timeout = 3;
    })
    .await;
    let through = chrono::Utc::now() + chrono::Duration::days(33);

    // A renewal that also changes plan, on a licence.
    let renewal = format!("pi_{}", Uuid::new_v4().simple());
    let (status, body) = deliver_to_tenant(
        &narrow,
        &one,
        &stripe_invoice(&subscription, &price_big, through, Some(&renewal), None),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["plan_changed"], json!(1), "{body}");
    // A renewal that also changes plan, on a right.
    let (status, body) = deliver_to_tenant(
        &narrow,
        &one,
        &stripe_invoice(
            &right_sub,
            &right_price_bigger,
            through,
            Some(&format!("pi_{}", Uuid::new_v4().simple())),
            Some(metadata.clone()),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["rights_plan_changed"], json!(1), "{body}");
    // A plain renewal back on the first price, so the refund below has a
    // plan to put back.
    let (status, body) = deliver_to_tenant(
        &narrow,
        &one,
        &stripe_invoice(
            &right_sub,
            &right_price,
            through,
            Some(&format!("pi_{}", Uuid::new_v4().simple())),
            Some(metadata),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let _ = price_small;
    // The renewal refunded: terms recomputed.
    let (status, body) = deliver_to_tenant(&narrow, &one, &refund_of(&renewal)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(license_terms(&pool, license).await.0, small);
    // The subscription ended: suspended, rights included.
    let ended = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "customer.subscription.deleted",
        "data": {"object": {"id": subscription, "object": "subscription", "status": "canceled"}},
    });
    let (status, body) = deliver_to_tenant(&narrow, &one, &ended).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(license_status(&pool, license).await, "suspended");
    let ended = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "customer.subscription.deleted",
        "data": {"object": {"id": right_sub, "object": "subscription", "status": "canceled"}},
    });
    let (status, body) = deliver_to_tenant(&narrow, &one, &ended).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(right_on(&pool, right_product).await[0].2, "suspended");
    // The purchase refunded: revoked.
    let (status, body) = deliver_to_tenant(&narrow, &one, &refund_of(&purchase)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(license_status(&pool, license).await, "revoked");
}

/// As many lifecycle events in flight as the pool has connections, all at
/// once: every one of them finishes, none waits for a connection another
/// holds.
#[tokio::test]
#[serial]
async fn concurrent_lifecycle_events_fill_the_pool_and_still_finish() {
    use sawabona_core::db::repositories::{record_license_purchase, record_license_subscription};

    const POOL: u32 = 3;
    let wide = test_state().await;
    let pool = wide.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, price) = seed_priced_product_for(&pool, &one).await;
    let expiry = chrono::Utc::now() + chrono::Duration::days(3);
    let mut funded = Vec::new();
    for _ in 0..POOL {
        let license = seed_funded_license(&pool, &one, product, plan, expiry).await;
        let subscription = format!("sub_{}", Uuid::new_v4().simple());
        let purchase = format!("pi_{}", Uuid::new_v4().simple());
        record_license_subscription(&pool, license, "Stripe", &one, &subscription)
            .await
            .expect("sub");
        record_license_purchase(&pool, license, "Stripe", &one, &purchase)
            .await
            .expect("purchase");
        funded.push((license, subscription, purchase));
    }
    let narrow = test_state_with(|c| {
        c.database.max_connections = POOL;
        c.database.connection_timeout = 3;
    })
    .await;
    let through = chrono::Utc::now() + chrono::Duration::days(33);

    let all_at_once = |payloads: Vec<serde_json::Value>| {
        let narrow = narrow.clone();
        let one = one.clone();
        async move {
            // Driven together on this thread — an actix test service is not
            // `Send` — which is enough: every wait below is a database wait,
            // and a handler holding a connection while another waits for it
            // is what this measures.
            futures::future::join_all(
                payloads
                    .iter()
                    .map(|payload| deliver_to_tenant(&narrow, &one, payload)),
            )
            .await
        }
    };

    // Renewals, one per subscription, together.
    let renewals: Vec<String> = (0..POOL)
        .map(|_| format!("pi_{}", Uuid::new_v4().simple()))
        .collect();
    let started = std::time::Instant::now();
    let answers = all_at_once(
        funded
            .iter()
            .zip(&renewals)
            .map(|((_, subscription, _), payment)| {
                stripe_invoice(subscription, &price, through, Some(payment), None)
            })
            .collect(),
    )
    .await;
    for (status, body) in &answers {
        assert_eq!(*status, 200, "{body}");
        assert_eq!(body["extended"], json!(1), "{body}");
    }
    // Their refunds, together.
    let answers = all_at_once(renewals.iter().map(|p| refund_of(p)).collect()).await;
    for (status, body) in &answers {
        assert_eq!(*status, 200, "{body}");
    }
    for (license, _, _) in &funded {
        assert_eq!(
            license_expiry(&pool, *license).await.timestamp(),
            expiry.timestamp()
        );
    }
    // The purchases, together: revocations.
    let answers = all_at_once(funded.iter().map(|(_, _, p)| refund_of(p)).collect()).await;
    for (status, body) in &answers {
        assert_eq!(*status, 200, "{body}");
    }
    for (license, _, _) in &funded {
        assert_eq!(license_status(&pool, *license).await, "revoked");
    }
    assert!(
        started.elapsed() < std::time::Duration::from_secs(9),
        "nine events on three connections must not wait on an acquire timeout ({:?})",
        started.elapsed()
    );
}

/// Unsets the provider base URL when the test ends, however it ends: a
/// failed assertion must not leave the next test talking to a dead mock.
struct ProviderUrl;
impl ProviderUrl {
    fn point_at(url: &str) -> Self {
        std::env::set_var("SAWABONA_PAYMENT__STRIPE__BASE_URL", url);
        ProviderUrl
    }
}
impl Drop for ProviderUrl {
    fn drop(&mut self) {
        std::env::remove_var("SAWABONA_PAYMENT__STRIPE__BASE_URL");
    }
}

/// Which of Stripe's two invoice shapes an event and the invoice behind it
/// come in. Before API version `2025-03-31.basil` the invoice names its
/// payment (`payment_intent`); from basil it does not, the Invoice Payment
/// objects do, and the subscription and the price moved under `parent` and
/// `pricing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InvoiceShape {
    Legacy,
    Basil,
}

/// A subscription checkout as Stripe sends it: the session names the invoice
/// it opened and NO payment intent — the money was taken on that invoice.
struct SubscriptionSession {
    checkout: serde_json::Value,
    session: String,
    invoice: String,
    subscription: String,
    metadata: serde_json::Value,
}

async fn subscription_session(
    pool: &sqlx::PgPool,
    account: &str,
    buyer: &str,
    product: Uuid,
    plan: Uuid,
) -> SubscriptionSession {
    let paid = session("first-payment");
    let intent = create_checkout_intent(
        pool,
        "stripe",
        account,
        buyer,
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
    attach_provider_session(pool, intent, &paid)
        .await
        .expect("attach");
    let subscription = format!("sub_{}", Uuid::new_v4().simple());
    let invoice = format!("in_{}", Uuid::new_v4().simple());
    let metadata = json!({"sawabona_intent_id": intent.to_string()});
    let checkout = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": paid,
            "object": "checkout.session",
            "mode": "subscription",
            "payment_status": "paid",
            "payment_intent": null,
            "invoice": invoice,
            "subscription": subscription,
            "customer": "cus_first_payment",
            "metadata": metadata,
        }},
    });
    SubscriptionSession {
        checkout,
        session: paid,
        invoice,
        subscription,
        metadata,
    }
}

/// Stripe's answers about an invoice in the current shape: the invoice
/// itself with NO `payment_intent` field, and the Invoice Payment objects
/// that settled it — one per payment, none for an invoice that took no money.
async fn mock_basil_invoice(
    provider_api: &wiremock::MockServer,
    invoice: &str,
    subscription: &str,
    amount_paid: i64,
    payments: &[&str],
) {
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, ResponseTemplate};

    Mock::given(method("GET"))
        .and(path(format!("/v1/invoices/{invoice}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": invoice,
            "object": "invoice",
            "status": "paid",
            "amount_paid": amount_paid,
            "parent": {
                "type": "subscription_details",
                "subscription_details": {"subscription": subscription},
            },
        })))
        .mount(provider_api)
        .await;
    let data: Vec<serde_json::Value> = payments
        .iter()
        .map(|p| {
            json!({
                "id": format!("inpay_{}", Uuid::new_v4().simple()),
                "object": "invoice_payment",
                "invoice": invoice,
                "status": "paid",
                "amount_paid": amount_paid,
                "payment": {"type": "payment_intent", "payment_intent": p},
            })
        })
        .collect();
    Mock::given(method("GET"))
        .and(path("/v1/invoice_payments"))
        .and(query_param("invoice", invoice))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list",
            "url": "/v1/invoice_payments",
            "has_more": false,
            "data": data,
        })))
        .mount(provider_api)
        .await;
}

/// An `invoice.payment_succeeded` event in the current shape: no
/// `payment_intent`, the subscription under `parent`, the price under
/// `pricing`.
fn basil_invoice(
    subscription: &str,
    price: &str,
    paid_through: chrono::DateTime<chrono::Utc>,
    metadata: Option<serde_json::Value>,
) -> serde_json::Value {
    json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "invoice.payment_succeeded",
        "data": {"object": {
            "id": format!("in_{}", Uuid::new_v4().simple()),
            "object": "invoice",
            "status": "paid",
            "amount_paid": 4900,
            "parent": {
                "type": "subscription_details",
                "subscription_details": {
                    "subscription": subscription,
                    "metadata": metadata.unwrap_or_else(|| json!({})),
                },
            },
            "lines": {"data": [{
                "pricing": {"type": "price_details", "price_details": {"price": price}},
                "period": {"end": paid_through.timestamp()},
            }]},
        }},
    })
}

/// A renewal invoice in either shape, with the mock ready to answer for it
/// where the shape needs asking. Returns the event and its payment.
async fn renewal_invoice(
    provider_api: &wiremock::MockServer,
    shape: InvoiceShape,
    subscription: &str,
    price: &str,
    paid_through: chrono::DateTime<chrono::Utc>,
) -> (serde_json::Value, String) {
    let payment = format!("pi_{}", Uuid::new_v4().simple());
    let event = match shape {
        InvoiceShape::Legacy => {
            stripe_invoice(subscription, price, paid_through, Some(&payment), None)
        }
        InvoiceShape::Basil => {
            let event = basil_invoice(subscription, price, paid_through, None);
            let invoice = event["data"]["object"]["id"].as_str().unwrap().to_string();
            mock_basil_invoice(provider_api, &invoice, subscription, 4900, &[&payment]).await;
            event
        }
    };
    (event, payment)
}

/// A subscription checkout and its first invoice, in one shape: the session
/// names the invoice and no payment; the invoice's own event carries the
/// payment (legacy) or names only the invoice (basil). The mock is ready to
/// answer for the invoice either way.
struct SubscriptionCheckout {
    checkout: serde_json::Value,
    first_invoice: serde_json::Value,
    payment: String,
    subscription: String,
}

#[allow(clippy::too_many_arguments)]
async fn subscription_checkout(
    pool: &sqlx::PgPool,
    provider_api: &wiremock::MockServer,
    account: &str,
    buyer: &str,
    product: Uuid,
    plan: Uuid,
    price: &str,
    shape: InvoiceShape,
) -> SubscriptionCheckout {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, ResponseTemplate};

    let s = subscription_session(pool, account, buyer, product, plan).await;
    let payment = format!("pi_{}", Uuid::new_v4().simple());
    let paid_through = chrono::Utc::now() + chrono::Duration::days(31);
    let mut first_invoice = match shape {
        InvoiceShape::Legacy => {
            Mock::given(method("GET"))
                .and(path(format!("/v1/invoices/{}", s.invoice)))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": s.invoice,
                    "object": "invoice",
                    "subscription": s.subscription,
                    "amount_paid": 4900,
                    "payment_intent": payment,
                })))
                .mount(provider_api)
                .await;
            stripe_invoice(
                &s.subscription,
                price,
                paid_through,
                Some(&payment),
                Some(s.metadata.clone()),
            )
        }
        InvoiceShape::Basil => {
            mock_basil_invoice(provider_api, &s.invoice, &s.subscription, 4900, &[&payment]).await;
            basil_invoice(
                &s.subscription,
                price,
                paid_through,
                Some(s.metadata.clone()),
            )
        }
    };
    first_invoice["data"]["object"]["id"] = json!(s.invoice);
    first_invoice["data"]["object"]["billing_reason"] = json!("subscription_create");
    SubscriptionCheckout {
        checkout: s.checkout,
        first_invoice,
        payment,
        subscription: s.subscription,
    }
}

/// (id, status) of every licence a buyer holds on a product.
async fn licences_of(pool: &sqlx::PgPool, buyer: &str, product: Uuid) -> Vec<(Uuid, String)> {
    sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id, status FROM licenses WHERE tenant_id = $1 AND product_id = $2 ORDER BY id",
    )
    .bind(buyer)
    .bind(product)
    .fetch_all(pool)
    .await
    .expect("licences")
}

/// Stripe's checkout for a subscription names the invoice it opened and no
/// payment: the money was taken on that invoice, and only the refund names
/// the payment intent — as does the invoice's own event before API version
/// `2025-03-31.basil`, and nothing at all from it. Filed under the session id
/// or the invoice id, the licence was reachable by no reversal: the refund of
/// the only money ever paid found nothing bought under it. The engine asks
/// the invoice for its payment and files the licence under that; in either
/// shape, in either order the two events arrive in, the refund then revokes
/// it, and another customer's licence on the same product is left exactly as
/// it was.
#[tokio::test]
#[serial]
async fn a_subscriptions_first_payment_is_the_invoices_not_the_sessions() {
    use sawabona_core::db::repositories::record_license_purchase;
    use wiremock::MockServer;

    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    let _url = ProviderUrl::point_at(&provider_api.uri());
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, price) = seed_priced_product_for(&pool, &one).await;

    // Somebody else's licence on the same product, paid with another payment.
    let other_payment = format!("pi_{}", Uuid::new_v4().simple());
    let other = seed_funded_license(
        &pool,
        &one,
        product,
        plan,
        chrono::Utc::now() + chrono::Duration::days(30),
    )
    .await;
    record_license_purchase(&pool, other, "Stripe", &one, &other_payment)
        .await
        .expect("other");

    for shape in [InvoiceShape::Legacy, InvoiceShape::Basil] {
        for order in ["session-then-invoice", "invoice-then-session"] {
            let buyer = format!("buyer-{}", Uuid::new_v4().simple());
            let sc = subscription_checkout(
                &pool,
                &provider_api,
                &one,
                &buyer,
                product,
                plan,
                &price,
                shape,
            )
            .await;
            let (first, second) = if order == "session-then-invoice" {
                (&sc.checkout, &sc.first_invoice)
            } else {
                (&sc.first_invoice, &sc.checkout)
            };
            let (status, body) = deliver_to_tenant(&state, &one, first).await;
            assert_eq!(status, 200, "{shape:?} {order}: {body}");
            let (status, body) = deliver_to_tenant(&state, &one, second).await;
            assert_eq!(status, 200, "{shape:?} {order}: {body}");
            let held = licences_of(&pool, &buyer, product).await;
            assert_eq!(
                held.len(),
                1,
                "{shape:?} {order}: one licence, whichever event minted it: {held:?}"
            );
            assert_eq!(held[0].1, "active");
            // Asked whenever an event named the invoice and no payment: the
            // session always, and a basil invoice. A legacy invoice arriving
            // first carries its payment, and nothing is asked.
            let asked = provider_api.received_requests().await.expect("recorded");
            let invoice = sc.first_invoice["data"]["object"]["id"].as_str().unwrap();
            assert!(
                asked
                    .iter()
                    .any(|r| r.url.path() == format!("/v1/invoices/{invoice}"))
                    || (shape == InvoiceShape::Legacy && order == "invoice-then-session"),
                "{shape:?} {order}: the engine must ask the invoice which payment settled it"
            );
            if shape == InvoiceShape::Basil {
                assert!(
                    asked.iter().any(|r| r.url.path() == "/v1/invoice_payments"
                        && r.url.query().is_some_and(|q| q.contains(invoice))),
                    "basil: the invoice names no payment; its payments say"
                );
            }

            let (status, body) = deliver_to_tenant(&state, &one, &refund_of(&sc.payment)).await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(
                licences_of(&pool, &buyer, product).await[0].1,
                "revoked",
                "{shape:?} {order}: the refund of the subscription's only payment revokes \
                 what it bought"
            );
            assert_eq!(license_status(&pool, other).await, "active");
        }
    }
}

/// The same, for a product that grants a right and no key: the right is
/// filed under the invoice's payment, and the refund ends it — in both of
/// Stripe's invoice shapes, in either order of the two events. A renewal is
/// resolved the same way, so under the current shape, where the renewal's
/// event names no payment either, the refund of the renewal takes back its
/// month and only that.
#[tokio::test]
#[serial]
async fn a_rights_subscriptions_first_payment_refund_ends_the_right() {
    use wiremock::MockServer;

    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    let _url = ProviderUrl::point_at(&provider_api.uri());
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;

    for shape in [InvoiceShape::Legacy, InvoiceShape::Basil] {
        for order in ["session-then-invoice", "invoice-then-session"] {
            let (product, plan, price) = seed_keyless_priced_product_for(&pool, &one).await;
            let sc = subscription_checkout(
                &pool,
                &provider_api,
                &one,
                "buyer-of-rights",
                product,
                plan,
                &price,
                shape,
            )
            .await;
            let (first, second) = if order == "session-then-invoice" {
                (&sc.checkout, &sc.first_invoice)
            } else {
                (&sc.first_invoice, &sc.checkout)
            };
            let (status, body) = deliver_to_tenant(&state, &one, first).await;
            assert_eq!(status, 200, "{shape:?} {order}: {body}");
            let (status, body) = deliver_to_tenant(&state, &one, second).await;
            assert_eq!(status, 200, "{shape:?} {order}: {body}");
            let rights = right_on(&pool, product).await;
            assert_eq!(rights.len(), 1, "{shape:?} {order}: {rights:?}");
            assert_eq!(rights[0].2, "active");
            let first_period = rights[0].1;

            // A renewal in the same shape, then refunded: its month goes
            // back, and the right stands on the first payment.
            let (renewal, renewal_payment) = renewal_invoice(
                &provider_api,
                shape,
                &sc.subscription,
                &price,
                chrono::Utc::now() + chrono::Duration::days(62),
            )
            .await;
            let (status, body) = deliver_to_tenant(&state, &one, &renewal).await;
            assert_eq!(status, 200, "{shape:?} {order}: {body}");
            let renewed = right_on(&pool, product).await[0].clone();
            assert!(
                renewed.1 > first_period,
                "{shape:?} {order}: the renewal extends the right ({} > {first_period})",
                renewed.1
            );
            let (status, body) =
                deliver_to_tenant(&state, &one, &refund_of(&renewal_payment)).await;
            assert_eq!(status, 200, "{body}");
            let after = right_on(&pool, product).await[0].clone();
            assert_eq!(
                after.2, "active",
                "{shape:?} {order}: the first payment still stands"
            );
            assert_eq!(
                after.1, first_period,
                "{shape:?} {order}: the refunded renewal gives back its month and only that"
            );

            let (status, body) = deliver_to_tenant(&state, &one, &refund_of(&sc.payment)).await;
            assert_eq!(status, 200, "{body}");
            assert_eq!(
                right_on(&pool, product).await[0].2,
                "revoked",
                "{shape:?} {order}: no payment that funded the right still stands"
            );
        }
    }
}

/// An invoice that took no money — a trial — has no payment for a refund to
/// name, and Stripe says so. The purchase is filed under the session id,
/// since it has to be filed under something unique to it, and delivered.
#[tokio::test]
#[serial]
async fn an_invoice_that_took_no_money_files_the_purchase_under_the_session() {
    use wiremock::MockServer;

    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    let _url = ProviderUrl::point_at(&provider_api.uri());
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, _price) = seed_priced_product_for(&pool, &one).await;

    let buyer = format!("buyer-trial-{}", Uuid::new_v4().simple());
    let s = subscription_session(&pool, &one, &buyer, product, plan).await;
    mock_basil_invoice(&provider_api, &s.invoice, &s.subscription, 0, &[]).await;
    let (status, body) = deliver_to_tenant(&state, &one, &s.checkout).await;
    assert_eq!(status, 200, "{body}");
    let held = licences_of(&pool, &buyer, product).await;
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].1, "active");
    let filed_under: (String,) =
        sqlx::query_as("SELECT purchase_ref FROM license_purchases WHERE license_id = $1")
            .bind(held[0].0)
            .fetch_one(&pool)
            .await
            .expect("purchase");
    assert_eq!(
        filed_under.0, s.session,
        "no money, no payment: the session id is what is unique to the purchase"
    );
}

/// An invoice settled by several payments names no single payment a refund
/// would carry. The engine does not pick one: the event is refused, with the
/// payments named, and comes back until somebody decides. Nothing is minted.
#[tokio::test]
#[serial]
async fn an_invoice_settled_by_several_payments_is_refused_not_guessed() {
    use wiremock::MockServer;

    let provider_api = MockServer::start().await;
    accept_subscription_cancel(&provider_api).await;
    let _url = ProviderUrl::point_at(&provider_api.uri());
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let (product, plan, _price) = seed_priced_product_for(&pool, &one).await;

    let buyer = format!("buyer-partial-{}", Uuid::new_v4().simple());
    let s = subscription_session(&pool, &one, &buyer, product, plan).await;
    mock_basil_invoice(
        &provider_api,
        &s.invoice,
        &s.subscription,
        4900,
        &["pi_first_half", "pi_second_half"],
    )
    .await;
    let (status, body) = deliver_to_tenant(&state, &one, &s.checkout).await;
    assert_eq!(status, 503, "{body}");
    assert!(
        body.to_string().contains("could not be resolved"),
        "the refusal says what it is: {body}"
    );
    assert!(
        licences_of(&pool, &buyer, product).await.is_empty(),
        "nothing is minted under a reference a refund might not name"
    );
}

/// A prepaid purchase of the same product by the same account, on a plan,
/// for a number of days, under its own payment and no subscription.
async fn prepaid_purchase(
    pool: &sqlx::PgPool,
    account: &str,
    product: Uuid,
    plan: Uuid,
    days: i32,
) -> (serde_json::Value, String) {
    let paid = session("prepaid-on-top");
    let intent = create_checkout_intent(
        pool,
        "stripe",
        account,
        "buyer-of-rights",
        None,
        true,
        None,
        Some(days),
        Some(9900),
        Some("EUR"),
        1,
        &[(product, plan)],
        48,
    )
    .await
    .expect("intent");
    attach_provider_session(pool, intent, &paid)
        .await
        .expect("attach");
    let payment = format!("pi_{}", Uuid::new_v4().simple());
    let checkout = json!({
        "id": format!("evt_{}", Uuid::new_v4()),
        "object": "event",
        "type": "checkout.session.completed",
        "data": {"object": {
            "id": paid,
            "object": "checkout.session",
            "mode": "payment",
            "payment_status": "paid",
            "payment_intent": payment,
            "customer": "cus_rights",
            "metadata": {"sawabona_intent_id": intent.to_string()},
        }},
    });
    (checkout, payment)
}

/// A right is one row per account and product, and anything can pay for it.
/// Prepaid purchase B on the bigger plan for ninety days, and a shorter
/// payment beside it — renewal A of the subscription the right was bought
/// on, or a ten-day prepaid purchase C on the smaller plan. After every
/// delivery, in whichever order they arrived and when they arrived together,
/// the right holds what reaches furthest: B's ninety days, on B's plan. The
/// shorter payment arriving LAST used to win — a renewal moved the right to
/// its plan, a prepaid purchase wrote its own date and plan over the row —
/// and B's plan, or B's whole period, went with it. And when the shorter one
/// is refunded, B's terms are not its to take back.
#[tokio::test]
#[serial]
async fn a_refunded_renewal_leaves_what_another_purchase_paid_for() {
    let state = test_state().await;
    let pool = state.db.as_ref().clone();
    let one = format!("isvone{}", Uuid::new_v4().simple());
    configure_stripe_for(&pool, &one).await;
    let now = chrono::Utc::now();

    for shorter in ["renewal", "prepaid"] {
        for order in ["short-then-b", "b-then-short", "together"] {
            let (product, plan, price, bigger, _price_bigger, subscription, _) =
                rights_subscription(&state, &pool, &one).await;
            let (short, payment_short) = match shorter {
                "renewal" => {
                    let payment = format!("pi_{}", Uuid::new_v4().simple());
                    (
                        stripe_invoice(
                            &subscription,
                            &price,
                            now + chrono::Duration::days(33),
                            Some(&payment),
                            None,
                        ),
                        payment,
                    )
                }
                _ => prepaid_purchase(&pool, &one, product, plan, 10).await,
            };
            let (purchase_b, _payment_b) = prepaid_purchase(&pool, &one, product, bigger, 90).await;
            let case = format!("{shorter} {order}");

            let holds_b = |rights: &[(Uuid, chrono::DateTime<chrono::Utc>, String)], when: &str| {
                assert_eq!(
                    rights.len(),
                    1,
                    "{case} {when}: one right, never a second: {rights:?}"
                );
                let (plan_held, through, status) = rights[0].clone();
                assert_eq!(status, "active", "{case} {when}");
                assert!(
                    through > now + chrono::Duration::days(80),
                    "{case} {when}: B's ninety days reach the furthest ({through})"
                );
                assert_eq!(
                    plan_held, bigger,
                    "{case} {when}: the plan is the one the payment reaching furthest bought"
                );
            };

            match order {
                "short-then-b" => {
                    let (status, body) = deliver_to_tenant(&state, &one, &short).await;
                    assert_eq!(status, 200, "{case}: {body}");
                    let (plan_held, through, _) = right_on(&pool, product).await[0].clone();
                    assert_eq!(plan_held, plan, "{case}: alone, the shorter payment's plan");
                    assert!(
                        through < now + chrono::Duration::days(60),
                        "{case}: alone, nothing reaches past the shorter payment ({through})"
                    );
                    let (status, body) = deliver_to_tenant(&state, &one, &purchase_b).await;
                    assert_eq!(status, 200, "{case}: {body}");
                    holds_b(&right_on(&pool, product).await, "after B");
                }
                "b-then-short" => {
                    let (status, body) = deliver_to_tenant(&state, &one, &purchase_b).await;
                    assert_eq!(status, 200, "{case}: {body}");
                    holds_b(&right_on(&pool, product).await, "after B");
                    let (status, body) = deliver_to_tenant(&state, &one, &short).await;
                    assert_eq!(status, 200, "{case}: {body}");
                    holds_b(
                        &right_on(&pool, product).await,
                        "after the shorter one, last",
                    );
                }
                _ => {
                    let outcomes = futures::future::join_all([
                        deliver_to_tenant(&state, &one, &short),
                        deliver_to_tenant(&state, &one, &purchase_b),
                    ])
                    .await;
                    for (status, body) in outcomes {
                        assert_eq!(status, 200, "{case}: {body}");
                    }
                    holds_b(&right_on(&pool, product).await, "after both, together");
                }
            }
            let paid_through = right_on(&pool, product).await[0].1;

            let (status, body) = deliver_to_tenant(&state, &one, &refund_of(&payment_short)).await;
            assert_eq!(status, 200, "{case}: {body}");
            let after = right_on(&pool, product).await;
            holds_b(&after, "after the shorter one was refunded");
            assert_eq!(
                after[0].1, paid_through,
                "{case}: B's ninety days are not the refunded payment's to take back"
            );
        }
    }
}
