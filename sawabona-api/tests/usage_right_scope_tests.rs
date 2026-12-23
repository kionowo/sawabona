//! Who may ask about a usage right, and what a switched-off product answers.
//!
//! `GET /api/v1/usage-rights` answers the one question an app somebody signs
//! into asks: may this account use this product? Two things were missing from
//! it, and both are only visible through the route.
//!
//! **A key confined to one product could ask about every other.** The engine
//! sells keys bound to a product set — that is what an ISV gateway holds — and
//! this handler never checked the binding. One key, a list of slugs, and a
//! competitor's customer list came back one slug at a time.
//!
//! **A deactivated product went on authorising.** One flag withdraws a whole
//! product: when the publisher who owns it stops paying, offboarding sets
//! `products.is_active = false` and every licence fails its next validation.
//! This endpoint answers for the same product and ignored the flag, so an app
//! that asks here rather than validating a licence kept working afterwards.
//!
//! Driven through `create_router`, because a predicate that is right does not
//! prove a handler calls it — which is exactly how both of these were missing.
//!
//! Runs against the PostgreSQL named by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here.

mod common;

use actix_web::{test, web};
use serial_test::serial;
use std::sync::{Arc, Mutex};

use sawabona_api::routes::create_router;
use sawabona_api::services::TenantService;
use sawabona_api::state::AppState;
use sawabona_core::challenge::{
    ChallengeConfig, ChallengeEngine, ChallengeParameters, InMemoryChallengeStorage,
    OperationConfig,
};
use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{PlanRepository, ProductRepository, UsageRightRepository};
use sawabona_core::models::{Plan, Product};
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use sqlx::{Pool, Postgres};
use uuid::Uuid;

/// A key confined to one product — what an ISV gateway holds.
const CONFINED: &str = "usage-right-key-confined-to-a";
/// An unconfined key, to show what the confinement changes and nothing else.
const UNCONFINED: &str = "usage-right-key-unconfined";

fn short() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_string()
}

async fn state_confined_to(slug: &str) -> AppState {
    let slug = slug.to_string();
    build_state(move |cfg| {
        cfg.keys.push(CONFINED.to_string());
        cfg.keys.push(UNCONFINED.to_string());
        // `<key>:<slug>[+<slug>…]` — a set, because a bundle is sold per member.
        cfg.product_keys.push(format!("{CONFINED}:{slug}"));
    })
    .await
}

async fn build_state(tweak: impl FnOnce(&mut sawabona_core::config::ApiKeyConfig)) -> AppState {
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
    tweak(&mut config.api_keys);
    config.api_keys.normalize();

    let db = create_pool(&config.database)
        .await
        .expect("test DB connection failed");
    let tenant_service = Arc::new(TenantService::new(config.tenancy.default_tenant.clone()));
    let jwt_secret = Arc::new(config.jwt.secret.clone());
    let api_keys = Arc::new(config.api_keys.keys.clone());
    let admin_keys = Arc::new(config.api_keys.admin_keys.clone());

    AppState {
        config: Arc::new(config),
        db: Arc::new(db),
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
        tenant_service,
        jwt_secret,
        api_keys,
        admin_keys,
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

/// A product that sells a RIGHT, not a key, plus a plan for it.
async fn keyless_product(pool: &Pool<Postgres>, slug: &str) -> (Product, Plan) {
    let mut product = Product::new(slug.to_string(), slug.to_string(), "1.0.0".to_string());
    product.issues_key = false;
    product.key_slug = String::new();
    ProductRepository::create(pool, &product)
        .await
        .expect("product");
    let plan = Plan::new("Premium".to_string(), product.id, "premium", 999);
    PlanRepository::create(pool, &plan).await.expect("plan");
    (product, plan)
}

/// An ACTIVE, UNEXPIRED right — the case where only the product's own flag can
/// make the answer no.
async fn grant(pool: &Pool<Postgres>, tenant: &str, product: &Product, plan: &Plan) {
    let mut tx = pool.begin().await.expect("tx");
    UsageRightRepository::grant_or_extend_in_tx(
        &mut tx,
        tenant,
        product.id,
        plan.id,
        chrono::Utc::now() + chrono::Duration::days(30),
        "live",
        "@owner",
    )
    .await
    .expect("grant");
    tx.commit().await.expect("commit");
}

fn ask(key: &str, tenant: &str, product: &str) -> test::TestRequest {
    test::TestRequest::get()
        .uri(&format!(
            "/api/v1/usage-rights?tenant={tenant}&product={product}"
        ))
        .insert_header(("Authorization", format!("ApiKey {key}")))
        .insert_header(("X-Environment", "live"))
}

// ── Comment 2: the product scope ────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn a_confined_key_reads_its_own_product_and_is_refused_on_another() {
    let a = format!("ur-a-{}", short());
    let b = format!("ur-b-{}", short());
    let tenant = format!("acct-{}", short());

    let state = state_confined_to(&a).await;
    let pool = state.db().clone();
    let (product_a, plan_a) = keyless_product(&pool, &a).await;
    let (product_b, plan_b) = keyless_product(&pool, &b).await;
    grant(&pool, &tenant, &product_a, &plan_a).await;
    grant(&pool, &tenant, &product_b, &plan_b).await;

    let app = test::init_service(create_router(web::Data::new(state))).await;

    // Its own product: answered.
    let resp = test::call_service(&app, ask(CONFINED, &tenant, &a).to_request()).await;
    assert_eq!(
        resp.status(),
        200,
        "a confined key may read its own product"
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["active"], serde_json::json!(true), "{body}");
    assert_eq!(body["product"], serde_json::json!(a), "{body}");

    // Another product: refused, and the refusal says nothing about that
    // product's rights. A 404 for an unknown slug and a 200 for a known one
    // would themselves be the answer, which is why the scope is checked BEFORE
    // the product is resolved.
    let resp = test::call_service(&app, ask(CONFINED, &tenant, &b).to_request()).await;
    assert_eq!(
        resp.status(),
        403,
        "a key confined to one product read another one's customer"
    );
    let refusal: serde_json::Value = test::read_body_json(resp).await;
    // The refusal is about the KEY, not about the product: it names neither the
    // slug that was asked for nor anything about a right on it. `status` here is
    // the HTTP status of the envelope, which every refusal carries.
    assert_eq!(
        refusal["error"],
        serde_json::json!("forbidden"),
        "{refusal}"
    );
    for absent in ["active", "plan_id", "expires_at", "product", "reason"] {
        assert!(
            refusal.get(absent).is_none(),
            "the refusal carries {absent:?}: {refusal}"
        );
    }
    assert!(
        !refusal.to_string().contains(&b),
        "the refusal names the product that was asked for: {refusal}"
    );
}

#[tokio::test]
#[serial]
async fn a_slug_that_does_not_exist_reads_the_same_as_one_out_of_scope() {
    // Otherwise the pair is an existence oracle: a confined key could map the
    // whole catalogue by the difference between 403 and 404.
    let a = format!("ur-a-{}", short());
    let tenant = format!("acct-{}", short());
    let state = state_confined_to(&a).await;
    let pool = state.db().clone();
    let (product_a, plan_a) = keyless_product(&pool, &a).await;
    grant(&pool, &tenant, &product_a, &plan_a).await;

    let app = test::init_service(create_router(web::Data::new(state))).await;
    let absent = format!("never-existed-{}", short());
    let resp = test::call_service(&app, ask(CONFINED, &tenant, &absent).to_request()).await;
    assert_eq!(
        resp.status(),
        403,
        "a slug that does not exist must read as out of scope, not as absent"
    );
}

#[tokio::test]
#[serial]
async fn an_unconfined_key_keeps_the_cross_product_view_it_had() {
    // The confinement is a property of the KEY, not a new rule for everyone: a
    // gateway key that sells one product is confined, an operator's is not.
    let a = format!("ur-a-{}", short());
    let b = format!("ur-b-{}", short());
    let tenant = format!("acct-{}", short());
    let state = state_confined_to(&a).await;
    let pool = state.db().clone();
    let (product_a, plan_a) = keyless_product(&pool, &a).await;
    let (product_b, plan_b) = keyless_product(&pool, &b).await;
    grant(&pool, &tenant, &product_a, &plan_a).await;
    grant(&pool, &tenant, &product_b, &plan_b).await;

    let app = test::init_service(create_router(web::Data::new(state))).await;
    for slug in [&a, &b] {
        let resp = test::call_service(&app, ask(UNCONFINED, &tenant, slug).to_request()).await;
        assert_eq!(resp.status(), 200, "unconfined key refused on {slug}");
    }
}

// ── Comment 3: the product kill-switch ──────────────────────────────────────

#[tokio::test]
#[serial]
async fn an_active_right_on_a_deactivated_product_is_not_active() {
    let slug = format!("ur-k-{}", short());
    let tenant = format!("acct-{}", short());
    let state = state_confined_to(&slug).await;
    let pool = state.db().clone();
    let (mut product, plan) = keyless_product(&pool, &slug).await;
    grant(&pool, &tenant, &product, &plan).await;

    let app = test::init_service(create_router(web::Data::new(state))).await;

    // The product is on: an active, unexpired right is a yes.
    let resp = test::call_service(&app, ask(CONFINED, &tenant, &slug).to_request()).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["active"], serde_json::json!(true), "{body}");
    assert!(
        body["reason"].is_null(),
        "an active right has no reason: {body}"
    );

    // The publisher stops paying. One flag, and nothing about the right changes.
    product.is_active = false;
    ProductRepository::update(&pool, &product)
        .await
        .expect("deactivate");

    let resp = test::call_service(&app, ask(CONFINED, &tenant, &slug).to_request()).await;
    assert_eq!(resp.status(), 200, "the question is still answered");
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        body["active"],
        serde_json::json!(false),
        "a deactivated product still authorised: {body}"
    );
    assert_eq!(
        body["reason"],
        serde_json::json!("product_deactivated"),
        "the reason must not blame the subscription: {body}"
    );
    // The right itself is reported as it is — the customer did nothing wrong,
    // and telling them their subscription lapsed would send them to renew
    // something that would not help.
    assert_eq!(body["status"], serde_json::json!("active"), "{body}");
}

#[tokio::test]
#[serial]
async fn a_deactivated_product_answers_the_same_with_no_right_at_all() {
    // Whatever the right's own state, including absent: the product decides.
    let slug = format!("ur-k-{}", short());
    let tenant = format!("acct-{}", short());
    let state = state_confined_to(&slug).await;
    let pool = state.db().clone();
    let (mut product, _plan) = keyless_product(&pool, &slug).await;
    product.is_active = false;
    ProductRepository::update(&pool, &product)
        .await
        .expect("deactivate");

    let app = test::init_service(create_router(web::Data::new(state))).await;
    let resp = test::call_service(&app, ask(CONFINED, &tenant, &slug).to_request()).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["active"], serde_json::json!(false), "{body}");
    assert_eq!(
        body["reason"],
        serde_json::json!("product_deactivated"),
        "{body}"
    );
}
