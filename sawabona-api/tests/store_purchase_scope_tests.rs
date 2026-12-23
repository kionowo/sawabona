//! Who may record a store purchase, and in which world.
//!
//! `POST /api/v1/store-purchases` took a genuine receipt from any key: a key
//! confined to product A recorded purchases of product B, and a test key
//! granted live rights. Every other route holds a key to its products and its
//! environment; this one now does too — and refuses before anything is
//! written.
//!
//! Driven through `create_router` with the Apple fixture the core verifies
//! offline: a transaction signed by a chain that ends at a root this engine is
//! told to trust, for `com.acme.premium.monthly` in `com.acme.app`, bought in
//! Production.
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
use sawabona_core::db::repositories::{PlanRepository, ProductRepository, StoreRepository};
use sawabona_core::models::{Plan, Product};
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use sawabona_core::services::stores::app_store::AppStoreConfig;
use sqlx::{Pool, Postgres};
use uuid::Uuid;

/// A key confined to product A — what A's gateway holds.
const CONFINED_TO_A: &str = "store-door-key-confined-to-a";
/// A key for the test environment, unconfined.
const TEST_KEY: &str = "store-door-key-test-environment";

/// What the signed fixture says about itself.
const FIXTURE_PRODUCT: &str = "com.acme.premium.monthly";
const FIXTURE_BUNDLE: &str = "com.acme.app";
const FIXTURE_SUBSCRIPTION: &str = "2000000900000001";

fn short() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_string()
}

async fn build_state(tweak: impl FnOnce(&mut Config)) -> AppState {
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
    tweak(&mut config);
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

async fn right_count(pool: &Pool<Postgres>, tenant: &str) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM usage_rights WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn trace_count(pool: &Pool<Postgres>) -> (i64, i64) {
    let purchases = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM store_paid_transactions WHERE subscription_ref = $1",
    )
    .bind(FIXTURE_SUBSCRIPTION)
    .fetch_one(pool)
    .await
    .expect("count");
    let links = sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM usage_right_store_purchases WHERE subscription_ref = $1",
    )
    .bind(FIXTURE_SUBSCRIPTION)
    .fetch_one(pool)
    .await
    .expect("count");
    (purchases, links)
}

/// A key confined to A presenting a genuine receipt for B, and a test key
/// presenting a live receipt: both refused, both leave no trace.
#[tokio::test]
#[serial]
async fn the_store_door_holds_a_key_to_its_products_and_its_environment() {
    let a = format!("store-a-{}", short());
    let b = format!("store-b-{}", short());
    let a_slug = a.clone();
    let state = build_state(move |cfg| {
        cfg.api_keys.keys.push(CONFINED_TO_A.to_string());
        cfg.api_keys
            .product_keys
            .push(format!("{CONFINED_TO_A}:{a_slug}"));
        cfg.api_keys.keys.push(TEST_KEY.to_string());
        cfg.api_keys.test_keys.push(TEST_KEY.to_string());
        cfg.stores.app_store = AppStoreConfig {
            trusted_roots: vec![include_str!(
                "../../sawabona-core/src/services/stores/testdata/test_root.der.b64"
            )
            .trim()
            .to_string()],
            bundle_id: Some(FIXTURE_BUNDLE.into()),
            ..AppStoreConfig::default()
        };
    })
    .await;
    let pool = state.db.as_ref().clone();
    let (_product_a, _plan_a) = keyless_product(&pool, &a).await;
    let (product_b, plan_b) = keyless_product(&pool, &b).await;
    // The fixture's store product sells B.
    StoreRepository::map(
        &pool,
        "app-store",
        FIXTURE_PRODUCT,
        product_b.id,
        plan_b.id,
        Some("month"),
        None,
    )
    .await
    .expect("mapping");
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("store-buyer-{}", short());
    let traces_before = trace_count(&pool).await;

    let present = |key: &str| {
        test::TestRequest::post()
            .uri("/api/v1/store-purchases")
            .insert_header(("Authorization", format!("ApiKey {key}")))
            .set_json(serde_json::json!({
                "store": "app-store",
                "tenant": tenant,
                "token": include_str!(
                    "../../sawabona-core/src/services/stores/testdata/signed_transaction.jws"
                )
                .trim(),
            }))
            .to_request()
    };

    // A's key, B's receipt.
    let resp = test::call_service(&app, present(CONFINED_TO_A)).await;
    let status = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(status, 403, "{body}");
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("scope")),
        "the refusal must name the confinement, not the store: {body}"
    );

    // A test key, a Production receipt.
    let resp = test::call_service(&app, present(TEST_KEY)).await;
    let status = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(status, 403, "{body}");
    assert!(
        body["message"]
            .as_str()
            .is_some_and(|m| m.contains("environment")),
        "{body}"
    );

    assert_eq!(
        right_count(&pool, &tenant).await,
        0,
        "a refused purchase granted a right"
    );
    assert_eq!(
        trace_count(&pool).await,
        traces_before,
        "a refused purchase left a purchase record or a link behind"
    );
    let announced: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM webhook_event_obligations WHERE tenant_id = $1")
            .bind(&tenant)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(announced, 0, "a refused purchase was announced");
}
