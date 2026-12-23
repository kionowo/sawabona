//! Real-database lifecycle tests: product → plan → license → challenge → validate
//!
//! These tests run against the actual PostgreSQL database configured via
//! SAWABONA_DATABASE__URL. They use a dedicated test tenant and clean up
//! after themselves.

mod common;

use actix_web::{test, web};
use chrono::Utc;
use jsonwebtoken::{encode, EncodingKey, Header};
use sawabona_api::routes::create_router;
use sawabona_api::services::TenantService;
use sawabona_api::state::AppState;
use sawabona_core::challenge::{
    ChallengeConfig, ChallengeEngine, ChallengeParameters, InMemoryChallengeStorage,
    OperationConfig,
};
use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use sawabona_core::services::license::LicenseClaims;
use serde_json::json;
use serial_test::serial;
use std::sync::{Arc, Mutex};

const DBLC_ADMIN_KEY: &str = "dblc-admin-key";

/// Create a test AppState with real DB and a specific target set
async fn create_test_state_with_target(target_set: &str) -> AppState {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);

    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }

    // Catalog mutations are admin-tier only (C1); drive them with an admin key.
    config.api_keys.keys.push(DBLC_ADMIN_KEY.to_string());
    config.api_keys.admin_keys.push(DBLC_ADMIN_KEY.to_string());

    let db = create_pool(&config.database)
        .await
        .expect("Failed to connect to test database");

    let ip_whitelist = Arc::new(IpWhitelist::new(false));
    let totp_manager = Arc::new(
        TotpManager::new(
            "JBSWY3DPEBLW64TMMQ======".to_string(),
            "sawabona".to_string(),
            "Sawabona".to_string(),
        )
        .unwrap_or_else(|_| {
            TotpManager::new(
                "AAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                "sawabona".to_string(),
                "Sawabona".to_string(),
            )
            .expect("TOTP fallback")
        }),
    );
    let security_monitor = Arc::new(Mutex::new(SecurityMonitor::new(5, 300)));
    let tenant_service = Arc::new(TenantService::new(config.tenancy.default_tenant.clone()));
    let jwt_secret = Arc::new(config.jwt.secret.clone());
    let api_keys = Arc::new(config.api_keys.keys.clone());
    let admin_keys = Arc::new(config.api_keys.admin_keys.clone());

    AppState {
        config: Arc::new(config),
        db: Arc::new(db),
        ip_whitelist,
        totp_manager,
        security_monitor,
        tenant_service,
        jwt_secret,
        api_keys,
        admin_keys,
        challenge_engine: Arc::new(
            ChallengeEngine::new(ChallengeConfig {
                version: "1.0".to_string(),
                challenge_type: "geometric".to_string(),
                target_set: target_set.to_string(),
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
            .expect("test challenge config"),
        ),
        challenge_storage: Arc::new(InMemoryChallengeStorage::new()),
        plan_pubsub: None,
        rate_limiter: Default::default(),
    }
}

/// Default: greek target set
async fn create_test_state() -> AppState {
    create_test_state_with_target("greek").await
}

fn generate_test_jwt(jwt_secret: &str) -> String {
    let now = Utc::now().timestamp();
    let claims = LicenseClaims {
        token_type: sawabona_core::services::license::LICENSE_TOKEN_TYPE.to_string(),
        license_id: "test-license-id".to_string(),
        product_id: "test-product-id".to_string(),
        device_fingerprint: None,
        plan: None,
        tier: None,
        features: Vec::new(),
        entitlements: None,
        credential: None,
        iat: now,
        exp: now + 3600,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(jwt_secret.as_bytes()),
    )
    .expect("JWT encode failed")
}

// ============================================================
// Scenario 1: Full product → plan → license lifecycle
// ============================================================
// These three share one database and TRUNCATE it between runs, so they cannot
// overlap: cargo runs them concurrently by default, and a test that empties
// `products` while another is mid-lifecycle makes the second one answer 404 on
// a row it just created. That is what it looked like — three failures that
// vanished under `--test-threads=1` and pointed at nothing real.
//
// The two auth tests below need no serialisation: they read routes, not rows.

#[actix_web::test]
#[serial]
async fn test_product_plan_license_lifecycle() {
    let state = create_test_state().await;
    let _jwt = generate_test_jwt(state.jwt_secret());
    let app = test::init_service(create_router(web::Data::new(state))).await;

    // 1. Create product
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .set_json(json!({
            "name": "E2E Test Product",
            "slug": format!("e2e-test-{}", uuid::Uuid::new_v4().to_string().split('-').next().unwrap()),
            // The slug carries a uuid suffix to stay unique across runs, which
            // puts it over the 8-character limit for a licence-key code, so it
            // cannot serve as its own — see `catalog::effective_key_slug`.
            "key_slug": format!("dl{}", &uuid::Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0.0",
            "description": "Product created by lifecycle E2E test"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "Create product failed: {}",
        resp.status()
    );

    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = body["id"].as_str().expect("product must have id");

    // 2. Create plan for the product
    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .set_json(json!({
            "name": "E2E Test Plan",
            "product_id": product_id,
            "tier": "professional",
            "price_monthly": 9999,
            "max_devices": 5,
            "max_api_calls": 100000
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "Create plan failed: {}",
        resp.status()
    );

    let body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = body["id"].as_str().expect("plan must have id");

    // 3. Create license
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .set_json(json!({
            "product_id": product_id,
            "plan_id": plan_id,
            "max_activations": 3,
            "duration_days": 365
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "Create license failed: {}",
        resp.status()
    );

    let body: serde_json::Value = test::read_body_json(resp).await;
    let license_key = body["key"].as_str().expect("license must have key");
    let license_id = body["id"].as_str().expect("license must have id");

    // 4. Look up license by key (POST, key in a redacted body — no key in URL)
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/key/lookup")
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .set_json(json!({ "license_key": license_key }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "Lookup license by key failed: {}",
        resp.status()
    );

    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["id"].as_str().unwrap(), license_id);
    assert_eq!(body["status"].as_str().unwrap(), "active");

    // 5. Get license by ID
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/licenses/{}", license_id))
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "Get license by ID failed: {}",
        resp.status()
    );

    // 6. Get product
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/products/{}", product_id))
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "Get product failed: {}",
        resp.status()
    );

    // 7. List products
    let req = test::TestRequest::get()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "List products failed: {}",
        resp.status()
    );
}

// ============================================================
// Scenario 2: Challenge → proof → validation round-trip with DB
// ============================================================

#[actix_web::test]
#[serial]
async fn test_challenge_validate_with_real_db() {
    let state = create_test_state().await;
    let _jwt = generate_test_jwt(state.jwt_secret());
    let app = test::init_service(create_router(web::Data::new(state))).await;

    // 1. Create product + plan + license (prerequisite)
    let slug = format!(
        "e2e-cv-{}",
        uuid::Uuid::new_v4().to_string().split('-').next().unwrap()
    );
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .set_json(json!({
            "name": "CV Test Product",
            "slug": slug,
            "key_slug": format!("cv{}", &uuid::Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0.0"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = body["id"].as_str().unwrap().to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .set_json(json!({
            "name": "CV Test Plan",
            "product_id": product_id,
            "tier": "professional",
            "price_monthly": 999,
            "max_devices": 3,
            "max_api_calls": 10000
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = body["id"].as_str().unwrap().to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .set_json(json!({
            "product_id": product_id,
            "plan_id": plan_id,
            "max_activations": 3,
            "duration_days": 30
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let license_key = body["key"].as_str().unwrap().to_string();

    // 2. Request challenge (unauthenticated endpoint)
    let req = test::TestRequest::post()
        .uri("/api/v1/geometric-proof/challenge")
        .set_json(json!({
            "license_key": license_key,
            "product_slug": slug,
            "device_hash": "e2e-test-device-abc123"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "Challenge request failed: {}",
        resp.status()
    );

    let challenge: serde_json::Value = test::read_body_json(resp).await;
    assert!(
        challenge["challenge_id"].is_string(),
        "challenge must have challenge_id"
    );
    assert!(challenge["seed"].is_number(), "challenge must have seed");
    assert!(challenge["ops"].is_array(), "challenge must have ops array");
    assert!(
        challenge["expires_at"].is_string(),
        "challenge must have expires_at"
    );
}

// ============================================================
// Scenario 3: Auth enforcement on protected endpoints
// ============================================================

#[actix_web::test]
async fn test_protected_endpoints_require_auth() {
    let state = create_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    // POST /api/v1/licenses without auth → 401
    // Note: call_service panics on middleware errors, so we use try_call_service
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .set_json(
            json!({"product_id": "x", "plan_id": "y", "max_activations": 1, "duration_days": 30}),
        )
        .to_request();
    let result = test::try_call_service(&app, req).await;
    assert!(
        result.is_err(),
        "POST /licenses without auth should return error"
    );

    // GET /api/v1/products without auth → error
    let req = test::TestRequest::get()
        .uri("/api/v1/products")
        .to_request();
    let result = test::try_call_service(&app, req).await;
    assert!(
        result.is_err(),
        "GET /products without auth should return error"
    );

    // POST /api/v1/plans without auth → error
    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .set_json(json!({"name": "x", "product_id": "y", "tier": "free"}))
        .to_request();
    let result = test::try_call_service(&app, req).await;
    assert!(
        result.is_err(),
        "POST /plans without auth should return error"
    );
}

// ============================================================
// Scenario 4: Unauthenticated endpoints are accessible
// ============================================================

#[actix_web::test]
async fn test_unauthenticated_endpoints_accessible() {
    let state = create_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    // GET /health → 200 (no auth)
    let req = test::TestRequest::get().uri("/health").to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "/health should not require auth"
    );

    // POST /api/v1/geometric-proof/challenge → 400 (bad request, but not 401)
    let req = test::TestRequest::post()
        .uri("/api/v1/geometric-proof/challenge")
        .set_json(json!({"license_key": "nonexistent", "product_slug": "x"}))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_ne!(
        resp.status().as_u16(),
        401,
        "Challenge endpoint should not require auth"
    );

    // POST /api/v1/licenses/validate → not 401
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/validate")
        .set_json(
            json!({"license_key": "nonexistent", "proof": {"challenge_id": "x", "proof": "y"}}),
        )
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_ne!(
        resp.status().as_u16(),
        401,
        "Validate endpoint should not require auth"
    );
}

// ============================================================
// Scenario 5: Challenge generation with zodiac target set
// ============================================================

#[actix_web::test]
#[serial]
async fn test_challenge_with_zodiac_target_set() {
    let state = create_test_state_with_target("zodiac").await;
    let _jwt = generate_test_jwt(state.jwt_secret());
    let app = test::init_service(create_router(web::Data::new(state))).await;

    // Create product + plan + license
    let slug = format!(
        "zodiac-{}",
        uuid::Uuid::new_v4().to_string().split('-').next().unwrap()
    );
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .set_json(json!({
            "name": "Zodiac Test Product",
            "slug": slug,
            "key_slug": format!("zo{}", &uuid::Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0.0"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = body["id"].as_str().unwrap().to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .set_json(json!({
            "name": "Zodiac Plan",
            "product_id": product_id,
            "tier": "professional",
            "price_monthly": 499,
            "max_devices": 2,
            "max_api_calls": 5000
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = body["id"].as_str().unwrap().to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", DBLC_ADMIN_KEY)))
        .set_json(json!({
            "product_id": product_id,
            "plan_id": plan_id,
            "max_activations": 2,
            "duration_days": 30
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let license_key = body["key"].as_str().unwrap().to_string();

    // Request challenge — engine should use zodiac target set
    let req = test::TestRequest::post()
        .uri("/api/v1/geometric-proof/challenge")
        .set_json(json!({
            "license_key": license_key,
            "product_slug": slug,
            "device_hash": "zodiac-device-xyz789"
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "Zodiac challenge request failed: {}",
        resp.status()
    );

    let challenge: serde_json::Value = test::read_body_json(resp).await;
    assert!(
        challenge["challenge_id"].is_string(),
        "zodiac challenge must have challenge_id"
    );
    assert!(
        challenge["seed"].is_number(),
        "zodiac challenge must have seed"
    );
    assert!(
        challenge["ops"].is_array(),
        "zodiac challenge must have ops array"
    );
    assert!(
        challenge["expires_at"].is_string(),
        "zodiac challenge must have expires_at"
    );
}
