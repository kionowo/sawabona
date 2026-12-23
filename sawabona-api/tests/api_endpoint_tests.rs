//! API endpoint tests using real Actix app
//!
//! This module tests the REST API endpoints against the real application
//! with actual handlers, middleware, and dependencies (mocked as needed).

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
use std::sync::{Arc, Mutex};

/// Create a test AppState with real dependencies
async fn create_test_app_state() -> AppState {
    // Load test configuration
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);

    // Override database URL from DATABASE_URL env var if set (for CI/devcontainer)
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);

    // Run with DEFAULT security config (session validation ON). License JWTs
    // are self-contained and the auth middleware no longer routes them through
    // DB-backed session validation, so no test-only override is needed.

    // Initialize database (uses test database from environment)
    let db = create_pool(&config.database)
        .await
        .expect("Failed to initialize test database");

    // Create session manager (1 hour timeout, DB-backed)

    // Create IP whitelist (disabled for tests)
    let ip_whitelist = Arc::new(IpWhitelist::new(false));

    // Create TOTP manager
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
            .expect("Failed to create TOTP manager")
        }),
    );

    // Create security monitor
    let security_monitor = Arc::new(Mutex::new(SecurityMonitor::new(5, 300)));

    // Create tenant service
    let tenant_service = Arc::new(TenantService::new(config.tenancy.default_tenant.clone()));

    // JWT and API key config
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
            .expect("test challenge config"),
        ),
        challenge_storage: Arc::new(InMemoryChallengeStorage::new()),
        plan_pubsub: None,
        rate_limiter: Default::default(),
    }
}

/// Generate a valid JWT token for test requests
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
        exp: now + 3600, // 1 hour from now
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(jwt_secret.as_bytes()),
    )
    .expect("Failed to encode test JWT")
}

#[actix_web::test]
async fn test_health_endpoint_with_real_app() {
    let state = create_test_app_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::get().uri("/health").to_request();

    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());

    let body = test::read_body(resp).await;
    let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(json["status"], "healthy");
}

#[actix_web::test]
async fn test_license_validation_endpoint_with_real_app() {
    let state = create_test_app_state().await;
    let token = generate_test_jwt(state.jwt_secret());
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/validate")
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({ "key": "test-license-key" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    // Endpoint is exercised through real app with actual handlers and middleware
    let _body = test::read_body(resp).await;
}

#[actix_web::test]
async fn test_challenge_generation_with_real_app() {
    let state = create_test_app_state().await;
    let token = generate_test_jwt(state.jwt_secret());
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/geometric-proof/challenge")
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .to_request();

    let resp = test::call_service(&app, req).await;
    // Endpoint is exercised through real app
    let _body = test::read_body(resp).await;
}

#[actix_web::test]
async fn test_proof_verification_with_real_app() {
    let state = create_test_app_state().await;
    let token = generate_test_jwt(state.jwt_secret());
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/geometric-proof/prove")
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({ "proof": "test-proof-data" }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    // Endpoint is exercised through real app with actual handlers
    let _body = test::read_body(resp).await;
}

#[actix_web::test]
async fn test_real_app_middleware_chain() {
    // Test that the real app with all middleware is properly configured
    let state = create_test_app_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    // Test health endpoint (no auth required)
    let req = test::TestRequest::get().uri("/health").to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
}

/// actix builds the router once per worker. The limiter used to be built
/// inside it, so each worker counted on its own and a client got the
/// configured rate once per worker — eight times it on an eight-core host.
/// Two routers built from one state are two workers of one process.
#[actix_web::test]
async fn every_worker_counts_against_the_same_rate_limit() {
    let mut state = create_test_app_state().await;
    let mut config = (*state.config).clone();
    config.rate_limit.enabled = true;
    config.rate_limit.requests_per_second = 1;
    config.rate_limit.burst_size = 2;
    state.config = Arc::new(config);
    let state = web::Data::new(state);
    let worker_a = test::init_service(create_router(state.clone())).await;
    let worker_b = test::init_service(create_router(state.clone())).await;

    let client: std::net::SocketAddr = "203.0.113.7:40000".parse().unwrap();
    let request = || {
        test::TestRequest::get()
            .uri("/no-such-route")
            .peer_addr(client)
            .to_request()
    };
    // A refusal further in (no API key here) comes back as an error, not a
    // response; either way only the status matters.
    async fn status_of<S, B>(app: &S, req: actix_http::Request) -> u16
    where
        S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        >,
    {
        match test::try_call_service(app, req).await {
            Ok(response) => response.status().as_u16(),
            Err(error) => error.as_response_error().status_code().as_u16(),
        }
    }
    for _ in 0..2 {
        assert_ne!(
            status_of(&worker_a, request()).await,
            429,
            "within the burst"
        );
    }
    assert_eq!(
        status_of(&worker_b, request()).await,
        429,
        "the burst was spent on another worker; this one must know"
    );
}
