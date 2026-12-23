//! Who may read the API description (`/api-docs/openapi.json`).
//!
//! The description maps every route, `/admin` included. A licensing engine
//! must not hand that to strangers because an operator forgot a setting, so
//! `server.public_api_docs` is off by default and, off:
//!   * no key → 401;
//!   * a key that is not admin → 403;
//!   * an admin key scoped to a product (a gateway's) → 403;
//!   * an engine-operator key → 200, the description;
//!   * Swagger UI is not mounted.
//!
//! On, it is public, as it was before this setting existed.

use actix_web::{test, web};
use serde_json::json;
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
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};

mod common;

const OPERATOR_KEY: &str = "docs-operator-key";
const GATEWAY_KEY: &str = "docs-gateway-key";
const READER_KEY: &str = "docs-reader-key";
const DOCS: &str = "/api-docs/openapi.json";

async fn state(public_api_docs: bool) -> AppState {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    config.server.public_api_docs = public_api_docs;
    config.api_keys.keys = vec![
        OPERATOR_KEY.to_string(),
        GATEWAY_KEY.to_string(),
        READER_KEY.to_string(),
    ];
    config.api_keys.admin_keys = vec![OPERATOR_KEY.to_string(), GATEWAY_KEY.to_string()];
    config.api_keys.product_keys = vec![format!("{GATEWAY_KEY}:pimatika")];

    let db = create_pool(&config.database)
        .await
        .expect("Failed to initialize test database");
    let challenge_config = ChallengeConfig {
        version: "1.0".to_string(),
        challenge_type: "geometric".to_string(),
        target_set: "greek".to_string(),
        parameters: ChallengeParameters {
            max_ops: 5,
            min_ops: 2,
            ttl_seconds: 300,
            seed_range: [1_000_000, 9_999_999],
            proof_version: 1,
        },
        operations: vec![OperationConfig {
            r#type: "rotate".to_string(),
            enabled: true,
            weight: 30,
            params: [("angles".to_string(), json!([90, 180, 270]))]
                .into_iter()
                .collect(),
        }],
        custom_sequences: Default::default(),
        security: Default::default(),
        monitoring: Default::default(),
    };

    AppState {
        api_keys: Arc::new(config.api_keys.keys.clone()),
        admin_keys: Arc::new(config.api_keys.admin_keys.clone()),
        jwt_secret: Arc::new(config.jwt.secret.clone()),
        tenant_service: Arc::new(TenantService::new(config.tenancy.default_tenant.clone())),
        config: Arc::new(config),
        db: Arc::new(db),
        ip_whitelist: Arc::new(IpWhitelist::new(false)),
        totp_manager: Arc::new(
            TotpManager::new(
                "AAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                "sawabona".to_string(),
                "Sawabona".to_string(),
            )
            .expect("Failed to create TOTP manager"),
        ),
        security_monitor: Arc::new(Mutex::new(SecurityMonitor::new(5, 300))),
        challenge_engine: Arc::new(
            ChallengeEngine::new(challenge_config).expect("Failed to create challenge engine"),
        ),
        challenge_storage: Arc::new(InMemoryChallengeStorage::new()),
        plan_pubsub: None,
        rate_limiter: Default::default(),
    }
}

async fn status(public_api_docs: bool, path: &str, key: Option<&str>) -> u16 {
    let app = test::init_service(create_router(web::Data::new(state(public_api_docs).await))).await;
    let mut req = test::TestRequest::get().uri(path);
    if let Some(key) = key {
        req = req.insert_header(("Authorization", format!("ApiKey {key}")));
    }
    // The auth middleware refuses with a service error, not a handler
    // response, so `try_call_service` hands it back as `Err`.
    match test::try_call_service(&app, req.to_request()).await {
        Ok(resp) => resp.status().as_u16(),
        Err(e) => e.as_response_error().status_code().as_u16(),
    }
}

#[actix_web::test]
async fn closed_by_default() {
    assert!(!Config::default().server.public_api_docs);
}

#[actix_web::test]
async fn closed_refuses_a_stranger() {
    assert_eq!(status(false, DOCS, None).await, 401);
}

#[actix_web::test]
async fn closed_refuses_a_key_that_is_not_admin() {
    assert_eq!(status(false, DOCS, Some(READER_KEY)).await, 403);
}

#[actix_web::test]
async fn closed_refuses_an_admin_key_scoped_to_a_product() {
    assert_eq!(status(false, DOCS, Some(GATEWAY_KEY)).await, 403);
}

#[actix_web::test]
async fn closed_serves_the_description_to_an_operator() {
    let app = test::init_service(create_router(web::Data::new(state(false).await))).await;
    let req = test::TestRequest::get()
        .uri(DOCS)
        .insert_header(("Authorization", format!("ApiKey {OPERATOR_KEY}")))
        .to_request();
    let body: serde_json::Value = test::call_and_read_body_json(&app, req).await;
    assert!(body["openapi"].is_string(), "not an OpenAPI document");
    assert!(body["paths"].as_object().is_some_and(|p| !p.is_empty()));
}

#[actix_web::test]
async fn closed_mounts_no_swagger_ui() {
    // Even an operator finds no page: Swagger UI cannot send the key.
    assert_eq!(
        status(false, "/swagger-ui/index.html", Some(OPERATOR_KEY)).await,
        404
    );
}

#[cfg(feature = "swagger-ui")]
#[actix_web::test]
async fn opened_it_is_public() {
    assert_eq!(status(true, DOCS, None).await, 200);
}
