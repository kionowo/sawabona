//! Usage tracking integration tests
//!
//! These tests verify that the usage tracking endpoint correctly records
//! quota consumption events and returns accurate usage counts.
//! They run against the real Actix app with actual handlers and database.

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
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);

    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }

    // Run with DEFAULT security config (session validation ON) — license JWTs
    // are no longer routed through DB-backed session validation, so no
    // test-only override is required to exercise Bearer auth.
    // Every request below sends `ApiKey test-admin-key`, so install it — do not
    // install it only when the ambient configuration has none. A `SAWABONA_*`
    // key in the environment, which CI sets for the e2e engine beside these
    // tests, left `keys` non-empty and this key out of it, and four tests
    // answered 401 against a configuration they had not chosen. Every sibling
    // file in this directory assigns it outright.
    config.api_keys.keys = vec!["test-admin-key".to_string()];

    let db = create_pool(&config.database)
        .await
        .expect("Failed to initialize test database");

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
            .expect("Failed to create TOTP manager")
        }),
    );
    let security_monitor = Arc::new(Mutex::new(SecurityMonitor::new(5, 300)));
    let tenant_service = Arc::new(TenantService::new(config.tenancy.default_tenant.clone()));
    let jwt_secret = Arc::new(config.jwt.secret.clone());
    let api_keys = Arc::new(config.api_keys.keys.clone());
    let admin_keys = Arc::new(config.api_keys.admin_keys.clone());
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
        operations: vec![
            OperationConfig {
                r#type: "rotate".to_string(),
                enabled: true,
                weight: 30,
                params: [("angles".to_string(), serde_json::json!([90, 180, 270]))]
                    .into_iter()
                    .collect(),
            },
            OperationConfig {
                r#type: "mirror_h".to_string(),
                enabled: true,
                weight: 20,
                params: Default::default(),
            },
        ],
        custom_sequences: Default::default(),
        security: Default::default(),
        monitoring: Default::default(),
    };
    let challenge_engine = Arc::new(
        ChallengeEngine::new(challenge_config).expect("Failed to create challenge engine"),
    );
    let challenge_storage = Arc::new(InMemoryChallengeStorage::new());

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
        challenge_engine,
        challenge_storage,
        plan_pubsub: None,
        rate_limiter: Default::default(),
    }
}

/// Generate a valid JWT token for authenticated requests
fn generate_test_jwt(jwt_secret: &str) -> String {
    let now = Utc::now().timestamp();
    let claims = LicenseClaims {
        token_type: sawabona_core::services::license::LICENSE_TOKEN_TYPE.to_string(),
        // A license JWT's `license_id` MUST be a valid UUID — the auth
        // middleware rejects a malformed claim with 401 (per-resource
        // authorization-bypass guard). Real tokens carry `license.id`; use a
        // valid UUID here so this test exercises the auth-passes path.
        license_id: "00000000-0000-0000-0000-000000000001".to_string(),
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
    .expect("Failed to encode test JWT")
}

/// The status of a request the middleware may refuse: a refusal comes back as
/// an error from the service, not as a response.
async fn status_of<S, B>(app: &S, req: actix_http::Request) -> u16
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
{
    match test::try_call_service(app, req).await {
        Ok(resp) => resp.status().as_u16(),
        Err(err) => err.as_response_error().status_code().as_u16(),
    }
}

/// A JWT signed with the engine secret, of any `token_type`.
fn signed_token_of_type(jwt_secret: &str, token_type: &str) -> String {
    let now = Utc::now().timestamp();
    let claims = LicenseClaims {
        token_type: token_type.to_string(),
        license_id: "00000000-0000-0000-0000-000000000001".to_string(),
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
    .expect("encode")
}

/// A Bearer token that is not a licence token is refused, whatever it is.
///
/// The engine had a session feature nothing ever issued: an opaque session
/// token failed JWT parsing, and a signed JWT of another type went to a session
/// store that nothing wrote — refused only while session validation was on.
/// With it off, such a JWT reached the handlers with the default `Write` role.
/// Sessions are removed; a Bearer token is a licence token or nothing.
#[actix_web::test]
async fn test_a_bearer_token_that_is_not_a_licence_token_is_refused() {
    let state = create_test_app_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let opaque = "3f9a1c0e7b2d4a6f8c1e3b5d7f9a2c4e6b8d0f1a3c5e7b9d2f4a6c8e0b1d3f5a".to_string();
    let session_jwt = signed_token_of_type(state.jwt_secret(), "session");

    for (what, bearer) in [
        ("an opaque session token", opaque),
        ("a signed session JWT", session_jwt),
    ] {
        for (method, uri) in [
            ("GET", "/api/v1/products"),
            ("POST", "/api/v1/licenses/nonexistent-key/usage"),
        ] {
            let req = match method {
                "GET" => test::TestRequest::get(),
                _ => test::TestRequest::post()
                    .set_json(json!({"event_type": "api_calls", "quantity": 1})),
            }
            .uri(uri)
            .insert_header(("Authorization", format!("Bearer {bearer}")))
            .to_request();
            assert_eq!(status_of(&app, req).await, 401, "{what} on {method} {uri}");
        }
    }
}

/// A licence token reaches its licence routes and no management route; an
/// API key still reaches management.
#[actix_web::test]
async fn test_a_licence_token_is_confined_and_an_api_key_still_manages() {
    let state = create_test_app_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let licence = generate_test_jwt(state.jwt_secret());

    let req = test::TestRequest::get()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("Bearer {licence}")))
        .to_request();
    assert_eq!(status_of(&app, req).await, 403);

    let req = test::TestRequest::get()
        .uri("/api/v1/products")
        .insert_header(("Authorization", "ApiKey test-admin-key"))
        .to_request();
    assert_eq!(status_of(&app, req).await, 200);
}

#[actix_web::test]
async fn test_usage_tracking_endpoint_records_event() {
    let state = create_test_app_state().await;
    let _token = generate_test_jwt(state.jwt_secret());
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    // First, look up a known license key via the DB to get a valid key.
    // We use the test license seeded by the test harness.
    let license_key = std::env::var("TEST_LICENSE_KEY")
        .unwrap_or_else(|_| "saw_test_widget_pro_1771772390".to_string());

    // Track usage
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/usage", license_key))
        .insert_header(("Authorization", "ApiKey test-admin-key".to_string()))
        .set_json(json!({
            "event_type": "api_calls",
            "quantity": 5,
            "metadata": {"source": "integration_test"}
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;

    // The endpoint should succeed if the license exists, or 404 if not
    let status = resp.status();
    let body = test::read_body(resp).await;
    let json: serde_json::Value = serde_json::from_slice(&body)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&body).to_string()}));

    if status.is_success() {
        // Verify response shape matches UsageTrackingResult
        assert_eq!(json["status"], "ok");
        assert!(json["message"].as_str().is_some());
        assert!(json["current_usage"].is_number());

        // Track again and verify cumulative count increases
        let req2 = test::TestRequest::post()
            .uri(&format!("/api/v1/licenses/{}/usage", license_key))
            .insert_header(("Authorization", "ApiKey test-admin-key".to_string()))
            .set_json(json!({
                "event_type": "api_calls",
                "quantity": 3,
                "metadata": null
            }))
            .to_request();

        let resp2 = test::call_service(&app, req2).await;
        assert!(resp2.status().is_success());

        let body2 = test::read_body(resp2).await;
        let json2: serde_json::Value = serde_json::from_slice(&body2).unwrap();
        assert_eq!(json2["status"], "ok");

        let first_usage = json["current_usage"].as_u64().unwrap();
        let second_usage = json2["current_usage"].as_u64().unwrap();
        assert!(
            second_usage >= first_usage + 3,
            "Expected cumulative usage to increase by at least 3: first={}, second={}",
            first_usage,
            second_usage
        );
    } else {
        // License not found in test DB — test is informational only
        assert_eq!(
            status.as_u16(),
            404,
            "Expected 404 for missing license, got {}: {:?}",
            status,
            json
        );
    }
}

#[actix_web::test]
async fn test_usage_tracking_rejects_unknown_license() {
    let state = create_test_app_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/nonexistent-key-12345/usage")
        .insert_header(("Authorization", "ApiKey test-admin-key"))
        .set_json(json!({
            "event_type": "api_calls",
            "quantity": 1,
            "metadata": null
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

/// A license JWT — exactly what `/api/v1/licenses/validate` returns to SDK
/// clients — presented as `Authorization: Bearer <jwt>` to a licence route
/// passes the auth middleware. An unknown license key yields 404 (auth passed,
/// license absent), never 401.
#[actix_web::test]
async fn test_license_jwt_bearer_accepted_on_a_licence_route() {
    let state = create_test_app_state().await;
    let token = generate_test_jwt(state.jwt_secret());
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    // The keyless route is the one a licence token reports usage on: the
    // licence is the token's own, so there is no key in the path to disagree
    // with it.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/usage")
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({
            "event_type": "api_calls",
            "units": 1,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    assert!(
        status != 401 && status != 403,
        "a license JWT Bearer token must pass the auth middleware on the keyless usage route, got {}",
        status,
    );

    // The keyed route is a management endpoint: a licence token naming a key
    // in the path is refused there, whatever the key.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/nonexistent-key-jwt-path/usage")
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({
            "event_type": "api_calls",
            "quantity": 1,
            "metadata": null
        }))
        .to_request();
    let refused = test::try_call_service(&app, req).await;
    let status = match refused {
        Ok(resp) => resp.status().as_u16(),
        Err(err) => err.as_response_error().status_code().as_u16(),
    };
    assert_eq!(
        status, 403,
        "a license token must not reach the keyed (management) usage route, got {}",
        status,
    );
}

#[actix_web::test]
async fn test_usage_tracking_response_shape() {
    let state = create_test_app_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let license_key = std::env::var("TEST_LICENSE_KEY")
        .unwrap_or_else(|_| "saw_test_widget_pro_1771772390".to_string());

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/usage", license_key))
        .insert_header(("Authorization", "ApiKey test-admin-key"))
        .set_json(json!({
            "event_type": "test_event",
            "quantity": 1,
            "metadata": null
        }))
        .to_request();

    let resp = test::call_service(&app, req).await;
    let body = test::read_body(resp).await;

    if let Ok(json) = serde_json::from_slice::<serde_json::Value>(&body) {
        // If we got a success response, verify it has the right fields
        if json.get("status").and_then(|s| s.as_str()) == Some("ok") {
            assert!(
                json.get("message").is_some(),
                "Response must have 'message' field"
            );
            assert!(
                json.get("current_usage").is_some(),
                "Response must have 'current_usage' field"
            );
            assert!(
                json.get("usage_limit").is_some(),
                "Response must have 'usage_limit' field"
            );
        }
    }
}

// ── C4: usage quantity bounds (no silent u64→i32 narrowing) ──────────────────
//
// `quantity` is u64 on the wire but persisted as an i32 `validation_count`.
// The handler rejects out-of-range quantities with 422 BEFORE any license
// lookup (checked conversion, not a wrapping `as i32`), so these assertions
// hold regardless of seed data. Accepted quantities pass the bound and reach
// the lookup (404 for an unknown key), proving they were NOT mis-rejected.

/// Build a usage-tracking request against an unknown license key with the
/// given raw JSON `quantity`.
/// Mint a license JWT for `license_id`, signed with the state's HS256 secret.
/// The auth middleware stamps the license scope from the CLAIM alone — it does
/// not look the license up — so a random id is enough to reach the handler.
fn license_bearer(jwt_secret: &str, license_id: uuid::Uuid, key: Option<&str>) -> String {
    let now = Utc::now().timestamp();
    let claims = LicenseClaims {
        token_type: sawabona_core::services::license::LICENSE_TOKEN_TYPE.to_string(),
        license_id: license_id.to_string(),
        product_id: uuid::Uuid::new_v4().to_string(),
        device_fingerprint: None,
        plan: None,
        tier: None,
        features: Vec::new(),
        entitlements: None,
        // What the engine mints: the fingerprint of the key the token is
        // for. A token for a licence that exists needs it to act; a token
        // for a licence that does not exist stops at the lookup either way.
        credential: key.map(|k| {
            sawabona_core::models::License::fingerprint_of_key_hash(
                &sawabona_core::models::License::hash_plaintext(k),
            )
        }),
        iat: now,
        exp: now + 3600,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(jwt_secret.as_bytes()),
    )
    .expect("encode license jwt")
}

/// A usage request for a license that does not exist, so the response tells us
/// WHERE the request stopped: 422 = the units bound rejected it before any
/// lookup; 404 = it passed the bound and reached the (failing) license lookup.
/// That ordering is the whole point of the C4 bound — a value that overflows
/// must never reach the persistence layer.
fn usage_req(jwt_secret: &str, units: serde_json::Value) -> actix_http::Request {
    let token = license_bearer(jwt_secret, uuid::Uuid::new_v4(), None);
    test::TestRequest::post()
        .uri("/api/v1/licenses/usage")
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({ "units": units, "event_type": "api_calls" }))
        .to_request()
}

#[actix_web::test]
async fn test_usage_quantity_zero_is_accepted_not_overflow() {
    let state = create_test_app_state().await;
    let secret = state.jwt_secret().to_string();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    // Zero is a harmless no-op quantity: it must pass the bound and reach the
    // license lookup (404 unknown key), NOT be rejected as invalid.
    let resp = test::call_service(&app, usage_req(&secret, json!(0u64))).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_web::test]
async fn test_usage_quantity_i32_max_is_accepted() {
    let state = create_test_app_state().await;
    let secret = state.jwt_secret().to_string();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    // The maximum accepted quantity (i32::MAX) must pass the bound.
    let resp = test::call_service(&app, usage_req(&secret, json!(2_147_483_647u64))).await;
    assert_eq!(resp.status().as_u16(), 404);
}

#[actix_web::test]
async fn test_usage_quantity_i32_max_plus_one_is_422() {
    let state = create_test_app_state().await;
    let secret = state.jwt_secret().to_string();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    // i32::MAX + 1 would wrap negative under a narrowing cast — must 422.
    let resp = test::call_service(&app, usage_req(&secret, json!(2_147_483_648u64))).await;
    assert_eq!(resp.status().as_u16(), 422);
}

#[actix_web::test]
async fn test_usage_quantity_u64_max_is_422() {
    let state = create_test_app_state().await;
    let secret = state.jwt_secret().to_string();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    // u64::MAX must be rejected, never truncated into a bogus count.
    let resp = test::call_service(&app, usage_req(&secret, json!(u64::MAX))).await;
    assert_eq!(resp.status().as_u16(), 422);
}

// ── C7: quota enforcement, calendar months, propagated read errors ───────────

use sawabona_core::db::{PlanRepository, QuotaRepository};
use sawabona_core::models::calendar_month_bounds;
use uuid::Uuid;

/// AppState with a real ADMIN key so we can seed products/plans/licenses via
/// the HTTP handlers (which require admin tier for catalog mutations).
async fn admin_usage_state() -> AppState {
    let state = create_test_app_state().await;
    // create_test_app_state sets keys=["test-admin-key"] but no admin_keys.
    // Rebuild with the same key promoted to admin.
    let mut config = (*state.config).clone();
    config.api_keys.keys = vec!["test-admin-key".to_string()];
    config.api_keys.admin_keys = vec!["test-admin-key".to_string()];
    AppState {
        config: Arc::new(config),
        api_keys: Arc::new(vec!["test-admin-key".to_string()]),
        admin_keys: Arc::new(vec!["test-admin-key".to_string()]),
        ..state
    }
}

/// Seed a product + plan (with `max_api_calls` = `quota`) + one license via the
/// real handlers. Returns `(license_key, license_id, plan_id, product_id)`.
async fn seed_metered_license<S, B>(app: &S, quota: Option<i64>) -> (String, Uuid, Uuid, Uuid)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let slug = format!("usg-{}", &Uuid::new_v4().to_string()[..8]);

    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", "ApiKey test-admin-key"))
        // `key_slug` because the slug carries a uuid suffix and is therefore
        // longer than the 8 characters a licence-key code allows.
        .set_json(json!({ "name": slug, "slug": slug, "version": "1.0",
                          "key_slug": format!("ug{}", &Uuid::new_v4().simple().to_string()[..6]) }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "seed product: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = Uuid::parse_str(body["id"].as_str().unwrap()).unwrap();

    let mut plan_json = json!({
        "name": "Metered", "product_id": product_id, "tier": "metered", "price_monthly": 0
    });
    if let Some(q) = quota {
        plan_json["max_api_calls"] = json!(q);
    }
    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", "ApiKey test-admin-key"))
        .set_json(plan_json)
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(resp.status().is_success(), "seed plan: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = Uuid::parse_str(body["id"].as_str().unwrap()).unwrap();

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", "ApiKey test-admin-key"))
        .set_json(json!({
            "product_id": product_id, "plan_id": plan_id,
            "max_activations": 1, "duration_days": 365, "product_slug": "usg"
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "seed license: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let license_id = Uuid::parse_str(body["id"].as_str().unwrap()).unwrap();
    let key = body["key"]
        .as_str()
        .expect("license create returns plaintext key")
        .to_string();

    (key, license_id, plan_id, product_id)
}

async fn cleanup(
    db: &sawabona_core::db::Database,
    license_id: Uuid,
    plan_id: Uuid,
    product_id: Uuid,
) {
    // quota_consumption_events cascade on license delete.
    let _ = sqlx::query("DELETE FROM licenses WHERE id = $1")
        .bind(license_id)
        .execute(db)
        .await;
    let _ = PlanRepository::delete(db, plan_id).await;
    let _ = sqlx::query("DELETE FROM products WHERE id = $1")
        .bind(product_id)
        .execute(db)
        .await;
}

/// Consume `units` against a SEEDED license, authorized the way the endpoint
/// requires: a license JWT, not an admin API key. The key-in-URL form this
/// helper used is gone (a54e367).
fn track(jwt_secret: &str, license_id: uuid::Uuid, key: &str, units: u64) -> actix_http::Request {
    let token = license_bearer(jwt_secret, license_id, Some(key));
    test::TestRequest::post()
        .uri("/api/v1/licenses/usage")
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({ "units": units, "event_type": "api_calls" }))
        .to_request()
}

/// Calendar-month boundaries (the pure function the handler uses): February,
/// a 31-day month, December rollover, and the half-open boundary contract.
#[actix_web::test]
async fn test_calendar_month_boundaries() {
    use chrono::{TimeZone, Utc};
    let at = |y, m, d, h, mi, s| Utc.with_ymd_and_hms(y, m, d, h, mi, s).single().unwrap();

    // Non-leap February = 28 days (NOT a fixed 30).
    let (s, e) = calendar_month_bounds(at(2026, 2, 15, 12, 0, 0));
    assert_eq!((s, e), (at(2026, 2, 1, 0, 0, 0), at(2026, 3, 1, 0, 0, 0)));
    assert_eq!((e - s).num_days(), 28);

    // Leap February = 29 days.
    let (s, e) = calendar_month_bounds(at(2028, 2, 1, 0, 0, 0));
    assert_eq!((e - s).num_days(), 29);

    // 31-day month.
    let (s, e) = calendar_month_bounds(at(2026, 1, 10, 0, 0, 0));
    assert_eq!((e - s).num_days(), 31);

    // December rolls into next January.
    let (s, e) = calendar_month_bounds(at(2026, 12, 31, 23, 59, 59));
    assert_eq!((s, e), (at(2026, 12, 1, 0, 0, 0), at(2027, 1, 1, 0, 0, 0)));

    // Half-open: last second of Jan and first second of Feb are different windows.
    let (jan_s, jan_e) = calendar_month_bounds(at(2026, 1, 31, 23, 59, 59));
    let (feb_s, _) = calendar_month_bounds(at(2026, 2, 1, 0, 0, 0));
    assert_ne!(jan_s, feb_s);
    assert_eq!(jan_e, feb_s);
}

/// Over-quota usage is rejected with 429 and the response surfaces the real
/// usage_limit; the rejected call records nothing.
#[actix_web::test]
async fn test_usage_over_quota_is_429_with_real_limit() {
    let state = admin_usage_state().await;
    let db = state.db().clone();
    let secret = state.jwt_secret().to_string();
    let app = test::init_service(create_router(web::Data::new(state))).await;

    // Quota = 3 calls / month.
    let (key, license_id, plan_id, product_id) = seed_metered_license(&app, Some(3)).await;

    // +2 → OK, total 2, limit surfaced as 3.
    let resp = test::call_service(&app, track(&secret, license_id, &key, 2)).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["current_usage"], json!(2));
    assert_eq!(
        body["usage_limit"],
        json!(3),
        "real plan limit must be surfaced"
    );

    // +2 → would be 4 > 3 → 429, nothing recorded.
    let resp = test::call_service(&app, track(&secret, license_id, &key, 2)).await;
    assert_eq!(
        resp.status().as_u16(),
        429,
        "over-quota must be rejected with 429"
    );

    // +1 → total 3 (== limit) → OK.
    let resp = test::call_service(&app, track(&secret, license_id, &key, 1)).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["current_usage"], json!(3));

    // +1 → 4 > 3 → 429.
    let resp = test::call_service(&app, track(&secret, license_id, &key, 1)).await;
    assert_eq!(resp.status().as_u16(), 429);

    cleanup(&db, license_id, plan_id, product_id).await;
}

/// Concurrent increments can never collectively exceed the cap: exactly `limit`
/// single-unit consumes succeed, the rest are rejected, and the persisted total
/// never passes the limit.
#[actix_web::test]
async fn test_usage_concurrent_increments_never_exceed_cap() {
    let state = admin_usage_state().await;
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;

    const LIMIT: i64 = 5;
    const TASKS: usize = 25;
    let (_key, license_id, plan_id, product_id) = seed_metered_license(&app, Some(LIMIT)).await;

    let (start, end) = calendar_month_bounds(chrono::Utc::now());

    // Fire TASKS concurrent single-unit consumes straight at the atomic
    // repository method (pool is Clone + Send + Sync).
    let mut handles = Vec::with_capacity(TASKS);
    for _ in 0..TASKS {
        let pool = db.clone();
        handles.push(tokio::spawn(async move {
            QuotaRepository::try_consume(
                &pool,
                license_id,
                plan_id,
                "deftnt",
                1,
                Some(LIMIT),
                start,
                end,
            )
            .await
            .expect("try_consume must not error")
        }));
    }

    let mut allowed = 0i64;
    let mut max_new_total = 0i64;
    for h in handles {
        let decision = h.await.expect("task join");
        if decision.allowed {
            allowed += 1;
        }
        max_new_total = max_new_total.max(decision.new_total);
        assert!(
            decision.new_total <= LIMIT,
            "new_total must never exceed the cap"
        );
    }

    assert_eq!(allowed, LIMIT, "exactly LIMIT consumes may succeed");
    assert!(max_new_total <= LIMIT);

    // Ground truth in PostgreSQL: total recorded usage == LIMIT, never more.
    let (persisted,): (i64,) = sqlx::query_as(
        "SELECT COALESCE(SUM(validation_count), 0) FROM quota_consumption_events \
         WHERE license_id = $1 AND timestamp >= $2 AND timestamp < $3",
    )
    .bind(license_id)
    .bind(start)
    .bind(end)
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(
        persisted, LIMIT,
        "persisted usage must equal the cap, never exceed it"
    );

    cleanup(&db, license_id, plan_id, product_id).await;
}

/// A repository read failure must PROPAGATE as an error — never be swallowed
/// into "0 usage → allow" (the old `.unwrap_or(0)` bug). A closed pool
/// deterministically forces the failure.
#[actix_web::test]
async fn test_usage_read_error_propagates_not_zero() {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    let pool = sawabona_core::db::create_pool(&config.database)
        .await
        .expect("pool connect");
    pool.close().await;

    let (start, end) = calendar_month_bounds(chrono::Utc::now());

    // Legacy read helper: closed pool errors, NOT Ok(0).
    let read = QuotaRepository::get_usage_for_license(&pool, Uuid::new_v4(), start, end).await;
    assert!(
        read.is_err(),
        "read on a closed pool must error, not read as 0 usage"
    );

    // Atomic consume: closed pool errors, so the handler surfaces 500 rather
    // than treating an unreadable quota as headroom.
    let consumed = QuotaRepository::try_consume(
        &pool,
        Uuid::new_v4(),
        Uuid::new_v4(),
        "deftnt",
        1,
        Some(10),
        start,
        end,
    )
    .await;
    assert!(
        consumed.is_err(),
        "try_consume on a closed pool must error, not allow"
    );
}
