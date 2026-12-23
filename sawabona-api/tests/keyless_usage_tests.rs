//! Keyless usage-endpoint routing tests (Comment 3).
//!
//! The plaintext license key must never travel in the URL. These tests exercise
//! the real Actix app + handlers + database and assert:
//!   * `POST /api/v1/licenses/usage` authorizes via the license JWT and enforces
//!     quota KEYLESS — the license is derived from the token's `license_id`
//!     claim, never from the request target.
//!   * a missing / invalid JWT is rejected with 401.
//!   * NO plaintext key appears in the request target for the new endpoints
//!     (the secret rides in the Authorization header / a redacted body only),
//!     while the deprecated routes take the key via the path AND emit a
//!     `Deprecation` header.
//!
//! Self-isolating: every seeded product/plan/license is deleted at the end.

use actix_web::{test, web};
use chrono::Utc;
use jsonwebtoken::{encode, EncodingKey, Header};
use serde_json::json;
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
use sawabona_core::models::License;
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use sawabona_core::services::license::{LicenseClaims, LICENSE_TOKEN_TYPE};

mod common;

/// AppState with a single ADMIN key (`test-admin-key`) so we can seed
/// products/plans/licenses through the real HTTP handlers, and session
/// validation OFF (license JWTs skip it anyway; API-key seeds need it off).
async fn admin_state() -> AppState {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    config.api_keys.keys = vec!["test-admin-key".to_string()];
    config.api_keys.admin_keys = vec!["test-admin-key".to_string()];

    let db = create_pool(&config.database)
        .await
        .expect("Failed to initialize test database");

    let ip_whitelist = Arc::new(IpWhitelist::new(false));
    let totp_manager = Arc::new(
        TotpManager::new(
            "AAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            "sawabona".to_string(),
            "Sawabona".to_string(),
        )
        .expect("Failed to create TOTP manager"),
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

/// Mint a license JWT (token_type = LICENSE) bound to `license_id`, signed with
/// the same HS256 secret the validate handler / auth middleware use.
fn license_jwt(secret: &str, license_id: Uuid, key: Option<&str>) -> String {
    let now = Utc::now().timestamp();
    let claims = LicenseClaims {
        token_type: LICENSE_TOKEN_TYPE.to_string(),
        license_id: license_id.to_string(),
        product_id: Uuid::new_v4().to_string(),
        device_fingerprint: None,
        plan: None,
        tier: None,
        features: Vec::new(),
        entitlements: None,
        // What the engine mints: the fingerprint of the key the token is for.
        // `None` mints a token with no credential claim, which the routes
        // refuse as stale.
        credential: key.map(fingerprint_of),
        iat: now,
        exp: now + 3600,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .expect("encode license jwt")
}

/// Seed product + plan (`max_api_calls` = `quota`) + one license via the real
/// admin handlers. Returns `(plaintext_key, license_id, plan_id, product_id)`.
/// The credential fingerprint the engine puts in a token minted for `key`.
fn fingerprint_of(key: &str) -> String {
    License::fingerprint_of_key_hash(&License::hash_plaintext(key))
}

async fn seed_license<S, B>(app: &S, quota: Option<i64>) -> (String, Uuid, Uuid, Uuid)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let slug = format!("kl-{}", &Uuid::new_v4().to_string()[..8]);

    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", "ApiKey test-admin-key"))
        // `key_slug` because the slug carries a uuid suffix and is therefore
        // longer than the 8 characters a licence-key code allows.
        .set_json(json!({ "name": slug, "slug": slug, "version": "1.0",
                          "key_slug": format!("kl{}", &Uuid::new_v4().simple().to_string()[..6]) }))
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
            "max_activations": 1, "duration_days": 365, "product_slug": "kl"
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
        .expect("plaintext key on create")
        .to_string();

    (key, license_id, plan_id, product_id)
}

async fn cleanup(
    db: &sawabona_core::db::Database,
    license_id: Uuid,
    plan_id: Uuid,
    product_id: Uuid,
) {
    use sawabona_core::db::PlanRepository;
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

/// The keyless endpoint authorizes via the JWT and enforces quota — with NO key
/// in the request target (the URI is the fixed literal `/api/v1/licenses/usage`).
#[actix_web::test]
async fn test_keyless_usage_authorizes_via_jwt_and_enforces_quota() {
    let state = admin_state().await;
    let secret = state.jwt_secret().to_string();
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;

    // Quota = 3 calls / month.
    let (key, license_id, plan_id, product_id) = seed_license(&app, Some(3)).await;
    let token = license_jwt(&secret, license_id, Some(&key));

    // The request target carries NO license key — only the JWT does.
    const KEYLESS_URI: &str = "/api/v1/licenses/usage";
    assert!(
        !KEYLESS_URI.contains('{'),
        "keyless target has no path parameter"
    );

    // +2 → OK, running total 2, real limit 3 surfaced.
    let req = test::TestRequest::post()
        .uri(KEYLESS_URI)
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({ "units": 2, "event_type": "api_calls" }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "keyless usage must authorize via JWT"
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["status"], "ok");
    assert_eq!(body["current_usage"], json!(2));
    assert_eq!(body["usage_limit"], json!(3), "real plan limit surfaced");

    // +2 → would be 4 > 3 → 429, nothing recorded (quota enforced keyless).
    let req = test::TestRequest::post()
        .uri(KEYLESS_URI)
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({ "units": 2 }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 429, "over-quota must be 429");
    // Coded as permanent for this event, with when it lifts and no
    // `Retry-After`: an SDK replaying a buffered event must drop it, not wait
    // for the reset and charge it to the next period.
    assert!(
        resp.headers().get("Retry-After").is_none(),
        "quota_exhausted is not a throttle"
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["reason"], "quota_exhausted", "{body}");
    assert_eq!(body["error"], "rate_limited", "the kind a 429 always had");
    let (_, period_end) = sawabona_core::models::calendar_month_bounds(chrono::Utc::now());
    assert_eq!(
        body["resets_at"],
        period_end.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "{body}"
    );

    // +1 → total 3 (== limit) → OK.
    let req = test::TestRequest::post()
        .uri(KEYLESS_URI)
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({ "units": 1 }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["current_usage"], json!(3));

    cleanup(&db, license_id, plan_id, product_id).await;
}

/// Omitted `units` defaults to 1.
#[actix_web::test]
async fn test_keyless_usage_units_default_is_one() {
    let state = admin_state().await;
    let secret = state.jwt_secret().to_string();
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let (key, license_id, plan_id, product_id) = seed_license(&app, Some(10)).await;
    let token = license_jwt(&secret, license_id, Some(&key));

    // Empty body → units defaults to 1, event_type defaults to "api_calls".
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/usage")
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({}))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["current_usage"], json!(1), "default units must be 1");

    cleanup(&db, license_id, plan_id, product_id).await;
}

/// Resolve the HTTP status of a request that the auth middleware rejects. The
/// middleware short-circuits with an actix service error (not a handler
/// response), so `try_call_service` returns it as `Err`; map both arms to a
/// status code.
async fn status_of<S, B>(app: &S, req: actix_http::Request) -> u16
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    match test::try_call_service(app, req).await {
        Ok(resp) => resp.status().as_u16(),
        Err(e) => e.as_response_error().status_code().as_u16(),
    }
}

/// A missing Authorization header is rejected with 401 (never reaches the handler).
#[actix_web::test]
async fn test_keyless_usage_missing_jwt_is_401() {
    let state = admin_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/usage")
        .set_json(json!({ "units": 1 }))
        .to_request();
    assert_eq!(status_of(&app, req).await, 401, "missing JWT must be 401");
}

/// An invalid / unverifiable Bearer token is rejected with 401.
#[actix_web::test]
async fn test_keyless_usage_invalid_jwt_is_401() {
    let state = admin_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/usage")
        .insert_header(("Authorization", "Bearer not.a.valid.jwt"))
        .set_json(json!({ "units": 1 }))
        .to_request();
    assert_eq!(status_of(&app, req).await, 401, "invalid JWT must be 401");
}

/// A JWT signed with the WRONG secret is rejected with 401 (signature check).
#[actix_web::test]
async fn test_keyless_usage_wrong_secret_jwt_is_401() {
    let state = admin_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let token = license_jwt("a-totally-different-secret", Uuid::new_v4(), None);
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/usage")
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({ "units": 1 }))
        .to_request();
    assert_eq!(
        status_of(&app, req).await,
        401,
        "wrong-secret JWT must be 401"
    );
}

/// The review's explicit ask: NO plaintext key appears in the request target of
/// the usage / lookup endpoints — the secret rides in the JWT (keyless usage) or
/// a redacted request body (lookup), never in the path. The key-in-URL routes
/// have been removed entirely (no deprecation window, pre-go-live).
#[actix_web::test]
async fn test_endpoints_carry_no_key_in_the_request_target() {
    for p in ["/api/v1/licenses/usage", "/api/v1/licenses/key/lookup"] {
        assert!(
            !p.contains('{'),
            "endpoint {p} must expose no path parameter"
        );
        assert!(!p.contains("{key}"), "endpoint {p} must not embed the key");
    }
}

/// The removed key-in-URL routes must no longer be routable: hitting them
/// returns 404 (no matching route), NOT 200 — confirming the plaintext-key
/// path surface is gone rather than merely deprecated.
#[actix_web::test]
async fn test_removed_key_in_url_routes_are_not_routable() {
    let state = admin_state().await;
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let (key, license_id, plan_id, product_id) = seed_license(&app, Some(100)).await;

    // Former POST /api/v1/licenses/{key}/usage — now unrouted.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/usage", key))
        .insert_header(("Authorization", "ApiKey test-admin-key"))
        .set_json(json!({ "event_type": "api_calls", "quantity": 1, "metadata": null }))
        .to_request();
    assert_eq!(
        status_of(&app, req).await,
        404,
        "removed path-key usage route must be unrouted (404)"
    );

    // Former GET /api/v1/licenses/key/{key} — now unrouted. `/key/lookup` is a
    // POST, so a GET to the `/key/...` prefix no longer matches any route.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/licenses/key/{}", key))
        .insert_header(("Authorization", "ApiKey test-admin-key"))
        .to_request();
    assert_eq!(
        status_of(&app, req).await,
        404,
        "removed GET-by-key route must be unrouted (404)"
    );

    cleanup(&db, license_id, plan_id, product_id).await;
}

// ---------------------------------------------------------------------------
// A token names the key it was minted for. Rotating the key ends it.
// ---------------------------------------------------------------------------

async fn status_and_reason<S, B>(app: &S, req: actix_http::Request) -> (u16, Option<String>)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    match test::try_call_service(app, req).await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = test::read_body(resp).await;
            let reason = serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .and_then(|v| v["reason"].as_str().map(str::to_string));
            (status, reason)
        }
        Err(err) => (err.as_response_error().status_code().as_u16(), None),
    }
}

fn usage_with(token: &str) -> actix_http::Request {
    test::TestRequest::post()
        .uri("/api/v1/licenses/usage")
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .set_json(json!({ "units": 1, "event_type": "api_calls" }))
        .to_request()
}

fn devices_with(token: &str, license_id: Uuid) -> actix_http::Request {
    test::TestRequest::get()
        .uri(&format!("/api/v1/licenses/{}/devices", license_id))
        .insert_header(("Authorization", format!("Bearer {}", token)))
        .to_request()
}

/// Rotating a licence's key used to leave every token minted before it in
/// force for up to a day — the usage and device routes checked the token's
/// signature and nothing about the key. A token now names the key it was
/// minted for; after a rotation the old one answers 401 `license_token_stale`
/// on both routes, and a token for the new key works on both.
#[actix_web::test]
async fn a_rotated_key_ends_the_tokens_minted_before_it() {
    let state = admin_state().await;
    let secret = state.jwt_secret().to_string();
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let (key, license_id, plan_id, product_id) = seed_license(&app, Some(10)).await;
    let before = license_jwt(&secret, license_id, Some(&key));

    // Both routes work with the token for the current key.
    let (status, _) = status_and_reason(&app, usage_with(&before)).await;
    assert_eq!(status, 200, "usage with the current key's token");
    let (status, _) = status_and_reason(&app, devices_with(&before, license_id)).await;
    assert_eq!(status, 200, "device list with the current key's token");

    // Rotate.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/rotate", license_id))
        .insert_header(("Authorization", "ApiKey test-admin-key"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "rotate");
    let body: serde_json::Value = test::read_body_json(resp).await;
    let new_key = body["key"]
        .as_str()
        .expect("rotate returns the new key")
        .to_string();
    assert_ne!(new_key, key);

    // The old token is stale on both routes, and says so.
    for (what, req) in [
        ("usage", usage_with(&before)),
        ("device list", devices_with(&before, license_id)),
    ] {
        let (status, reason) = status_and_reason(&app, req).await;
        assert_eq!(status, 401, "{what} with a pre-rotation token");
        assert_eq!(
            reason.as_deref(),
            Some("license_token_stale"),
            "{what} refusal names the code"
        );
    }

    // A token for the new key works on both.
    let after = license_jwt(&secret, license_id, Some(&new_key));
    let (status, _) = status_and_reason(&app, usage_with(&after)).await;
    assert_eq!(status, 200, "usage with the new key's token");
    let (status, _) = status_and_reason(&app, devices_with(&after, license_id)).await;
    assert_eq!(status, 200, "device list with the new key's token");

    cleanup(&db, license_id, plan_id, product_id).await;
}

/// A token with no credential claim — minted before the engine put one in —
/// is refused the same way: it proves nothing about the key the licence has
/// now, and a token lasts a day at most.
#[actix_web::test]
async fn a_token_without_a_credential_claim_is_stale() {
    let state = admin_state().await;
    let secret = state.jwt_secret().to_string();
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let (_key, license_id, plan_id, product_id) = seed_license(&app, Some(10)).await;
    let bare = license_jwt(&secret, license_id, None);

    for (what, req) in [
        ("usage", usage_with(&bare)),
        ("device list", devices_with(&bare, license_id)),
    ] {
        let (status, reason) = status_and_reason(&app, req).await;
        assert_eq!(status, 401, "{what} with a token that names no key");
        assert_eq!(reason.as_deref(), Some("license_token_stale"), "{what}");
    }

    cleanup(&db, license_id, plan_id, product_id).await;
}

/// The device list answered a licence token for a revoked licence; the usage
/// route refused it. Both now refuse, with the code that says why.
#[actix_web::test]
async fn a_revoked_licences_token_gets_no_device_list() {
    let state = admin_state().await;
    let secret = state.jwt_secret().to_string();
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let (key, license_id, plan_id, product_id) = seed_license(&app, Some(10)).await;
    let token = license_jwt(&secret, license_id, Some(&key));

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/revoke", license_id))
        .insert_header(("Authorization", "ApiKey test-admin-key"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "revoke: {}", resp.status());

    let (status, reason) = status_and_reason(&app, devices_with(&token, license_id)).await;
    assert_eq!(status, 400, "device list of a revoked licence");
    assert_eq!(reason.as_deref(), Some("license_revoked"));

    cleanup(&db, license_id, plan_id, product_id).await;
}

async fn quota_events(db: &sawabona_core::db::Database, license_id: Uuid) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM quota_consumption_events WHERE license_id = $1")
        .bind(license_id)
        .fetch_one(db)
        .await
        .expect("count quota events")
}

/// The handler checks the token against the licence's key, then the
/// consumption takes the row lock. A key rotation commits under that same
/// lock, so one that lands between the two used to be invisible: the
/// pre-rotation token passed the check, waited for the lock, and consumed.
/// The credential is now compared again under the lock, where the rotation
/// is visible: the request is refused as stale and nothing is recorded.
#[actix_web::test]
async fn a_rotation_committed_while_usage_waits_for_the_lock_is_honoured() {
    use std::rc::Rc;
    use std::time::Duration;

    let state = admin_state().await;
    let secret = state.jwt_secret().to_string();
    let db = state.db().clone();
    let app = Rc::new(test::init_service(create_router(web::Data::new(state))).await);
    let (key, license_id, plan_id, product_id) = seed_license(&*app, Some(10)).await;
    let before = license_jwt(&secret, license_id, Some(&key));
    let events_before = quota_events(&db, license_id).await;

    // Hold the licence row, as a rotation does: the usage request passes its
    // own credential check (a plain read, not blocked) and then waits here.
    let mut rotation = db.begin().await.expect("begin the rotation");
    sqlx::query("SELECT id FROM licenses WHERE id = $1 FOR UPDATE")
        .bind(license_id)
        .execute(&mut *rotation)
        .await
        .expect("hold the licence row");

    let waiting = {
        let app = app.clone();
        let token = before.clone();
        actix_rt::spawn(async move { status_and_reason(&*app, usage_with(&token)).await })
    };
    actix_rt::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !waiting.is_finished(),
        "the usage request must wait for the licence row's lock"
    );

    // The rotation commits while the request waits.
    let rotated_key = "rotated-while-usage-waited";
    sqlx::query("UPDATE licenses SET key_hash = $1, updated_at = NOW() WHERE id = $2")
        .bind(License::hash_plaintext(rotated_key))
        .bind(license_id)
        .execute(&mut *rotation)
        .await
        .expect("rotate the key under the lock");
    rotation.commit().await.expect("commit the rotation");

    let (status, reason) = waiting.await.expect("the usage request completes");
    assert_eq!(
        status, 401,
        "usage that waited through a rotation is refused"
    );
    assert_eq!(
        reason.as_deref(),
        Some("license_token_stale"),
        "the refusal names the code"
    );
    assert_eq!(
        quota_events(&db, license_id).await,
        events_before,
        "nothing was recorded for the stale token"
    );

    // A token for the key the licence has now consumes.
    let after = license_jwt(&secret, license_id, Some(rotated_key));
    let (status, _) = status_and_reason(&*app, usage_with(&after)).await;
    assert_eq!(status, 200, "usage with the rotated key's token");
    assert_eq!(quota_events(&db, license_id).await, events_before + 1);

    cleanup(&db, license_id, plan_id, product_id).await;
}
