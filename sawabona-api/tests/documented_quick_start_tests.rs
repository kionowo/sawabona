//! The quick-start, run the way the documentation writes it.
//!
//! `docs/GETTING-STARTED.md` and `docs/guides/REFERENCE.md` tell a new
//! integrator to create a product, then a plan, then a licence, with one header:
//! `Authorization: ApiKey <admin key>`. Until 2026-08-25 every one of those
//! commands answered 401, for three reasons that each looked like someone else's
//! problem:
//!
//! * the docs named `X-API-Key`, a header the auth middleware has never read;
//! * they claimed an instance with no keys configured leaves management
//!   endpoints open, which no route has ever done — there is no open mode;
//! * `config/development.toml` shipped the fixture key in `keys` only, so a
//!   caller who found the right header still failed `require_admin`, which
//!   reads `admin_keys`.
//!
//! Documentation cannot be kept true by reading it, so this runs it. The key is
//! not typed here: it comes out of the config the docs name, so a change to that
//! file that breaks the documented flow fails here rather than at a stranger's
//! first hour.

mod common;

use actix_web::{test, web};
use serde_json::json;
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
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use std::sync::{Arc, Mutex};

/// The key lists exactly as `config/development.toml` writes them.
///
/// Read from the file rather than through `Config::from_env()`, which resolves
/// `config/` relative to the working directory — for a test binary that is the
/// package root, so it finds nothing and silently falls back to a default with
/// no keys at all. A test that accepted that fallback would pass while the
/// shipped file said anything whatsoever, which is the one thing it must not do.
///
/// A two-line scanner instead of a TOML dependency: these are the only two keys
/// it needs, and the file is ours.
fn shipped_key_lists() -> (Vec<String>, Vec<String>) {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../config/development.toml");
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("config/development.toml must be readable: {e}"));

    let mut keys = Vec::new();
    let mut admin_keys = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let target = if line.starts_with("admin_keys") {
            &mut admin_keys
        } else if line.starts_with("keys") {
            &mut keys
        } else {
            continue;
        };
        for chunk in line.split('"').skip(1).step_by(2) {
            target.push(chunk.to_string());
        }
    }
    (keys, admin_keys)
}

/// State carrying the shipped configuration's keys, and the admin key to use.
///
/// Deliberately not overridden: the point is to exercise what an operator who
/// changed nothing actually gets.
async fn state_from_shipped_config() -> (AppState, String) {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);

    let (shipped_keys, shipped_admin_keys) = shipped_key_lists();
    config.api_keys.keys = shipped_keys;
    config.api_keys.admin_keys = shipped_admin_keys;
    // The same reconciliation `from_env` performs: an admin key absent from
    // `keys` never reaches the handler that would honour it.
    config.api_keys.normalize();

    let admin_key = config.api_keys.admin_keys.first().cloned().expect(
        "config/development.toml must ship an admin key: the documented \
             quick-start uses one, and without it every management example is a \
             401 the reader cannot diagnose",
    );

    let db = create_pool(&config.database).await.expect("test database");
    sawabona_core::db::run_migrations(&db)
        .await
        .expect("migrations");

    let totp_manager = Arc::new(
        TotpManager::new(
            "JBSWY3DPEBLW64TMMQ======".to_string(),
            "sawabona".to_string(),
            "Sawabona".to_string(),
        )
        .expect("totp"),
    );
    let tenant_service = Arc::new(TenantService::new(config.tenancy.default_tenant.clone()));
    let jwt_secret = Arc::new(config.jwt.secret.clone());
    let api_keys = Arc::new(config.api_keys.keys.clone());
    let admin_keys = Arc::new(config.api_keys.admin_keys.clone());

    let state = AppState {
        config: Arc::new(config),
        db: Arc::new(db),
        ip_whitelist: Arc::new(IpWhitelist::new(false)),
        totp_manager,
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
    };
    (state, admin_key)
}

/// Product, plan, licence — the three documented calls, in order.
#[actix_web::test]
async fn the_documented_quick_start_runs_against_the_router() {
    let (state, admin_key) = state_from_shipped_config().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let auth = format!("ApiKey {admin_key}");

    // A slug of its own so re-running the suite does not collide, still within
    // the licence-key rule the docs state: 1-8 characters, no underscore.
    let slug = format!("qs{}", &Uuid::new_v4().simple().to_string()[..6]);

    // 1. Create a product.
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", auth.clone()))
        .set_json(json!({
            "name": "My App",
            "slug": slug,
            "version": "1.0.0",
            "description": "Demo product",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(
        status.is_success(),
        "step 2 of GETTING-STARTED.md must succeed as written, got {status}: {body}"
    );
    let product_id = body["id"].as_str().expect("the product's id").to_string();

    // 2. Create a plan for it.
    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", auth.clone()))
        .set_json(json!({
            "name": "Pro",
            "product_id": product_id,
            "slug": "pro",
            "tier": "pro",
            "price_monthly": 4900,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(
        status.is_success(),
        "step 3 must succeed as written, got {status}: {body}"
    );
    let plan_id = body["id"].as_str().expect("the plan's id").to_string();

    // 3. Issue a licence, and get the plaintext key back exactly once.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", auth))
        .set_json(json!({
            "product_id": product_id,
            "plan_id": plan_id,
            "max_activations": 5,
            "duration_days": 365,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(
        status.is_success(),
        "step 4 must succeed as written, got {status}: {body}"
    );
    let key = body["key"].as_str().expect(
        "the plaintext key is returned exactly once, and the docs tell the reader \
         to copy it from here",
    );
    assert_eq!(
        key.split('_').count(),
        6,
        "a licence key is six underscore-separated segments; '{key}' would be \
         misread by every consumer that indexes them by position"
    );
}

/// The status a refused request ends with, whichever way the refusal travels.
///
/// The auth middleware returns its 401 as a service **error**, not as a
/// response, so `test::call_service` panics on it and a test written that way
/// fails on a correct refusal. Both shapes mean the same thing to a caller, and
/// this reads the status out of either.
async fn refusal_status<S, B, E>(app: &S, req: actix_http::Request) -> u16
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = E,
    >,
    E: std::fmt::Debug + Into<actix_web::Error>,
{
    match test::try_call_service(app, req).await {
        Ok(response) => response.status().as_u16(),
        Err(err) => {
            let err: actix_web::Error = err.into();
            err.as_response_error().status_code().as_u16()
        }
    }
}

/// The claim that was removed from the docs, asserted so it cannot come back.
///
/// No route among these is open, with or without keys configured — and the
/// header the docs used to name is not a way in either.
#[actix_web::test]
async fn management_endpoints_are_never_open() {
    let (state, admin_key) = state_from_shipped_config().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let body = json!({
        "name": "My App",
        "slug": "openchk",
        "version": "1.0.0",
    });

    for path in ["/api/v1/products", "/api/v1/plans", "/api/v1/licenses"] {
        let req = test::TestRequest::post()
            .uri(path)
            .set_json(&body)
            .to_request();
        assert_eq!(
            refusal_status(&app, req).await,
            401,
            "{path} answered without an Authorization header — the docs claimed \
             this for years and it was never true; if it becomes true, it is a \
             hole, not a feature"
        );
    }

    // `X-API-Key` is what the docs named. It has never been read, so a caller
    // following them held a valid key and was refused anyway.
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("X-API-Key", admin_key.clone()))
        .set_json(&body)
        .to_request();
    assert_eq!(
        refusal_status(&app, req).await,
        401,
        "X-API-Key must stay unread, or the docs that name Authorization are \
         wrong instead"
    );
}

/// The fixture key must be admin, not merely admitted.
///
/// This is the third of the three reasons the documented flow failed, and the
/// only one invisible from the docs: a key in `keys` and not in `admin_keys`
/// passes the middleware and is then refused by the handler, which reads like a
/// broken server rather than a missing privilege.
#[actix_web::test]
async fn the_shipped_fixture_key_carries_admin_rights() {
    let (state, admin_key) = state_from_shipped_config().await;
    assert!(
        state.config.api_keys.keys.contains(&admin_key),
        "an admin key that is not in `keys` never reaches the handler; \
         `normalize()` exists to prevent exactly this and must have run"
    );
    assert!(
        state.config.api_keys.is_admin(&admin_key),
        "the key the docs tell a reader to use must satisfy require_admin"
    );
}
