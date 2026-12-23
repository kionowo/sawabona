//! HTTP-level integration tests for `PATCH /api/v1/plans/{id}` projection.
//!
//! Regression coverage for the bug where `PlanRepository::update` omitted the
//! `device_capped` column from its `UPDATE plans SET ...` statement: a PATCH
//! echoed the new value back in its 200 body but never persisted it, so the
//! change was silently lost on the next read from PostgreSQL.
//!
//! Every assertion reloads the plan straight from PostgreSQL (not from the
//! handler's echoed response) so we prove the column round-trips through the
//! database, in BOTH directions (false→true and true→false).

use actix_web::http::StatusCode;
use actix_web::{test, web};
use serde_json::json;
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
use sawabona_core::db::{create_pool, PlanRepository};
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use uuid::Uuid;

mod common;

const ADMIN_KEY: &str = "plan-patch-admin-key";

/// AppState wired to the shared dev DB with a single admin key. Does NOT
/// truncate — tests scope their own product/plan by a random slug so they
/// coexist with seed data.
async fn patch_test_state() -> AppState {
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
    config.api_keys.keys = vec![ADMIN_KEY.to_string()];
    config.api_keys.admin_keys = vec![ADMIN_KEY.to_string()];

    let db = create_pool(&config.database)
        .await
        .expect("test DB connection failed");

    let ip_whitelist = Arc::new(IpWhitelist::new(false));
    let totp_manager = Arc::new(
        TotpManager::new(
            "JBSWY3DPEBLW64TMMQ======".to_string(),
            "sawabona".to_string(),
            "Sawabona".to_string(),
        )
        .or_else(|_| {
            TotpManager::new(
                "AAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                "sawabona".to_string(),
                "Sawabona".to_string(),
            )
        })
        .expect("TOTP init"),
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

#[actix_web::test]
#[serial]
async fn test_patch_plan_persists_device_capped_both_directions() {
    let state = patch_test_state().await;
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let suffix = Uuid::new_v4().to_string();
    let slug = format!("dc-{}", &suffix[..8]);

    // Create a product.
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "name": slug,
            "slug": slug,
            "key_slug": format!("pp{}", &Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0",
            "description": "device_capped patch test product"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "create product: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = body["id"].as_str().unwrap().to_string();

    // Create a plan; it defaults to device_capped = true.
    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "name": "Pro",
            "product_id": product_id,
            "tier": "professional",
            "price_monthly": 999,
            "device_capped": true
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = Uuid::parse_str(body["id"].as_str().unwrap()).unwrap();

    // Sanity: freshly created plan is device_capped = true in PostgreSQL.
    let reloaded = PlanRepository::get_by_id(&db, plan_id)
        .await
        .unwrap()
        .expect("plan exists");
    assert!(
        reloaded.device_capped,
        "seed plan should be device_capped=true"
    );

    // ── Transition 1: true → false ──────────────────────────────────────────
    let req = test::TestRequest::patch()
        .uri(&format!("/api/v1/plans/{}", plan_id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({ "device_capped": false }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "patch->false: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["device_capped"], json!(false), "response echoes false");

    // Reload from PostgreSQL — this is the assertion the old (buggy) UPDATE failed.
    let reloaded = PlanRepository::get_by_id(&db, plan_id)
        .await
        .unwrap()
        .expect("plan exists");
    assert!(
        !reloaded.device_capped,
        "device_capped=false must PERSIST to PostgreSQL after PATCH",
    );

    // ── Transition 2: false → true ──────────────────────────────────────────
    let req = test::TestRequest::patch()
        .uri(&format!("/api/v1/plans/{}", plan_id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({ "device_capped": true }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "patch->true: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["device_capped"], json!(true), "response echoes true");

    let reloaded = PlanRepository::get_by_id(&db, plan_id)
        .await
        .unwrap()
        .expect("plan exists");
    assert!(
        reloaded.device_capped,
        "device_capped=true must PERSIST to PostgreSQL after PATCH",
    );

    // Cleanup: remove this test's plan + product so we don't accrete rows.
    let _ = PlanRepository::delete(&db, plan_id).await;
    let _ = sqlx::query("DELETE FROM products WHERE id = $1")
        .bind(Uuid::parse_str(&product_id).unwrap())
        .execute(&db)
        .await;
}

/// An uncapped (hosted / SaaS) plan is expressed as `device_capped = false`
/// with `max_devices` LEFT NULL — never as `max_devices = 0` (a 0-device plan
/// is nonsensical and rejected by the `min = 1` validator; see the test below).
/// Creating a plan with `device_capped = false` and NO `max_devices` must
/// therefore persist `max_devices = NULL`, matching prod ground truth where
/// every hosted plan is `device_capped = f, max_devices = NULL`.
#[actix_web::test]
#[serial]
async fn test_create_uncapped_plan_stores_null_max_devices() {
    let state = patch_test_state().await;
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let suffix = Uuid::new_v4().to_string();
    let slug = format!("unc-{}", &suffix[..8]);

    // Create a product.
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "name": slug,
            "slug": slug,
            "key_slug": format!("pp{}", &Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0",
            "description": "uncapped plan test product"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "create product: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = body["id"].as_str().unwrap().to_string();

    // Create an UNCAPPED plan: device_capped=false, max_devices OMITTED.
    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "name": "Hosted",
            "product_id": product_id,
            "tier": "hosted",
            "price_monthly": 0,
            "device_capped": false
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "create uncapped plan: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = Uuid::parse_str(body["id"].as_str().unwrap()).unwrap();

    // Reload from PostgreSQL: uncapped ⇒ device_capped=false AND max_devices NULL
    // (NOT forced to 0 or any sentinel).
    let reloaded = PlanRepository::get_by_id(&db, plan_id)
        .await
        .unwrap()
        .expect("plan exists");
    assert!(
        !reloaded.device_capped,
        "uncapped plan must persist device_capped=false",
    );
    assert_eq!(
        reloaded.max_devices, None,
        "uncapped plan must persist max_devices = NULL, not a sentinel",
    );

    // Cleanup.
    let _ = PlanRepository::delete(&db, plan_id).await;
    let _ = sqlx::query("DELETE FROM products WHERE id = $1")
        .bind(Uuid::parse_str(&product_id).unwrap())
        .execute(&db)
        .await;
}

/// `max_devices = 0` is invalid — the `#[validate(range(min = 1))]` guard on
/// `PatchPlanRequest.max_devices` must reject it (uncapped is expressed via
/// `device_capped = false` + NULL `max_devices`, never `max_devices = 0`).
/// actix-web-validator surfaces the violation as HTTP 400 before the handler
/// runs, so the plan's existing `max_devices` must be left untouched.
#[actix_web::test]
#[serial]
async fn test_patch_plan_rejects_max_devices_zero() {
    let state = patch_test_state().await;
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let suffix = Uuid::new_v4().to_string();
    let slug = format!("mdz-{}", &suffix[..8]);

    // Create a product.
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "name": slug,
            "slug": slug,
            "key_slug": format!("pp{}", &Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0",
            "description": "max_devices=0 rejection test product"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "create product: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = body["id"].as_str().unwrap().to_string();

    // Create a capped plan with max_devices = 3.
    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "name": "Pro",
            "product_id": product_id,
            "tier": "professional",
            "price_monthly": 999,
            "max_devices": 3
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = Uuid::parse_str(body["id"].as_str().unwrap()).unwrap();

    // PATCH with max_devices = 0 must be REJECTED by the min=1 validator.
    let req = test::TestRequest::patch()
        .uri(&format!("/api/v1/plans/{}", plan_id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({ "max_devices": 0 }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "max_devices=0 must be rejected by the range(min=1) validator",
    );

    // The rejected PATCH must NOT have mutated the stored max_devices.
    let reloaded = PlanRepository::get_by_id(&db, plan_id)
        .await
        .unwrap()
        .expect("plan exists");
    assert_eq!(
        reloaded.max_devices,
        Some(3),
        "rejected PATCH must leave max_devices unchanged",
    );

    // Cleanup.
    let _ = PlanRepository::delete(&db, plan_id).await;
    let _ = sqlx::query("DELETE FROM products WHERE id = $1")
        .bind(Uuid::parse_str(&product_id).unwrap())
        .execute(&db)
        .await;
}

/// Clearing the four nullable columns with an explicit `null` must reach
/// PostgreSQL. `PatchPlanRequest` read `null` as "absent" for these, so the
/// handler answered 200 and left the old annual price, limits and description
/// in place — the admin console's "remove" did nothing.
#[actix_web::test]
#[serial]
async fn test_patch_plan_null_clears_nullable_columns() {
    let state = patch_test_state().await;
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let suffix = Uuid::new_v4().to_string();
    let slug = format!("nc-{}", &suffix[..8]);

    // Create a product.
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "name": slug,
            "slug": slug,
            "key_slug": format!("pp{}", &Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0",
            "description": "nullable-clear patch test product"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "create product: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = body["id"].as_str().unwrap().to_string();

    // A plan with every nullable column set.
    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "name": "Pro",
            "product_id": product_id,
            "tier": "professional",
            "price_monthly": 999,
            "price_annual": 9900,
            "max_devices": 3,
            "max_api_calls": 5000,
            "description": "For teams",
            "device_capped": true
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = Uuid::parse_str(body["id"].as_str().unwrap()).unwrap();

    // Absent leaves them: a patch that names none of them changes none of them.
    let req = test::TestRequest::patch()
        .uri(&format!("/api/v1/plans/{plan_id}"))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({ "name": "Pro (renamed)" }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "rename patch: {}",
        resp.status()
    );
    let kept = PlanRepository::get_by_id(&db, plan_id)
        .await
        .unwrap()
        .expect("plan exists");
    assert_eq!(kept.price_annual, Some(9900));
    assert_eq!(kept.max_devices, Some(3));
    assert_eq!(kept.max_api_calls, Some(5000));
    assert_eq!(kept.description.as_deref(), Some("For teams"));

    // An explicit null clears each one.
    let req = test::TestRequest::patch()
        .uri(&format!("/api/v1/plans/{plan_id}"))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "price_annual": null,
            "max_devices": null,
            "max_api_calls": null,
            "description": null
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "clearing patch: {}",
        resp.status()
    );
    let cleared = PlanRepository::get_by_id(&db, plan_id)
        .await
        .unwrap()
        .expect("plan exists");
    assert_eq!(
        cleared.price_annual, None,
        "price_annual must be NULL after null"
    );
    assert_eq!(
        cleared.max_devices, None,
        "max_devices must be NULL after null"
    );
    assert_eq!(
        cleared.max_api_calls, None,
        "max_api_calls must be NULL after null"
    );
    assert_eq!(
        cleared.description, None,
        "description must be NULL after null"
    );
    assert_eq!(
        cleared.name, "Pro (renamed)",
        "fields not named stay as they were"
    );

    // Cleanup.
    let _ = PlanRepository::delete(&db, plan_id).await;
    let _ = sqlx::query("DELETE FROM products WHERE id = $1")
        .bind(Uuid::parse_str(&product_id).unwrap())
        .execute(&db)
        .await;
}
