//! HTTP-level integration tests for the admin-shaped license routes
//! introduced in cfdb631 / 7ca50e0:
//!
//!   - GET  /api/v1/licenses (cursor pagination + status filter)
//!   - POST /api/v1/licenses/{id}/rotate
//!   - POST /api/v1/licenses/{id}/transfer  (admin-tier gated)
//!
//! Drive everything through the real Actix app via `test::init_service`,
//! so the auth + tenant middleware chain runs end-to-end. This is the
//! coverage the service-level `transfer_integration` test cannot
//! provide — middleware is what stamps `IsAdminRequest` on the
//! request, and only here can we exercise the 403 path.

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
use sawabona_core::db::create_pool;
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};

const STD_KEY: &str = "std-test-key-not-admin";
const ADMIN_KEY: &str = "admin-test-key-elevated";

/// Build an AppState with a known pair of API keys: one regular and
/// one admin.
///
/// IMPORTANT — does NOT truncate. Earlier revisions of this helper
/// did, which silently destroyed the canonical demo license seed
/// (Prism / Alchemy / Harmony / Sovereignty) shared with the dev
/// stack. Tests now scope their own data (unique `X-Tenant-Id` per
/// test, assertions against created IDs rather than absolute totals)
/// so they coexist with seed data on the same DB.
async fn admin_test_state() -> AppState {
    admin_test_state_with(|_| {}).await
}

/// Like `admin_test_state` but lets a test mutate the `Config` before the pool
/// is built — used to bind an API key to a tenant via
/// `config.api_keys.key_tenants` for the cross-tenant isolation test.
async fn admin_test_state_with(tweak: impl FnOnce(&mut Config)) -> AppState {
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
    config.api_keys.keys = vec![STD_KEY.to_string(), ADMIN_KEY.to_string()];
    config.api_keys.admin_keys = vec![ADMIN_KEY.to_string()];

    tweak(&mut config);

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

/// Issue a product + plan + N licenses via the real handlers (so we
/// exercise the same code-paths the listing endpoint reads through).
/// Uses the admin key so admin-only routes invoked downstream still
/// pass; create itself doesn't require admin tier.
async fn seed_product_plan_and_licenses<S, B>(
    app: &S,
    n_licenses: usize,
    tenant_id: &str,
) -> Vec<String>
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let suffix = uuid::Uuid::new_v4()
        .to_string()
        .split('-')
        .next()
        .unwrap()
        .to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_id.to_string()))
        .set_json(json!({
            "name": format!("admin-test-{}", suffix),
            "slug": format!("admin-test-{}", suffix),
            // The slug carries a uuid suffix to stay unique across runs, which
            // puts it over the 8 characters a licence-key code allows, so it
            // cannot serve as its own — see `catalog::effective_key_slug`.
            "key_slug": format!("ad{}", &uuid::Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0",
            "description": "admin-routes test product"
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "create product: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = body["id"].as_str().unwrap().to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_id.to_string()))
        .set_json(json!({
            "name": "Pro",
            "product_id": product_id,
            "tier": "professional",
            "price_monthly": 999,
            "max_devices": 3,
            "description": "test plan"
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = body["id"].as_str().unwrap().to_string();

    let mut license_ids = Vec::with_capacity(n_licenses);
    for _ in 0..n_licenses {
        let req = test::TestRequest::post()
            .uri("/api/v1/licenses")
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .insert_header(("X-Tenant-Id", tenant_id.to_string()))
            .set_json(json!({
                "product_id": product_id,
                "plan_id": plan_id,
                "max_activations": 3,
                "duration_days": 365,
                "product_slug": "adm"
            }))
            .to_request();
        let resp = test::call_service(app, req).await;
        assert!(
            resp.status().is_success(),
            "create license: {}",
            resp.status()
        );
        let body: serde_json::Value = test::read_body_json(resp).await;
        license_ids.push(body["id"].as_str().unwrap().to_string());
    }
    license_ids
}

// ── GET /api/v1/licenses — cursor pagination ────────────────────────────────

#[actix_web::test]
#[serial]
async fn test_list_licenses_cursor_pagination() {
    // Uses a unique tenant id so this test's 5 created licenses are
    // identifiable in a global listing that may include canonical
    // demo seed data (Prism / Alchemy / Harmony / Sovereignty)
    // and rows from prior test runs. We don't TRUNCATE.
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let tenant = format!("test-list-{}", uuid::Uuid::new_v4().simple());
    let my_ids = seed_product_plan_and_licenses(&app, 5, &tenant).await;

    // Walk the listing newest-first with limit=2 until we've collected
    // all 5 of our created IDs (or hit a sanity page-cap). Other rows
    // may appear between/after ours; we only assert about ours.
    let mut cursor: Option<String> = None;
    let mut seen_my_ids: Vec<String> = vec![];
    let mut total_pages = 0;
    for _ in 0..50 {
        total_pages += 1;
        let uri = match &cursor {
            Some(c) => format!("/api/v1/licenses?limit=2&cursor={}", c),
            None => "/api/v1/licenses?limit=2".to_string(),
        };
        let req = test::TestRequest::get()
            .uri(&uri)
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert!(resp.status().is_success(), "list page: {}", resp.status());
        let body: serde_json::Value = test::read_body_json(resp).await;

        // Page-shape invariants: limit echoed, items array length ≤ limit.
        assert_eq!(body["limit"], 2);
        let items = body["items"].as_array().expect("items must be array");
        assert!(items.len() <= 2, "page must respect requested limit");

        for item in items {
            let id = item["id"].as_str().unwrap().to_string();
            if my_ids.contains(&id) {
                seen_my_ids.push(id);
            }
        }
        if seen_my_ids.len() == my_ids.len() {
            break;
        }
        match body["next_cursor"].as_str() {
            Some(c) if !c.is_empty() => cursor = Some(c.to_string()),
            _ => break, // listing drained without finding all of ours
        }
    }

    assert_eq!(
        seen_my_ids.len(),
        5,
        "must traverse all 5 created licenses across paginated pages (visited {total_pages} pages)"
    );
    let unique: std::collections::HashSet<_> = seen_my_ids.iter().collect();
    assert_eq!(unique.len(), 5, "no duplicates among my paginated rows");

    // Newest-first ordering: my_ids[0] was created first, my_ids[4] last.
    // The DESC-on-created_at listing must surface the LAST-created before
    // the FIRST-created when both are visible.
    let pos_of = |id: &str| seen_my_ids.iter().position(|x| x == id).unwrap();
    assert!(
        pos_of(&my_ids[4]) < pos_of(&my_ids[0]),
        "newest-first order broken: my_ids[4] (last created) should appear before my_ids[0]"
    );
}

#[actix_web::test]
#[serial]
async fn test_list_licenses_malformed_cursor_400() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::get()
        .uri("/api/v1/licenses?cursor=not-a-real-cursor")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400, "malformed cursor must 400");
}

// ── POST /api/v1/licenses/{id}/rotate ───────────────────────────────────────

#[actix_web::test]
#[serial]
async fn test_rotate_license_returns_new_plaintext_and_tombstones_old() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let ids = seed_product_plan_and_licenses(&app, 1, "deftnt").await;
    let license_id = &ids[0];

    // Capture original key_hash to compare post-rotate.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/licenses/{}", license_id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let pre: serde_json::Value = test::read_body_json(resp).await;
    let old_key_hash = pre["key_hash"].as_str().unwrap().to_string();

    // Rotate.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/rotate", license_id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "rotate: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let new_plaintext = body["key"]
        .as_str()
        .expect("rotate must return plaintext once")
        .to_string();
    let new_key_hash = body["key_hash"].as_str().unwrap().to_string();
    assert_ne!(new_key_hash, old_key_hash, "key_hash must change");

    // Old hash must be in revoked_keys.
    let tombstoned: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM revoked_keys WHERE key_hash = $1")
            .bind(&old_key_hash)
            .fetch_one(state.db())
            .await
            .unwrap();
    assert_eq!(tombstoned.0, 1);

    // The new plaintext must be a valid lookup key against the row.
    use sawabona_core::models::License;
    assert_eq!(License::hash_plaintext(&new_plaintext), new_key_hash);
}

#[actix_web::test]
#[serial]
async fn test_rotate_license_409_on_revoked() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let ids = seed_product_plan_and_licenses(&app, 1, "deftnt").await;
    let license_id = &ids[0];

    // Revoke first.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/revoke", license_id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    assert!(test::call_service(&app, req).await.status().is_success());

    // Now rotate → must 409.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/rotate", license_id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        409,
        "rotating a revoked license must 409"
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["reason"], "license_revoked", "{body}");
    assert_eq!(
        body["error"], "conflict",
        "the kind a 409 always had: {body}"
    );
}

// ── POST /api/v1/licenses/{id}/transfer ─────────────────────────────────────

#[actix_web::test]
#[serial]
async fn test_transfer_requires_admin_tier_403() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let ids = seed_product_plan_and_licenses(&app, 1, "deftnt").await;
    let license_id = &ids[0];

    // Use the STANDARD (non-admin) key — must be 403.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/transfer", license_id))
        .insert_header(("Authorization", format!("ApiKey {}", STD_KEY)))
        .set_json(json!({ "to_tenant_id": "destination-tenant" }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "non-admin key must be rejected before reaching the handler logic"
    );
}

#[actix_web::test]
#[serial]
async fn test_transfer_admin_happy_path_returns_new_plaintext() {
    // Source + destination tenants are unique per test run so the
    // post-transfer count assertion isn't polluted by accumulated
    // rows from prior runs (we don't TRUNCATE — see admin_test_state
    // doc-comment).
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let source_tenant = format!("test-xfer-src-{suffix}");
    let dest_tenant = format!("test-xfer-dst-{suffix}");

    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let ids = seed_product_plan_and_licenses(&app, 1, &source_tenant).await;
    let license_id = &ids[0];

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/transfer", license_id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({ "to_tenant_id": &dest_tenant }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "admin transfer must succeed (got {})",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let new_plaintext = body["key"]
        .as_str()
        .expect("transfer must return plaintext once");
    assert!(!new_plaintext.is_empty());
    let new_id = body["id"].as_str().unwrap();
    assert_ne!(new_id, license_id, "transfer must mint a new license id");

    // Source must be Revoked now.
    let src_status: (String,) =
        sqlx::query_as("SELECT status::text FROM licenses WHERE id = $1::uuid")
            .bind(license_id)
            .fetch_one(state.db())
            .await
            .unwrap();
    assert_eq!(src_status.0, "revoked");
}

/// Transfer through the route: the key's environment is the source licence's,
/// the expiry is copied exactly, and an expired licence is refused.
#[actix_web::test]
#[serial]
async fn test_transfer_route_keeps_environment_and_expiry_and_refuses_expired() {
    const TEST_ADMIN: &str = "test-environment-transfer-admin";
    let state = admin_test_state_with(|config| {
        config.api_keys.keys.push(TEST_ADMIN.into());
        config.api_keys.admin_keys.push(TEST_ADMIN.into());
        config.api_keys.test_keys.push(TEST_ADMIN.into());
    })
    .await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let transfer = |license_id: &str, to: &str, credential: &str| {
        test::TestRequest::post()
            .uri(&format!("/api/v1/licenses/{}/transfer", license_id))
            .insert_header(("Authorization", format!("ApiKey {credential}")))
            .set_json(json!({ "to_tenant_id": to }))
            .to_request()
    };

    for environment in ["test", "live"] {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let ids = seed_product_plan_and_licenses(&app, 1, &format!("test-xenv-{suffix}")).await;
        sqlx::query(
            "UPDATE licenses SET environment = $2, \
             expires_at = NOW() + INTERVAL '2 days 3 hours 4.5 seconds' WHERE id = $1::uuid",
        )
        .bind(&ids[0])
        .bind(environment)
        .execute(state.db())
        .await
        .unwrap();
        let (before,): (chrono::DateTime<chrono::Utc>,) =
            sqlx::query_as("SELECT expires_at FROM licenses WHERE id = $1::uuid")
                .bind(&ids[0])
                .fetch_one(state.db())
                .await
                .unwrap();

        let matching_key = if environment == "test" {
            TEST_ADMIN
        } else {
            ADMIN_KEY
        };
        let other_key = if environment == "test" {
            ADMIN_KEY
        } else {
            TEST_ADMIN
        };
        let resp = test::call_service(
            &app,
            transfer(&ids[0], &format!("test-xenv-dst-{suffix}"), other_key),
        )
        .await;
        assert_eq!(
            resp.status().as_u16(),
            403,
            "a transfer cannot cross environments"
        );
        let resp = test::call_service(
            &app,
            transfer(&ids[0], &format!("test-xenv-dst-{suffix}"), matching_key),
        )
        .await;
        assert_eq!(resp.status().as_u16(), 201, "{environment} transfer");
        let body: serde_json::Value = test::read_body_json(resp).await;
        let key = body["key"].as_str().expect("key");
        assert!(
            key.contains(&format!("_{environment}_")),
            "{environment} key: {key}"
        );
        let (after, env): (chrono::DateTime<chrono::Utc>, String) =
            sqlx::query_as("SELECT expires_at, environment FROM licenses WHERE id = $1::uuid")
                .bind(body["id"].as_str().unwrap())
                .fetch_one(state.db())
                .await
                .unwrap();
        assert_eq!(after, before, "expiry copied exactly");
        assert_eq!(env, environment);
    }

    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let ids = seed_product_plan_and_licenses(&app, 1, &format!("test-xexp-{suffix}")).await;
    sqlx::query("UPDATE licenses SET expires_at = NOW() - INTERVAL '1 day' WHERE id = $1::uuid")
        .bind(&ids[0])
        .execute(state.db())
        .await
        .unwrap();
    let resp = test::call_service(
        &app,
        transfer(&ids[0], &format!("test-xexp-dst-{suffix}"), ADMIN_KEY),
    )
    .await;
    assert_eq!(
        resp.status().as_u16(),
        409,
        "an expired licence is not transferred"
    );
    let (status,): (String,) =
        sqlx::query_as("SELECT status::text FROM licenses WHERE id = $1::uuid")
            .bind(&ids[0])
            .fetch_one(state.db())
            .await
            .unwrap();
    assert_eq!(status, "active", "and it is left as it was");
}

/// A destination that cannot be a tenant is refused through the route, and the
/// licence is left as it was.
#[actix_web::test]
#[serial]
async fn test_transfer_route_refuses_a_malformed_destination() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let ids = seed_product_plan_and_licenses(&app, 1, &format!("test-xbad-{suffix}")).await;

    for bad in ["acme_corp", "acme corp", "Acme", "   "] {
        let req = test::TestRequest::post()
            .uri(&format!("/api/v1/licenses/{}/transfer", ids[0]))
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .set_json(json!({ "to_tenant_id": bad }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status().as_u16(), 400, "{bad:?}");
    }
    let (status,): (String,) =
        sqlx::query_as("SELECT status::text FROM licenses WHERE id = $1::uuid")
            .bind(&ids[0])
            .fetch_one(state.db())
            .await
            .unwrap();
    assert_eq!(status, "active");
}

// ── POST /api/v1/licenses/{id}/pending-key (FU2 plaintext delivery) ─────────

#[actix_web::test]
#[serial]
async fn test_pending_key_surfaced_once_then_404() {
    use base64::{engine::general_purpose::STANDARD, Engine};

    // The route reads SAWABONA_ENCRYPTION_KEY at request time. We
    // pin a deterministic 32-byte key both for the env (so the
    // handler can decrypt) and for the direct repo call below (so
    // the seeded ciphertext was encrypted with the same key).
    let raw_key: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(3));
    std::env::set_var("SAWABONA_ENCRYPTION_KEY", STANDARD.encode(raw_key));

    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let ids = seed_product_plan_and_licenses(&app, 1, "deftnt").await;
    let license_id = ids[0].parse::<uuid::Uuid>().unwrap();

    // Stash a pending plaintext directly via the repo so this test
    // doesn't need a Stripe webhook to fire.
    let plaintext = "the-real-plaintext-shown-once";
    sawabona_core::db::PendingLicenseKeyRepository::insert(
        state.db(),
        license_id,
        plaintext,
        chrono::Duration::days(1),
        &sawabona_core::crypto::Keyring::from_keys(1, &[(1, raw_key)]).unwrap(),
    )
    .await
    .expect("seed pending");

    // First retrieval → 200 with plaintext, and nothing may keep a copy.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{license_id}/pending-key"))
        .insert_header(("Authorization", format!("ApiKey {}", STD_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "first call: {}", resp.status());
    let cache_control = resp
        .headers()
        .get("Cache-Control")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let pragma = resp
        .headers()
        .get("Pragma")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        cache_control.contains("no-store") && cache_control.contains("private"),
        "a one-time key was returned without no-store: Cache-Control={cache_control:?}"
    );
    assert_eq!(pragma, "no-cache", "Pragma missing for HTTP/1.0 caches");
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["key"], plaintext);

    // Second retrieval → 404 (already surfaced).
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{license_id}/pending-key"))
        .insert_header(("Authorization", format!("ApiKey {}", STD_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404, "second call must 404");

    // Unknown license id → 404 (indistinguishable from 'already surfaced').
    let bogus = uuid::Uuid::new_v4();
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{bogus}/pending-key"))
        .insert_header(("Authorization", format!("ApiKey {}", STD_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

/// The verb every caller in the house already used, and the one the engine
/// published. They were not the same, so `SawabonaClient.pending_license_key`,
/// both gateway routes and the client portal all met a 405 and an ISV had no
/// way to deliver a key they had sold.
#[actix_web::test]
#[serial]
async fn the_pending_key_route_is_post_and_no_longer_a_cacheable_get() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let id = uuid::Uuid::new_v4();

    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/licenses/{id}/pending-key"))
        .insert_header(("Authorization", format!("ApiKey {}", STD_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    // 404, not 405: the routes are registered per method on the app, so an
    // unmatched verb is an unmatched route. Either answer means the same thing
    // here — the GET is not served.
    assert!(
        matches!(resp.status().as_u16(), 404 | 405),
        "a GET still reaches the one-time key route ({}); a request that spends \
         a secret must not be one a proxy may repeat or cache",
        resp.status()
    );

    // POST reaches the handler — 404 here because nothing was stashed, which is
    // the handler answering rather than the router refusing.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{id}/pending-key"))
        .insert_header(("Authorization", format!("ApiKey {}", STD_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        404,
        "POST did not reach the handler"
    );
}

/// The router on a real socket, with one freshly minted key, handed to a client
/// written somewhere else.
///
/// The test above pins the verb from the engine's side; nothing pinned it from
/// a caller's. A gateway's `EngineCheckoutClient.fetch_pending_key` kept sending
/// GET after the route became POST, met the 404 above, read it as "nothing
/// pending" — and every purchase was delivered without its key.
///
/// The client lives in another repository, so this test does not name it: it
/// runs the shell command in `SAWABONA_PENDING_KEY_CLIENT` with the engine's
/// URL, an API key, the licence id and the expected plaintext in its
/// environment, and passes when that command exits 0. The workspace test
/// `tests/test_pending_key_client_contract.py` sets it. Unset, there is no
/// client to try, and the test says so and returns.
#[actix_web::test]
#[serial]
async fn an_external_client_spends_a_fresh_key_over_a_real_socket() {
    use base64::{engine::general_purpose::STANDARD, Engine};

    let Ok(client_cmd) = std::env::var("SAWABONA_PENDING_KEY_CLIENT") else {
        eprintln!("SAWABONA_PENDING_KEY_CLIENT is unset: no external client to try");
        return;
    };

    let raw_key: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(11).wrapping_add(3));
    std::env::set_var("SAWABONA_ENCRYPTION_KEY", STANDARD.encode(raw_key));

    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let ids = seed_product_plan_and_licenses(&app, 1, "deftnt").await;
    let license_id = ids[0].parse::<uuid::Uuid>().unwrap();

    let plaintext = format!("contract-plaintext-{}", uuid::Uuid::new_v4().simple());
    sawabona_core::db::PendingLicenseKeyRepository::insert(
        state.db(),
        license_id,
        &plaintext,
        chrono::Duration::days(1),
        &sawabona_core::crypto::Keyring::from_keys(1, &[(1, raw_key)]).unwrap(),
    )
    .await
    .expect("seed pending");

    let data = web::Data::new(state.clone());
    let server = actix_web::HttpServer::new(move || create_router(data.clone()))
        .workers(1)
        .bind(("127.0.0.1", 0))
        .expect("bind a local port");
    let addr = server.addrs()[0];
    let server = server.run();
    let handle = server.handle();
    actix_web::rt::spawn(server);

    let out = tokio::process::Command::new("sh")
        .arg("-c")
        .arg(&client_cmd)
        .env("SAWABONA_ENGINE_URL", format!("http://{addr}"))
        .env("SAWABONA_API_KEY", STD_KEY)
        .env("SAWABONA_LICENSE_ID", license_id.to_string())
        .env("SAWABONA_EXPECTED_KEY", &plaintext)
        .output()
        .await
        .expect("spawn the external client");
    handle.stop(true).await;

    assert!(
        out.status.success(),
        "the external client failed against the real router ({}):\n--- stdout\n{}\n--- stderr\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    // Passed on, so whoever set the command can tell it actually ran.
    print!("{}", String::from_utf8_lossy(&out.stdout));

    // The engine agrees the key is spent: the client did not merely report it.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{license_id}/pending-key"))
        .insert_header(("Authorization", format!("ApiKey {}", STD_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        404,
        "the key was still pending after the external client ran"
    );
}

#[actix_web::test]
#[serial]
async fn test_transfer_same_tenant_400() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let ids = seed_product_plan_and_licenses(&app, 1, "deftnt").await;
    let license_id = &ids[0];

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/transfer", license_id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({ "to_tenant_id": "deftnt" }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
}

// ── #2 cross-tenant isolation: tenant-bound key cannot reach another tenant ──

#[actix_web::test]
#[serial]
async fn test_tenant_bound_key_cannot_access_another_tenants_license() {
    const BOUND_KEY: &str = "tenant-a-bound-key";

    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant_a = format!("test-bound-a-{suffix}");
    let tenant_b = format!("test-bound-b-{suffix}");

    // AppState where BOUND_KEY is bound to tenant-A (scoped); ADMIN_KEY stays
    // unscoped (the trusted gateway).
    let ta = tenant_a.clone();
    let state = admin_test_state_with(move |cfg| {
        cfg.api_keys.keys.push(BOUND_KEY.to_string());
        cfg.api_keys.key_tenants.insert(BOUND_KEY.to_string(), ta);
    })
    .await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    // A license owned by tenant-B (seeded via the unscoped admin key).
    let ids = seed_product_plan_and_licenses(&app, 1, &tenant_b).await;
    let license_b = &ids[0];

    // (a) Ownership guard: the tenant-A-bound key reading tenant-B's license →
    // 403 (handler enforce_tenant_ownership: scope=A != resource tenant=B).
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/licenses/{}", license_b))
        .insert_header(("Authorization", format!("ApiKey {}", BOUND_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "tenant-bound key must not read another tenant's license"
    );

    // (b) Anti-spoofing: the same key trying to claim tenant-B via X-Tenant-Id
    // is rejected by the tenant middleware before reaching the handler. The
    // middleware rejects via a service-level Err (like the auth middleware), so
    // use try_call_service and read the status off the carried error response.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/licenses/{}", license_b))
        .insert_header(("Authorization", format!("ApiKey {}", BOUND_KEY)))
        .insert_header(("X-Tenant-Id", tenant_b.clone()))
        .to_request();
    let status_b = match test::try_call_service(&app, req).await {
        Ok(resp) => resp.status().as_u16(),
        Err(e) => e.as_response_error().status_code().as_u16(),
    };
    assert_eq!(status_b, 403, "tenant-bound key must not spoof X-Tenant-Id");

    // (c) No false-deny: the unscoped admin (gateway) key still reads it.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/licenses/{}", license_b))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "unscoped gateway key must still read any tenant: {}",
        resp.status()
    );
}

// ── #2 cross-tenant isolation on the BY-KEY lookup path ──────────────────────
//
// The by-id reads were already guarded; the plaintext-key lookup
// (`POST /api/v1/licenses/key/lookup`) must apply `enforce_tenant_ownership`
// too, so a tenant-bound key cannot fetch another tenant's license by key.
// This proves the gap is closed.

#[actix_web::test]
#[serial]
async fn test_tenant_bound_key_cannot_fetch_another_tenants_license_by_key() {
    const BOUND_KEY: &str = "tenant-a-bound-key-bykey";

    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant_a = format!("test-bykey-a-{suffix}");
    let tenant_b = format!("test-bykey-b-{suffix}");

    let ta = tenant_a.clone();
    let state = admin_test_state_with(move |cfg| {
        cfg.api_keys.keys.push(BOUND_KEY.to_string());
        cfg.api_keys.key_tenants.insert(BOUND_KEY.to_string(), ta);
    })
    .await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    // Create tenant-B's license via the unscoped admin key and capture its
    // plaintext key (returned once on create).
    let suffix2 = uuid::Uuid::new_v4().to_string();
    let suffix2 = suffix2.split('-').next().unwrap();
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_b.clone()))
        .set_json(json!({
            "name": format!("bykey-{}", suffix2),
            "slug": format!("bykey-{}", suffix2),
            "key_slug": format!("bk{}", &uuid::Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0",
            "description": "by-key isolation test product"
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

    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_b.clone()))
        .set_json(json!({
            "name": "Pro",
            "product_id": product_id,
            "tier": "professional",
            "price_monthly": 999,
            "max_devices": 3,
            "description": "test plan"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = body["id"].as_str().unwrap().to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_b.clone()))
        .set_json(json!({
            "product_id": product_id,
            "plan_id": plan_id,
            "max_activations": 3,
            "duration_days": 365,
            "product_slug": "bk"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "create license: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let plaintext_b = body["key"]
        .as_str()
        .expect("create returns plaintext once")
        .to_string();

    // (a) tenant-A-bound key looking up tenant-B's license BY KEY → 403.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/key/lookup")
        .insert_header(("Authorization", format!("ApiKey {}", BOUND_KEY)))
        .set_json(json!({ "license_key": plaintext_b }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "tenant-bound key must not look up another tenant's license by key"
    );

    // (b) No false-deny: the unscoped gateway key still resolves it by key.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/key/lookup")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({ "license_key": plaintext_b }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "unscoped gateway key must still look up any tenant's license by key: {}",
        resp.status()
    );
}

// ════════════════════════════════════════════════════════════════════════════
// Traycer round-2 regression tests (Comments 1, 2, 3, 6)
// ════════════════════════════════════════════════════════════════════════════

use base64::Engine as _;

mod common;

/// Create a product (known slug) + plan and return (product_id, plan_id, slug).
async fn create_product_and_plan<S, B>(app: &S, tenant_id: &str, slug: &str) -> (String, String)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_id.to_string()))
        .set_json(json!({ "name": slug, "slug": slug, "version": "1.0",
                          "key_slug": format!("la{}", &uuid::Uuid::new_v4().simple().to_string()[..6]), "require_gpv": false }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "create product: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = body["id"].as_str().unwrap().to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_id.to_string()))
        .set_json(json!({ "name": "Pro", "product_id": product_id, "tier": "professional", "price_monthly": 999, "max_devices": 3 }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    (product_id, body["id"].as_str().unwrap().to_string())
}

// ── Comment 1: license + device persist the resolved tenant ──────────────────

#[actix_web::test]
#[serial]
async fn test_create_license_persists_resolved_tenant_not_default() {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant = format!("test-c1-{suffix}");
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let ids = seed_product_plan_and_licenses(&app, 1, &tenant).await;

    let row: (String,) = sqlx::query_as("SELECT tenant_id FROM licenses WHERE id = $1::uuid")
        .bind(&ids[0])
        .fetch_one(state.db())
        .await
        .unwrap();
    assert_eq!(
        row.0, tenant,
        "license must persist the resolved X-Tenant-Id, not 'deftnt'"
    );
}

#[actix_web::test]
#[serial]
async fn test_tenant_bound_key_can_manage_its_own_created_license() {
    const BOUND_KEY: &str = "c1-tenant-bound-owns";
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant_a = format!("test-c1-own-{suffix}");

    let ta = tenant_a.clone();
    let state = admin_test_state_with(move |cfg| {
        cfg.api_keys.keys.push(BOUND_KEY.to_string());
        cfg.api_keys.key_tenants.insert(BOUND_KEY.to_string(), ta);
    })
    .await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let (product_id, plan_id) =
        create_product_and_plan(&app, &tenant_a, &format!("c1own-{suffix}")).await;

    // Create the license via the tenant-A-BOUND key (middleware derives tenant=A).
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", BOUND_KEY)))
        .set_json(json!({ "product_id": product_id, "plan_id": plan_id, "max_activations": 3, "duration_days": 365 }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "bound key create license: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let license_id = body["id"].as_str().unwrap().to_string();

    // The bound key must be able to READ its own created license. Before the fix
    // the row was stored under 'deftnt' and this GET 403'd for the tenant-A key.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/licenses/{}", license_id))
        .insert_header(("Authorization", format!("ApiKey {}", BOUND_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "tenant-bound key must manage its own created license (got {})",
        resp.status()
    );
}

// ── Comment 3: import_key must not resurrect a tombstoned key ─────────────────

#[actix_web::test]
#[serial]
async fn test_import_key_of_rotated_key_is_rejected() {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant = format!("test-c3-{suffix}");
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let (product_id, plan_id) =
        create_product_and_plan(&app, &tenant, &format!("c3-{suffix}")).await;

    // Create a license and capture its plaintext.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({ "product_id": product_id, "plan_id": plan_id, "max_activations": 1, "duration_days": 365 }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let license_id = body["id"].as_str().unwrap().to_string();
    let old_plaintext = body["key"].as_str().unwrap().to_string();

    // Rotate → tombstones the old key hash.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/rotate", license_id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    assert!(test::call_service(&app, req).await.status().is_success());

    // Re-import the OLD plaintext via import_key → must be rejected (409).
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({ "product_id": product_id, "plan_id": plan_id, "max_activations": 1, "duration_days": 365, "import_key": old_plaintext }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        409,
        "re-importing a tombstoned key must 409"
    );
}

// ── Comment 6: several plans may share a tier with distinct slugs ─────────────

#[actix_web::test]
#[serial]
async fn test_plans_same_tier_different_slug_both_succeed() {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant = format!("test-c6-{suffix}");
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    // A product with no plans yet.
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({ "name": format!("c6-{suffix}"), "slug": format!("c6-{suffix}"),
                          "key_slug": format!("c6{}", &uuid::Uuid::new_v4().simple().to_string()[..6]), "version": "1.0" }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
    let product_id = test::read_body_json::<serde_json::Value, _>(resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let mk_plan = |tier: &str, slug: &str, name: &str| {
        test::TestRequest::post()
            .uri("/api/v1/plans")
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .insert_header(("X-Tenant-Id", tenant.clone()))
            .set_json(json!({ "name": name, "product_id": product_id, "tier": tier, "slug": slug, "price_monthly": 100 }))
            .to_request()
    };

    // Two plans, SAME tier, DIFFERENT slug + name → both created.
    assert!(
        test::call_service(&app, mk_plan("enterprise", "enterprise_us", "US"))
            .await
            .status()
            .is_success()
    );
    let r2 = test::call_service(&app, mk_plan("enterprise", "enterprise_eu", "EU")).await;
    assert!(
        r2.status().is_success(),
        "same tier, different slug must succeed (got {})",
        r2.status()
    );

    // Same slug again → 409 (slug is the canonical uniqueness key).
    let r3 = test::call_service(&app, mk_plan("enterprise", "enterprise_us", "US2")).await;
    assert_eq!(r3.status().as_u16(), 409, "duplicate slug must 409");
}

// ── Comment 2: validate must reject a device that differs from the bound one ──

/// Compute a proof that `validate_license` accepts (descriptor-bound proof key).
fn compute_valid_proof(
    license_key: &str,
    device_hash: &str,
    challenge_id: &str,
    seed: u64,
    ops: &[serde_json::Value],
) -> String {
    let code_hash = sawabona_core::crypto::sha256_hex(b"geometric_proof_core");
    let info = format!("{}:{}:{}", device_hash, code_hash, challenge_id);
    let bootstrap =
        sawabona_core::crypto::derive_key(license_key.as_bytes(), info.as_bytes(), 32).unwrap();
    // The family is not announced. A client derives it from the same bootstrap
    // secret as the figure index; reading it off the challenge is what this
    // helper did until the challenge stopped carrying it.
    let target_set = sawabona_core::proof::derive_target_set(&bootstrap, challenge_id);
    let collection = sawabona_core::targets::resolve_collection(target_set).unwrap();
    let figure_index =
        sawabona_core::proof::derive_figure_index(&bootstrap, challenge_id, collection.count());
    let descriptor =
        sawabona_core::proof::figure_descriptor(collection.as_ref(), figure_index).unwrap();
    let proof_key = sawabona_core::proof::derive_proof_key(&bootstrap, challenge_id, &descriptor);
    let mut proof_data = Vec::new();
    proof_data.extend_from_slice(&seed.to_le_bytes());
    proof_data.extend_from_slice(challenge_id.as_bytes());
    for op in ops {
        let op_json = serde_json::to_string(op).unwrap();
        let op_sig = sawabona_core::crypto::hmac_sha256(&proof_key, op_json.as_bytes());
        proof_data.extend_from_slice(&op_sig);
    }
    let final_proof = sawabona_core::crypto::hmac_sha256(&proof_key, &proof_data);
    base64::engine::general_purpose::STANDARD.encode(&final_proof)
}

#[actix_web::test]
#[serial]
async fn test_validate_rejects_device_not_matching_challenge_and_activates_matching() {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant = format!("test-c2-{suffix}");
    let slug = format!("c2-{suffix}");
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let (product_id, plan_id) = create_product_and_plan(&app, &tenant, &slug).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({ "product_id": product_id, "plan_id": plan_id, "max_activations": 3, "duration_days": 365, "product_slug": slug }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let license_id = body["id"].as_str().unwrap().to_string();
    let plaintext = body["key"].as_str().unwrap().to_string();

    let device_a = "device-fingerprint-AAAA-1111";
    let device_b = "device-fingerprint-BBBB-2222";

    // Helper: request a fresh challenge bound to `device_hash`.
    let get_challenge = |dh: &str| {
        test::TestRequest::post()
            .uri("/api/v1/geometric-proof/challenge")
            .set_json(json!({ "license_key": plaintext, "product_slug": slug, "device_hash": dh }))
            .to_request()
    };

    // C2: challenge bound to device A, submit a VALID proof but claim device B
    // in the body → rejected, and NO device-B row is created.
    let resp = test::call_service(&app, get_challenge(device_a)).await;
    assert!(resp.status().is_success(), "challenge: {}", resp.status());
    let ch: serde_json::Value = test::read_body_json(resp).await;
    let cid = ch["challenge_id"].as_str().unwrap().to_string();
    let seed = ch["seed"].as_u64().unwrap();
    let ops: Vec<serde_json::Value> = ch["ops"].as_array().unwrap().clone();
    // Proof is VALID for the challenge (bound to device A) — this proves the
    // rejection is due to the device mismatch, not an invalid proof.
    let valid_proof_for_a = compute_valid_proof(&plaintext, device_a, &cid, seed, &ops);

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/validate")
        .set_json(json!({
            "license_key": plaintext,
            "proof": { "challenge_id": cid, "proof": valid_proof_for_a },
            "device_fingerprint": device_b,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        400,
        "valid proof + device B against a device-A challenge must be rejected"
    );
    let err: serde_json::Value = test::read_body_json(resp).await;
    assert!(
        err.to_string()
            .contains("does not match the challenge-bound device"),
        "expected device-mismatch error, got: {err}"
    );

    // The rejected request must NOT have created a device-B row.
    let (dev_b_count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM devices WHERE license_id = $1::uuid AND fingerprint = $2",
    )
    .bind(&license_id)
    .bind(device_b)
    .fetch_one(state.db())
    .await
    .unwrap();
    assert_eq!(
        dev_b_count, 0,
        "a rejected device-B validation must not create a device-B row"
    );

    // C1 (device tenant): a NEW challenge for device A + a valid proof + device A
    // → activates, and the device row must carry the license's tenant.
    let resp = test::call_service(&app, get_challenge(device_a)).await;
    let ch: serde_json::Value = test::read_body_json(resp).await;
    let cid = ch["challenge_id"].as_str().unwrap().to_string();
    let seed = ch["seed"].as_u64().unwrap();
    let ops: Vec<serde_json::Value> = ch["ops"].as_array().unwrap().clone();
    let proof = compute_valid_proof(&plaintext, device_a, &cid, seed, &ops);

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/validate")
        .set_json(json!({
            "license_key": plaintext,
            "proof": { "challenge_id": cid, "proof": proof },
            "device_fingerprint": device_a,
            "device_name": "Device A",
            "device_type": "desktop",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "matching-device activation must succeed: {}",
        resp.status()
    );

    let dev: (String,) = sqlx::query_as(
        "SELECT tenant_id FROM devices WHERE license_id = $1::uuid AND fingerprint = $2",
    )
    .bind(&license_id)
    .bind(device_a)
    .fetch_one(state.db())
    .await
    .unwrap();
    assert_eq!(
        dev.0, tenant,
        "activated device must inherit the license's tenant, not 'deftnt'"
    );
}

// ── C11: direct product-by-slug lookup (no catalog enumeration) ──────────────

#[actix_web::test]
#[serial]
async fn test_get_product_by_slug_returns_product() {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant = format!("c11-{suffix}");
    let slug = format!("c11-slug-{suffix}");
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let (product_id, _plan_id) = create_product_and_plan(&app, &tenant, &slug).await;

    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/products/by-slug/{}", slug))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "by-slug: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["id"].as_str().unwrap(), product_id);
    assert_eq!(body["slug"].as_str().unwrap(), slug);
}

#[actix_web::test]
#[serial]
async fn test_get_product_by_slug_unknown_404() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let req = test::TestRequest::get()
        .uri("/api/v1/products/by-slug/does-not-exist-c11")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 404);
}

// ── C5: catalog listings are bounded + cursor-paginated ──────────────────────

#[actix_web::test]
#[serial]
async fn test_list_products_cursor_pagination() {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant = format!("c5p-{suffix}");
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    // Seed 3 products (global catalog may hold others from prior tests).
    for i in 0..3 {
        create_product_and_plan(&app, &tenant, &format!("c5prod-{suffix}-{i}")).await;
    }

    let page = |uri: String| {
        test::TestRequest::get()
            .uri(&uri)
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .to_request()
    };

    // Page 1 (limit=2): wrapper shape + a cursor because the page is full.
    let resp = test::call_service(&app, page("/api/v1/products?limit=2".into())).await;
    assert!(resp.status().is_success());
    let b1: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(b1["items"].as_array().unwrap().len(), 2);
    assert_eq!(b1["limit"].as_i64().unwrap(), 2);
    let cursor = b1["next_cursor"]
        .as_str()
        .expect("next_cursor on a full page")
        .to_string();
    let page1_ids: Vec<String> = b1["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap().to_string())
        .collect();

    // Page 2 via the cursor: disjoint from page 1 (cursor advances, no repeats).
    let resp = test::call_service(
        &app,
        page(format!("/api/v1/products?limit=2&cursor={cursor}")),
    )
    .await;
    assert!(resp.status().is_success());
    let b2: serde_json::Value = test::read_body_json(resp).await;
    for p in b2["items"].as_array().unwrap() {
        let id = p["id"].as_str().unwrap();
        assert!(
            !page1_ids.contains(&id.to_string()),
            "page 2 repeated a page-1 row"
        );
    }

    // Malformed cursor → 400.
    let resp = test::call_service(&app, page("/api/v1/products?cursor=not-base64!!".into())).await;
    assert_eq!(resp.status().as_u16(), 400);
}

#[actix_web::test]
#[serial]
async fn test_list_product_plans_cursor_pagination() {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant = format!("c5pl-{suffix}");
    let slug = format!("c5plans-{suffix}");
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let (product_id, _plan_id) = create_product_and_plan(&app, &tenant, &slug).await;

    // Add two more plans (create_product_and_plan already made one) → 3 total.
    for i in 0..2 {
        let req = test::TestRequest::post()
            .uri("/api/v1/plans")
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .insert_header(("X-Tenant-Id", tenant.clone()))
            .set_json(json!({
                "name": format!("Extra {i}"), "product_id": product_id,
                "tier": "professional", "slug": format!("c5plan-{suffix}-{i}"),
                "price_monthly": 100
            }))
            .to_request();
        assert!(test::call_service(&app, req).await.status().is_success());
    }

    let page = |uri: String| {
        test::TestRequest::get()
            .uri(&uri)
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .to_request()
    };

    // limit=2 over this product's 3 plans → full page + cursor.
    let resp =
        test::call_service(&app, page(format!("/api/v1/products/{slug}/plans?limit=2"))).await;
    assert!(resp.status().is_success());
    let b1: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(b1["items"].as_array().unwrap().len(), 2);
    let cursor = b1["next_cursor"]
        .as_str()
        .expect("next_cursor on a full page")
        .to_string();
    let page1_ids: Vec<String> = b1["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap().to_string())
        .collect();

    // Page 2: the remaining plan, disjoint, and no further cursor.
    let resp = test::call_service(
        &app,
        page(format!(
            "/api/v1/products/{slug}/plans?limit=2&cursor={cursor}"
        )),
    )
    .await;
    assert!(resp.status().is_success());
    let b2: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(b2["items"].as_array().unwrap().len(), 1);
    assert!(
        b2["next_cursor"].is_null(),
        "last page must have no next_cursor"
    );
    let id2 = b2["items"][0]["id"].as_str().unwrap().to_string();
    assert!(!page1_ids.contains(&id2));
}

// ── C4: authenticated POST-by-key lookup (redacted body) ─────────────────────
//
// The only metadata-by-key path: the plaintext key rides in the request body
// (redacted), never in the URL. The GET /api/v1/licenses/key/{key} route that
// used to put the plaintext in the URL has been removed outright (pre-go-live,
// no deprecation window).

#[actix_web::test]
#[serial]
async fn test_post_key_lookup_returns_license() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let tenant = format!("c4-{}", uuid::Uuid::new_v4().simple());

    // Seed product + plan + license via the admin API and capture the plaintext.
    let suffix = uuid::Uuid::new_v4().to_string();
    let suffix = suffix.split('-').next().unwrap();
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({"name": format!("c4-{suffix}"), "slug": format!("c4-{suffix}"),
                         "key_slug": format!("c4{}", &uuid::Uuid::new_v4().simple().to_string()[..6]), "version": "1.0", "description": "c4"}))
        .to_request();
    let body: serde_json::Value = test::read_body_json(test::call_service(&app, req).await).await;
    let product_id = body["id"].as_str().unwrap().to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({"name": "Pro", "product_id": product_id, "tier": "pro", "price_monthly": 999, "max_devices": 3, "description": "p"}))
        .to_request();
    let body: serde_json::Value = test::read_body_json(test::call_service(&app, req).await).await;
    let plan_id = body["id"].as_str().unwrap().to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({"product_id": product_id, "plan_id": plan_id, "max_activations": 3, "duration_days": 365, "product_slug": "c4"}))
        .to_request();
    let body: serde_json::Value = test::read_body_json(test::call_service(&app, req).await).await;
    let key = body["key"].as_str().expect("plaintext once").to_string();

    // POST lookup with the key in the REDACTED body → 200 + resolved license.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/key/lookup")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({"license_key": key}))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "POST key lookup must resolve");
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(body["id"].is_string());
    assert!(
        body.get("product_slug").is_some(),
        "lookup populates product_slug"
    );

    // Unknown key → 404 (and empty body → 400 from the validator).
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/key/lookup")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({"license_key": "definitely-not-a-real-key"}))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 404);
}

// ── C1: global catalog mutations require admin tier ──────────────────────────

#[actix_web::test]
#[serial]
async fn test_catalog_mutations_require_admin() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let sfx = uuid::Uuid::new_v4().simple().to_string();

    // Admin creates a product + plan to target with PATCH/publish.
    let req = test::TestRequest::post().uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({"name": format!("c1-{sfx}"), "slug": format!("c1-{sfx}"),
                         "key_slug": format!("c1{}", &uuid::Uuid::new_v4().simple().to_string()[..6]), "version": "1.0", "description": "c1"}))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "admin create product: {}",
        resp.status()
    );
    let product_id = test::read_body_json::<serde_json::Value, _>(resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let req = test::TestRequest::post().uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({"name": "P", "product_id": product_id, "tier": "pro", "price_monthly": 1, "max_devices": 1, "description": "p"}))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "admin create plan: {}",
        resp.status()
    );
    let plan_id = test::read_body_json::<serde_json::Value, _>(resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Every global-catalog mutation with a NON-admin (Write) key → 403.
    let std_auth = || ("Authorization", format!("ApiKey {}", STD_KEY));
    let cases: Vec<(&str, String, serde_json::Value)> = vec![
        (
            "POST",
            "/api/v1/products".to_string(),
            json!({"name":"x","slug":format!("x-{sfx}"),"version":"1.0","description":"x"}),
        ),
        (
            "PATCH",
            format!("/api/v1/products/{product_id}"),
            json!({"name":"y"}),
        ),
        (
            "POST",
            "/api/v1/plans".to_string(),
            json!({"name":"P2","product_id":product_id,"tier":"pro","price_monthly":1,"max_devices":1,"description":"p"}),
        ),
        (
            "PATCH",
            format!("/api/v1/plans/{plan_id}"),
            json!({"is_active": false}),
        ),
        (
            "PUT",
            format!("/api/v1/products/c1-{sfx}/plan-schema"),
            json!({"schema_version": 1, "schema_json": {"type":"object"}}),
        ),
    ];
    for (method, uri, bodyv) in cases {
        let builder = match method {
            "POST" => test::TestRequest::post(),
            "PATCH" => test::TestRequest::patch(),
            "PUT" => test::TestRequest::put(),
            _ => unreachable!(),
        };
        let req = builder
            .uri(&uri)
            .insert_header(std_auth())
            .set_json(&bodyv)
            .to_request();
        let status = test::call_service(&app, req).await.status().as_u16();
        assert_eq!(
            status, 403,
            "{method} {uri} with a non-admin key must be 403 (got {status})"
        );
    }

    // A read stays open under a non-admin key.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/products/{product_id}"))
        .insert_header(std_auth())
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status().as_u16(),
        200,
        "reads not over-gated"
    );
}

// ── require_gpv exposed on the license metadata lookup (Fix A) ───────────────

/// Seed a product (with an explicit `require_gpv` policy) + plan + one license,
/// returning the created license's ONE-TIME plaintext key so the by-key lookup
/// can be driven end-to-end. Mirrors `seed_product_plan_and_licenses` but keeps
/// the plaintext (the listing helper only needs ids).
async fn seed_gpv_product_license<S, B>(app: &S, tenant_id: &str, require_gpv: bool) -> String
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let suffix = uuid::Uuid::new_v4()
        .to_string()
        .split('-')
        .next()
        .unwrap()
        .to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_id.to_string()))
        .set_json(json!({
            "name": format!("gpv-test-{}", suffix),
            "slug": format!("gpv-test-{}", suffix),
            "key_slug": format!("gp{}", &uuid::Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0",
            "description": "require_gpv lookup test product",
            "require_gpv": require_gpv,
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "create product: {}",
        resp.status()
    );
    let product_id = test::read_body_json::<serde_json::Value, _>(resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_id.to_string()))
        .set_json(json!({
            "name": "Pro",
            "product_id": product_id,
            "tier": "professional",
            "price_monthly": 999,
            "max_devices": 3,
            "description": "gpv test plan"
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let plan_id = test::read_body_json::<serde_json::Value, _>(resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_id.to_string()))
        .set_json(json!({
            "product_id": product_id,
            "plan_id": plan_id,
            "max_activations": 3,
            "duration_days": 365,
            "product_slug": "gpv"
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "create license: {}",
        resp.status()
    );
    // The plaintext key is returned exactly once here (create response).
    test::read_body_json::<serde_json::Value, _>(resp).await["key"]
        .as_str()
        .expect("create returns one-time plaintext key")
        .to_string()
}

#[actix_web::test]
#[serial]
async fn test_lookup_exposes_require_gpv_true_for_gpv_product() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let tenant = format!("test-gpv-{}", uuid::Uuid::new_v4().simple());
    let key = seed_gpv_product_license(&app, &tenant, true).await;

    // POST /licenses/key/lookup — the edge-gate path. The metadata lookup
    // carries no proof, so the edge must read `require_gpv` to know the
    // product demands one.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/key/lookup")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({ "license_key": key }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "lookup: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        body["require_gpv"],
        json!(true),
        "lookup of a require_gpv product must expose require_gpv=true, got {body}"
    );
}

#[actix_web::test]
#[serial]
async fn test_lookup_exposes_require_gpv_false_for_open_product() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let tenant = format!("test-nogpv-{}", uuid::Uuid::new_v4().simple());
    let key = seed_gpv_product_license(&app, &tenant, false).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/key/lookup")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({ "license_key": key }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "lookup: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        body["require_gpv"],
        json!(false),
        "lookup of a non-GPV product must expose require_gpv=false, got {body}"
    );
}

/// The lookup a gateway admits on carries the engine's signature over what it
/// admits: tenant, product, plan and the GPV policy, bound to the key.
#[actix_web::test]
#[serial]
async fn test_lookup_signs_what_a_gateway_admits_on() {
    use sawabona_core::catalog::{license_key_digest, EntitlementClaims};

    let state = signing_state_with(|_| {}).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    for require_gpv in [true, false] {
        let tenant = format!("test-signed-{}", uuid::Uuid::new_v4().simple());
        let key = seed_gpv_product_license(&app, &tenant, require_gpv).await;
        let req = test::TestRequest::post()
            .uri("/api/v1/licenses/key/lookup")
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .set_json(json!({ "license_key": key }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert!(resp.status().is_success(), "lookup: {}", resp.status());
        let body: serde_json::Value = test::read_body_json(resp).await;

        let envelope = &body["signed_entitlement"];
        assert!(envelope.is_object(), "an active licence is signed: {body}");
        let payload = base64::engine::general_purpose::STANDARD
            .decode(envelope["payload_b64"].as_str().unwrap())
            .unwrap();
        let claims: EntitlementClaims = serde_json::from_slice(&payload).unwrap();
        assert_eq!(claims.tenant_id, tenant);
        assert_eq!(
            Some(claims.product_slug.as_str()),
            body["product_slug"].as_str()
        );
        assert_eq!(claims.require_gpv, require_gpv);
        assert_eq!(claims.license_key_digest, Some(license_key_digest(&key)));
        assert!(claims.device_hash.is_none() && claims.challenge_nonce.is_none());
        // The flattened metadata is unchanged for the callers that read it.
        assert_eq!(body["require_gpv"], json!(require_gpv));
        assert_eq!(body["is_active"], json!(true));
    }
}

// ── pending_activation license state + activate endpoint (Fix B) ─────────────

/// Seed a product + plan + one license, minting it `pending` (non-validatable)
/// or `active`. Returns `(license_id, one_time_plaintext_key)`.
async fn seed_one_license<S, B>(app: &S, tenant_id: &str, pending: bool) -> (String, String)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let suffix = uuid::Uuid::new_v4()
        .to_string()
        .split('-')
        .next()
        .unwrap()
        .to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_id.to_string()))
        .set_json(json!({
            "name": format!("pend-test-{}", suffix),
            "slug": format!("pend-test-{}", suffix),
            "key_slug": format!("pd{}", &uuid::Uuid::new_v4().simple().to_string()[..6]),
            "version": "1.0",
            "description": "pending-activation test product"
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "create product: {}",
        resp.status()
    );
    let product_id = test::read_body_json::<serde_json::Value, _>(resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_id.to_string()))
        .set_json(json!({
            "name": "Pro",
            "product_id": product_id,
            "tier": "professional",
            "price_monthly": 999,
            "max_devices": 3,
            "description": "pending test plan"
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let plan_id = test::read_body_json::<serde_json::Value, _>(resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant_id.to_string()))
        .set_json(json!({
            "product_id": product_id,
            "plan_id": plan_id,
            "max_activations": 3,
            "duration_days": 365,
            "product_slug": "pnd",
            "pending": pending,
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "create license: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    (
        body["id"].as_str().unwrap().to_string(),
        body["key"]
            .as_str()
            .expect("one-time plaintext key")
            .to_string(),
    )
}

/// Fetch a license row via the admin GET-by-id endpoint.
async fn get_license_json<S, B>(app: &S, id: &str) -> serde_json::Value
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/licenses/{}", id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(resp.status().is_success(), "get license: {}", resp.status());
    test::read_body_json(resp).await
}

#[actix_web::test]
#[serial]
async fn test_pending_license_not_validatable_until_activated() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let tenant = format!("test-pend-{}", uuid::Uuid::new_v4().simple());
    let (id, key) = seed_one_license(&app, &tenant, true).await;

    // A pending license reads as pending_activation / not active.
    let pre = get_license_json(&app, &id).await;
    assert_eq!(
        pre["status"],
        json!("pending_activation"),
        "status before activate: {pre}"
    );
    assert_eq!(
        pre["is_active"],
        json!(false),
        "pending license must not be active: {pre}"
    );

    // The authoritative core validate path REJECTS it via the is_active() guard
    // (message asserted so we know it's the not-active gate, not a later stage).
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/validate")
        .set_json(json!({
            "license_key": key,
            "proof": { "challenge_id": "nope", "proof": "AA==" }
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        400,
        "pending license validate must be rejected"
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    // The CODE, not the sentence. This asserted `message` contained "not
    // active" and broke the day the refusal was given words a customer can act
    // on — which is exactly the rewording the codes exist to make free. A test
    // that pins the prose makes the prose a contract nobody agreed to.
    assert_eq!(
        body["reason"],
        json!("license_pending_activation"),
        "pending validate must be refused as pending activation, got {body}"
    );

    // Activate → 200 and now active/validatable.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/activate", id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "activate must succeed");
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        body["status"],
        json!("active"),
        "activate response status: {body}"
    );
    assert_eq!(
        body["is_active"],
        json!(true),
        "activated license must be active: {body}"
    );

    let post = get_license_json(&app, &id).await;
    assert_eq!(
        post["status"],
        json!("active"),
        "status after activate: {post}"
    );
    assert_eq!(post["is_active"], json!(true));

    // Validate now clears the is_active() gate and fails LATER (challenge stage),
    // proving the not-active rejection no longer applies.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/validate")
        .set_json(json!({
            "license_key": key,
            "proof": { "challenge_id": "nope", "proof": "AA==" }
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 400);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(
        !body["message"]
            .as_str()
            .unwrap_or("")
            .contains("not active"),
        "after activation the not-active gate must not fire, got {body}"
    );
}

#[actix_web::test]
#[serial]
async fn test_activate_is_idempotent_on_active_license() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let tenant = format!("test-idem-{}", uuid::Uuid::new_v4().simple());
    let (id, _key) = seed_one_license(&app, &tenant, false).await; // already active

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/activate", id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "activating an already-active license is a no-op 200"
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["status"], json!("active"));
}

#[actix_web::test]
#[serial]
async fn test_activate_refused_on_revoked_license() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let tenant = format!("test-rev-{}", uuid::Uuid::new_v4().simple());
    let (id, _key) = seed_one_license(&app, &tenant, false).await;

    // Revoke it.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/revoke", id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status().as_u16(),
        200,
        "revoke must succeed"
    );

    // Activating a revoked license must be refused — never resurrect it.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/activate", id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        409,
        "activating a revoked license must 409"
    );

    let post = get_license_json(&app, &id).await;
    assert_eq!(
        post["status"],
        json!("revoked"),
        "still revoked after refused activate: {post}"
    );
}

#[actix_web::test]
#[serial]
async fn test_revoke_works_on_pending_license() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let tenant = format!("test-pendrev-{}", uuid::Uuid::new_v4().simple());
    let (id, _key) = seed_one_license(&app, &tenant, true).await;

    // Abandonment path: the SaaS layer revokes an unacknowledged rotation
    // replacement. Revoke must work on a pending_activation row.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/revoke", id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "revoke of a pending license must succeed"
    );

    let post = get_license_json(&app, &id).await;
    assert_eq!(
        post["status"],
        json!("revoked"),
        "pending license revoked: {post}"
    );
    assert_eq!(post["is_active"], json!(false));
}

/// Revoking through the API must leave a row in `license_audit_log`.
///
/// The handler used to carry its own copy of the revocation transaction. The
/// copy did everything the shared service does except record the act, so a
/// revoke answered 200 and wrote nothing — the customer whose licence was cut
/// had no record to be shown. It surfaced on the production engine, not here,
/// because nothing asserted the trail.
#[actix_web::test]
#[serial]
async fn revoking_through_the_api_is_recorded() {
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let tenant = format!("test-revaudit-{}", uuid::Uuid::new_v4().simple());
    let (id, _key) = seed_one_license(&app, &tenant, false).await;

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{}/revoke", id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status().as_u16(), 200);

    let events: Vec<(String,)> = sqlx::query_as(
        "SELECT event FROM license_audit_log WHERE license_id = $1::uuid ORDER BY occurred_at",
    )
    .bind(&id)
    .fetch_all(state.db())
    .await
    .expect("read the audit trail");

    let events: Vec<&str> = events.iter().map(|e| e.0.as_str()).collect();
    assert!(
        events.contains(&"revoke"),
        "revoking through the API must be recorded; the trail holds {events:?}"
    );
}

// ════════════════════════════════════════════════════════════════════════════
// Who may issue and transfer, and how long a validation grant lasts
// ════════════════════════════════════════════════════════════════════════════

/// Licence rows, audit rows and queued `license.created` deliveries naming
/// `product_id` — everything a creation would leave behind.
async fn traces_of_product(pool: &sqlx::PgPool, product_id: &str) -> (i64, i64, i64) {
    let (licences,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM licenses WHERE product_id = $1::uuid")
            .bind(product_id)
            .fetch_one(pool)
            .await
            .unwrap();
    let (audits,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM license_audit_log WHERE product_id = $1::uuid")
            .bind(product_id)
            .fetch_one(pool)
            .await
            .unwrap();
    let (deliveries,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM webhook_deliveries \
         WHERE event_type = 'license.created' AND payload->>'product_id' = $1",
    )
    .bind(product_id)
    .fetch_one(pool)
    .await
    .unwrap();
    (licences, audits, deliveries)
}

/// The ISV console's call: the gateway's admin key, narrowed to vendor A with
/// `X-Act-As-Tenant`. Vendor B's product is refused and nothing is written;
/// A's own product is issued.
#[actix_web::test]
#[serial]
async fn an_isv_acting_as_itself_issues_for_its_own_products_only() {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let vendor_a = format!("vendor-a-{}", &suffix[..10]);
    let vendor_b = format!("vendor-b-{}", &suffix[..10]);
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let (product_a, plan_a) =
        create_product_and_plan(&app, &vendor_a, &format!("isva-{}", &suffix[..10])).await;
    let (product_b, plan_b) =
        create_product_and_plan(&app, &vendor_b, &format!("isvb-{}", &suffix[..10])).await;

    // Vendor B listens for its sales, so a creation would queue a delivery.
    // An endpoint's signing secret is sealed at rest, which needs a keyring.
    if std::env::var("SAWABONA_ENCRYPTION_KEY").is_err()
        && std::env::var("SAWABONA_ENCRYPTION_KEYS").is_err()
    {
        let raw: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(5));
        std::env::set_var(
            "SAWABONA_ENCRYPTION_KEY",
            base64::engine::general_purpose::STANDARD.encode(raw),
        );
    }
    let req = test::TestRequest::post()
        .uri("/api/v1/webhook-endpoints")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "product_id": product_b,
            "url": "https://example.com/vendor-b-hook",
            "event_types": ["license.created"],
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(st.is_success(), "endpoint: {st} {body}");

    let issue = |product: &str, plan: &str| {
        test::TestRequest::post()
            .uri("/api/v1/licenses")
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .insert_header(("X-Act-As-Tenant", vendor_a.clone()))
            .set_json(json!({
                "product_id": product, "plan_id": plan,
                "max_activations": 1, "duration_days": 30
            }))
            .to_request()
    };

    let resp = test::call_service(&app, issue(&product_b, &plan_b)).await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(st, 403, "vendor A minted vendor B's licence: {body}");
    assert_eq!(
        traces_of_product(state.db(), &product_b).await,
        (0, 0, 0),
        "a refused issuance left a licence, an audit row or a delivery"
    );

    let resp = test::call_service(&app, issue(&product_a, &plan_a)).await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(st, 201, "vendor A's own product: {body}");
    assert_eq!(body["tenant_id"], vendor_a.as_str());
    assert_eq!(body["product_id"], product_a.as_str());

    // The operator, unrestricted, still issues for anyone's product.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", vendor_a.clone()))
        .set_json(json!({
            "product_id": product_b, "plan_id": plan_b,
            "max_activations": 1, "duration_days": 30
        }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status(), 201);
}

/// A tenant-bound key issues for its own tenant's products only.
#[actix_web::test]
#[serial]
async fn a_tenant_bound_key_cannot_issue_for_another_vendors_product() {
    const BOUND: &str = "issuer-bound-to-vendor-a";
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let vendor_a = format!("vendor-a-{}", &suffix[..10]);
    let vendor_b = format!("vendor-b-{}", &suffix[..10]);
    let va = vendor_a.clone();
    let state = admin_test_state_with(move |cfg| {
        cfg.api_keys.keys.push(BOUND.to_string());
        cfg.api_keys.key_tenants.insert(BOUND.to_string(), va);
    })
    .await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let (product_b, plan_b) =
        create_product_and_plan(&app, &vendor_b, &format!("bndb-{}", &suffix[..10])).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", BOUND)))
        .set_json(json!({
            "product_id": product_b, "plan_id": plan_b,
            "max_activations": 1, "duration_days": 30
        }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status(), 403);
    assert_eq!(traces_of_product(state.db(), &product_b).await, (0, 0, 0));
}

/// A holder cannot multiply their licence by reissuing it.
///
/// The licence's tenant is the BUYER. A key bound to that tenant passed the
/// ownership check on the source, and `pending: false` minted a second active
/// licence on another vendor's product — issuance authority never entered into
/// it. Reissue now answers as `POST /licenses` does: 403 for a tenant that does
/// not own the product, whatever the body says, and nothing is written.
#[actix_web::test]
#[serial]
async fn a_holder_cannot_reissue_a_licence_on_another_vendors_product() {
    const HOLDER: &str = "holder-bound-to-the-buyer";
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let vendor_b = format!("vendor-b-{}", &suffix[..10]);
    let buyer = format!("buyer-{}", &suffix[..10]);
    let b = buyer.clone();
    let state = admin_test_state_with(move |cfg| {
        cfg.api_keys.keys.push(HOLDER.to_string());
        cfg.api_keys.key_tenants.insert(HOLDER.to_string(), b);
    })
    .await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let (product_b, plan_b) =
        create_product_and_plan(&app, &vendor_b, &format!("rsb-{}", &suffix[..10])).await;

    // Vendor B sells the buyer one licence (the operator mints it).
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", buyer.clone()))
        .set_json(json!({
            "product_id": product_b, "plan_id": plan_b,
            "max_activations": 1, "duration_days": 30
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 201);
    let bought: serde_json::Value = test::read_body_json(resp).await;
    let bought_id = bought["id"].as_str().unwrap().to_string();
    assert_eq!(licences_held_by(state.db(), &buyer).await, 1);

    for body in [
        Some(json!({ "pending": false })),
        Some(json!({ "pending": true })),
        None,
    ] {
        let mut req = test::TestRequest::post()
            .uri(&format!("/api/v1/licenses/{bought_id}/reissue"))
            .insert_header(("Authorization", format!("ApiKey {HOLDER}")));
        if let Some(b) = body.clone() {
            req = req.set_json(b);
        }
        let resp = test::call_service(&app, req.to_request()).await;
        assert_eq!(
            resp.status(),
            403,
            "body {body:?}: the holder reissued their licence"
        );
        assert_eq!(
            licences_held_by(state.db(), &buyer).await,
            1,
            "body {body:?}: a refused reissue wrote a licence"
        );
    }

    // The operator, unrestricted, still can — the replacement flow is theirs.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{bought_id}/reissue"))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status(), 201);
    assert_eq!(licences_held_by(state.db(), &buyer).await, 2);
}

async fn licence_row(pool: &sqlx::PgPool, id: &str) -> (String, String) {
    sqlx::query_as("SELECT status::text, key_hash FROM licenses WHERE id = $1::uuid")
        .bind(id)
        .fetch_one(pool)
        .await
        .unwrap()
}

async fn licences_held_by(pool: &sqlx::PgPool, tenant: &str) -> i64 {
    let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM licenses WHERE tenant_id = $1")
        .bind(tenant)
        .fetch_one(pool)
        .await
        .unwrap();
    n
}

/// An admin restricted to one tenant — by its key's binding or by
/// `X-Act-As-Tenant` — cannot move a licence to another tenant, and the
/// refusal changes nothing. The unrestricted operator still can.
#[actix_web::test]
#[serial]
async fn only_an_unrestricted_admin_transfers_between_tenants() {
    const ADMIN_BOUND: &str = "admin-bound-to-the-source-tenant";
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let source = format!("xfer-src-{}", &suffix[..10]);
    let dest = format!("xfer-dst-{}", &suffix[..10]);
    let src = source.clone();
    let state = admin_test_state_with(move |cfg| {
        cfg.api_keys.keys.push(ADMIN_BOUND.to_string());
        cfg.api_keys.admin_keys.push(ADMIN_BOUND.to_string());
        cfg.api_keys
            .key_tenants
            .insert(ADMIN_BOUND.to_string(), src);
    })
    .await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let ids = seed_product_plan_and_licenses(&app, 1, &source).await;
    let license_id = ids[0].clone();
    let before = licence_row(state.db(), &license_id).await;

    let bound = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{license_id}/transfer"))
        .insert_header(("Authorization", format!("ApiKey {ADMIN_BOUND}")))
        .set_json(json!({ "to_tenant_id": dest }))
        .to_request();
    let narrowed = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{license_id}/transfer"))
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Act-As-Tenant", source.clone()))
        .set_json(json!({ "to_tenant_id": dest }))
        .to_request();
    for (who, req) in [("tenant-bound admin", bound), ("narrowed admin", narrowed)] {
        let resp = test::call_service(&app, req).await;
        assert_eq!(resp.status(), 403, "{who} transferred a licence");
        assert_eq!(
            licence_row(state.db(), &license_id).await,
            before,
            "{who}: the source licence changed"
        );
        assert_eq!(
            licences_held_by(state.db(), &dest).await,
            0,
            "{who}: the destination received a licence"
        );
    }

    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{license_id}/transfer"))
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .set_json(json!({ "to_tenant_id": dest }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 201, "the unrestricted operator transfers");
    assert_eq!(licence_row(state.db(), &license_id).await.0, "revoked");
    assert_eq!(licences_held_by(state.db(), &dest).await, 1);
}

/// A state that signs entitlements, so `signed_entitlement` is present.
async fn signing_state_with(tweak: impl FnOnce(&mut Config)) -> AppState {
    admin_test_state_with(move |cfg| {
        cfg.catalog.signing_key_b64 =
            Some(base64::engine::general_purpose::STANDARD.encode([7u8; 32]));
        tweak(cfg);
    })
    .await
}

/// A product, plan and device-capped licence for `tenant`; returns
/// (license_id, plaintext, product_slug).
async fn validatable_licence<S, B>(app: &S, tenant: &str) -> (String, String, String)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let slug = format!("grant-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let (product_id, plan_id) = create_product_and_plan(app, tenant, &slug).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant.to_string()))
        .set_json(json!({ "product_id": product_id, "plan_id": plan_id,
                          "max_activations": 3, "duration_days": 365 }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "create licence: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    (
        body["id"].as_str().unwrap().to_string(),
        body["key"].as_str().unwrap().to_string(),
        slug,
    )
}

/// A fresh challenge and a correct proof for it: the `/validate` body, ready
/// to send. Issued separately so a test can change the world in between.
async fn proven_request<S, B>(app: &S, plaintext: &str, slug: &str) -> serde_json::Value
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let device = "grant-bound-device-0001";
    let req = test::TestRequest::post()
        .uri("/api/v1/geometric-proof/challenge")
        .set_json(json!({ "license_key": plaintext, "product_slug": slug, "device_hash": device }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(resp.status().is_success(), "challenge: {}", resp.status());
    let ch: serde_json::Value = test::read_body_json(resp).await;
    let cid = ch["challenge_id"].as_str().unwrap().to_string();
    let proof = compute_valid_proof(
        plaintext,
        device,
        &cid,
        ch["seed"].as_u64().unwrap(),
        ch["ops"].as_array().unwrap(),
    );
    json!({
        "license_key": plaintext,
        "proof": { "challenge_id": cid, "proof": proof },
        "device_fingerprint": device,
    })
}

async fn submit_validation<S, B>(
    app: &S,
    request: serde_json::Value,
) -> (actix_web::http::StatusCode, serde_json::Value)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/validate")
        .set_json(request)
        .to_request();
    let resp = test::call_service(app, req).await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    (st, body)
}

/// One challenge + a correct proof + `/validate`; returns status and body.
async fn validate_once<S, B>(
    app: &S,
    plaintext: &str,
    slug: &str,
) -> (actix_web::http::StatusCode, serde_json::Value)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let request = proven_request(app, plaintext, slug).await;
    submit_validation(app, request).await
}

fn entitlement_claims(body: &serde_json::Value) -> serde_json::Value {
    let payload = body["signed_entitlement"]["payload_b64"]
        .as_str()
        .expect("signed entitlement present");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .expect("payload base64");
    serde_json::from_slice(&bytes).expect("payload json")
}

/// A licence ending in 30 minutes: both grants a validation hands out — the
/// HS256 token and the signed entitlement — end no later than it does.
#[actix_web::test]
#[serial]
async fn a_validation_grant_never_outlives_the_licence() {
    let tenant = format!("grant-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let state = signing_state_with(|_| {}).await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let (license_id, plaintext, slug) = validatable_licence(&app, &tenant).await;

    let ends: (chrono::DateTime<chrono::Utc>,) = sqlx::query_as(
        "UPDATE licenses SET expires_at = NOW() + INTERVAL '30 minutes' \
         WHERE id = $1::uuid RETURNING expires_at",
    )
    .bind(&license_id)
    .fetch_one(state.db())
    .await
    .unwrap();
    let ends = ends.0.timestamp();

    let (st, body) = validate_once(&app, &plaintext, &slug).await;
    assert_eq!(st, 200, "validate: {body}");

    let token = sawabona_core::services::LicenseService::new(state.db().clone())
        .with_jwt_secret(state.jwt_secret().to_string())
        .verify_token(body["token"].as_str().unwrap())
        .expect("token verifies");
    assert!(
        token.exp <= ends,
        "HS256 token outlives the licence: exp {} > {}",
        token.exp,
        ends
    );

    let claims = entitlement_claims(&body);
    let exp = claims["exp"].as_i64().unwrap();
    let iat = claims["iat"].as_i64().unwrap();
    assert!(
        exp <= ends,
        "entitlement outlives the licence: {exp} > {ends}"
    );
    assert!(exp - iat <= 30 * 60, "entitlement longer than the licence");
    assert_eq!(
        claims["nbf"].as_i64().unwrap(),
        iat - 300,
        "the clock-skew allowance is kept"
    );
}

/// The same request on a state whose pool is `db`, sharing everything else —
/// above all the in-memory challenge store, so a challenge issued on one is
/// answered on the other.
fn on_pool(state: &AppState, db: sqlx::PgPool) -> AppState {
    AppState {
        db: Arc::new(db),
        ..state.clone()
    }
}

async fn pool_of_one(url: &str) -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .acquire_timeout(std::time::Duration::from_secs(3))
        .connect(url)
        .await
        .expect("one-connection pool")
}

/// One connection is enough for a validation. The plan was read from the pool
/// while the licence lock held the only connection: the read timed out, the
/// error was swallowed, and the answer was a 200 granting nothing.
#[actix_web::test]
#[serial]
async fn a_validation_completes_on_a_single_connection_with_its_entitlements() {
    let tenant = format!("onecx-{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
    let state = signing_state_with(|_| {}).await;
    let setup = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let (_, plaintext, slug) = validatable_licence(&setup, &tenant).await;

    let narrow = on_pool(&state, pool_of_one(&state.config().database.url).await);
    let app = test::init_service(create_router(web::Data::new(narrow))).await;
    let (st, body) = validate_once(&app, &plaintext, &slug).await;
    assert_eq!(st, 200, "validate on one connection: {body}");
    assert_eq!(body["tier"], "professional", "{body}");
    assert!(body["entitlements"].is_object(), "no entitlements: {body}");
    assert_eq!(
        entitlement_claims(&body)["tier"],
        "professional",
        "the signed entitlement grants the plan"
    );
}

/// A plan that cannot be read fails the validation: no token, no signed
/// entitlement. Two ways: the read errors (the plans table is locked past the
/// connection's lock timeout), and the plan is missing.
#[actix_web::test]
#[serial]
async fn a_plan_that_cannot_be_read_signs_nothing() {
    let tenant = format!(
        "noplan-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..10]
    );
    let state = signing_state_with(|_| {}).await;
    let setup = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let (license_id, plaintext, slug) = validatable_licence(&setup, &tenant).await;

    let assert_refused = |st: actix_web::http::StatusCode, body: &serde_json::Value| {
        assert_eq!(st, 500, "expected a failure, got {st}: {body}");
        assert!(body.get("token").is_none(), "a token was issued: {body}");
        assert!(
            body.get("signed_entitlement").is_none(),
            "an entitlement was signed: {body}"
        );
    };

    // 1. The read errors.
    let url = &state.config().database.url;
    let sep = if url.contains('?') { '&' } else { '?' };
    let impatient = sqlx::postgres::PgPoolOptions::new()
        .max_connections(4)
        .connect(&format!("{url}{sep}options=-c%20lock_timeout%3D500"))
        .await
        .expect("pool with a lock timeout");
    let app = test::init_service(create_router(web::Data::new(on_pool(&state, impatient)))).await;
    let request = proven_request(&app, &plaintext, &slug).await;
    let mut blocker = state.db().begin().await.unwrap();
    sqlx::query("LOCK TABLE plans IN ACCESS EXCLUSIVE MODE")
        .execute(&mut *blocker)
        .await
        .unwrap();
    let (st, body) = submit_validation(&app, request).await;
    blocker.rollback().await.unwrap();
    assert_refused(st, &body);

    // 2. The plan is missing. The foreign key forbids it, so it is forced
    // past the constraint on one connection and put back afterwards.
    let mut conn = state.db().acquire().await.unwrap();
    sqlx::query("SET session_replication_role = replica")
        .execute(&mut *conn)
        .await
        .unwrap();
    let (real_plan,): (uuid::Uuid,) =
        sqlx::query_as("SELECT plan_id FROM licenses WHERE id = $1::uuid")
            .bind(&license_id)
            .fetch_one(&mut *conn)
            .await
            .unwrap();
    let request = proven_request(&setup, &plaintext, &slug).await;
    sqlx::query("UPDATE licenses SET plan_id = $2 WHERE id = $1::uuid")
        .bind(&license_id)
        .bind(uuid::Uuid::new_v4())
        .execute(&mut *conn)
        .await
        .unwrap();
    let (st, body) = submit_validation(&setup, request).await;
    sqlx::query("UPDATE licenses SET plan_id = $2 WHERE id = $1::uuid")
        .bind(&license_id)
        .bind(real_plan)
        .execute(&mut *conn)
        .await
        .unwrap();
    sqlx::query("SET session_replication_role = DEFAULT")
        .execute(&mut *conn)
        .await
        .unwrap();
    drop(conn);
    assert_refused(st, &body);
}

// ── The vendor's view: licences issued on its products ──────────────────────

/// Issue a licence on `product` held by `holder`, with the unrestricted admin
/// key — the shape of a sale, where the buyer holds a vendor's product.
async fn issue_for<S, B>(app: &S, holder: &str, product: &str, plan: &str) -> String
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", holder.to_string()))
        .set_json(json!({ "product_id": product, "plan_id": plan,
                          "max_activations": 1, "duration_days": 30 }))
        .to_request();
    let resp = test::call_service(app, req).await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(st, 201, "issue: {body}");
    body["id"].as_str().unwrap().to_string()
}

/// A vendor, a buyer, and an unrelated vendor. The vendor sees and manages
/// what it sold to the buyer; the unrelated vendor sees none of it; the holder
/// routes are unchanged.
#[actix_web::test]
#[serial]
async fn a_vendor_sees_and_manages_what_it_sold_and_nothing_else() {
    let sfx = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let vendor = format!("vendor-{sfx}");
    let buyer = format!("buyer-{sfx}");
    let other = format!("other-vendor-{sfx}");
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let (v_product, v_plan) = create_product_and_plan(&app, &vendor, &format!("iv-{sfx}")).await;
    let (o_product, o_plan) = create_product_and_plan(&app, &other, &format!("io-{sfx}")).await;
    let sold = issue_for(&app, &buyer, &v_product, &v_plan).await;
    let own = issue_for(&app, &vendor, &v_product, &v_plan).await;
    let others_sale = issue_for(&app, &buyer, &o_product, &o_plan).await;

    let as_tenant = |method: &str, uri: String, tenant: &str| {
        let req = match method {
            "POST" => test::TestRequest::post(),
            _ => test::TestRequest::get(),
        };
        req.uri(&uri)
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .insert_header(("X-Act-As-Tenant", tenant.to_string()))
            .to_request()
    };
    let list = |tenant: &str, query: &str| {
        as_tenant("GET", format!("/api/v1/issuer/licenses{query}"), tenant)
    };
    let ids_of = |body: &serde_json::Value| -> std::collections::BTreeSet<String> {
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["id"].as_str().unwrap().to_string())
            .collect()
    };

    // The vendor's view: both licences on its product, whoever holds them.
    let resp = test::call_service(&app, list(&vendor, "?limit=200")).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        ids_of(&body),
        [sold.clone(), own.clone()].into_iter().collect()
    );
    assert_eq!(body["total"], 2);
    let resp = test::call_service(&app, list(&vendor, "?status=active&limit=1")).await;
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        body["total"], 2,
        "the active count includes the sale: {body}"
    );
    assert!(body["next_cursor"].is_string(), "a full page has a cursor");

    // The unrelated vendor: its own sale, and nothing of the vendor's.
    let resp = test::call_service(&app, list(&other, "?limit=200")).await;
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(ids_of(&body), [others_sale.clone()].into_iter().collect());
    assert_eq!(body["total"], 1);

    // The holder view is unchanged: the vendor holds one licence.
    let resp = test::call_service(
        &app,
        as_tenant("GET", "/api/v1/licenses?limit=200".to_string(), &vendor),
    )
    .await;
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(ids_of(&body), [own.clone()].into_iter().collect());
    let resp = test::call_service(
        &app,
        as_tenant("GET", format!("/api/v1/licenses/{sold}"), &vendor),
    )
    .await;
    assert_eq!(
        resp.status(),
        403,
        "the holder route still answers for the holder"
    );

    // One licence, through the issuer route.
    let resp = test::call_service(
        &app,
        as_tenant("GET", format!("/api/v1/issuer/licenses/{sold}"), &vendor),
    )
    .await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(st, 200, "{body}");
    assert_eq!(body["tenant_id"], buyer.as_str());
    assert_eq!(body["product_slug"], format!("iv-{sfx}").as_str());
    let resp = test::call_service(
        &app,
        as_tenant("GET", format!("/api/v1/issuer/licenses/{sold}"), &other),
    )
    .await;
    assert_eq!(resp.status(), 403, "another vendor reads the sale");

    // Where the sale is activated: the buyer's machine, listed for the vendor.
    // The same machine also runs the other vendor's product, under its sale.
    let fingerprint = uuid::Uuid::new_v4().to_string();
    let insert_device = |license: String| {
        let id = uuid::Uuid::new_v4();
        let pool = state.db().clone();
        let buyer = buyer.clone();
        let fingerprint = fingerprint.clone();
        async move {
            sqlx::query(
                "INSERT INTO devices (id, tenant_id, license_id, name, fingerprint, \
                                      device_type, os, os_version, ip_address, is_active, \
                                      last_seen_at, created_at, updated_at) \
                 VALUES ($1, $2, $3::uuid, 'Jane Doe laptop', $4, 'desktop', 'linux', \
                         '6.8.0-45', '203.0.113.7', true, NOW(), NOW(), NOW())",
            )
            .bind(id)
            .bind(&buyer)
            .bind(&license)
            .bind(&fingerprint)
            .execute(&pool)
            .await
            .expect("insert device");
            id
        }
    };
    let device_id = insert_device(sold.clone()).await;
    insert_device(others_sale.clone()).await;
    let devices_of = |tenant: &str, uri: String| as_tenant("GET", uri, tenant);
    let issuer_list = |tenant: String, licence: String| {
        let req = devices_of(
            &tenant,
            format!("/api/v1/issuer/licenses/{licence}/devices"),
        );
        let app = &app;
        async move {
            let resp = test::call_service(app, req).await;
            let st = resp.status();
            let body: serde_json::Value = test::read_body_json(resp).await;
            assert_eq!(st, 200, "{body}");
            body
        }
    };
    let issuer_view = issuer_list(vendor.clone(), sold.clone()).await;
    let listed = issuer_view.as_array().unwrap();
    assert_eq!(listed.len(), 1, "{issuer_view}");
    let device = listed[0].as_object().unwrap();
    assert_eq!(device["id"], device_id.to_string().as_str());
    assert_eq!(device["license_id"], sold.as_str());
    assert_eq!(device["device_type"], "desktop");
    assert_eq!(device["os"], "linux");
    assert_eq!(device["is_active"], true);
    // Minimised: nothing that names a person or identifies the machine.
    for absent in ["name", "fingerprint", "os_version", "ip_address"] {
        assert!(
            !device.contains_key(absent),
            "{absent} leaked: {issuer_view}"
        );
    }
    assert!(
        !issuer_view.to_string().contains(&fingerprint)
            && !issuer_view.to_string().contains("Jane Doe")
            && !issuer_view.to_string().contains("203.0.113.7"),
        "{issuer_view}"
    );
    // Day-only dates.
    for date in ["last_seen_at", "created_at"] {
        let v = device[date].as_str().unwrap();
        assert!(
            chrono::NaiveDate::parse_from_str(v, "%Y-%m-%d").is_ok() && v.len() == 10,
            "{date} is not a day: {v}"
        );
    }
    // An opaque reference: stable for the vendor, different for another vendor
    // over the same machine.
    let reference = device["device_ref"].as_str().unwrap().to_string();
    assert_eq!(reference.len(), 16);
    assert!(reference.chars().all(|c| c.is_ascii_hexdigit()));
    let again = issuer_list(vendor.clone(), sold.clone()).await;
    assert_eq!(
        again[0]["device_ref"],
        reference.as_str(),
        "stable for one vendor"
    );
    let others = issuer_list(other.clone(), others_sale.clone()).await;
    assert_eq!(others.as_array().unwrap().len(), 1, "{others}");
    assert_ne!(
        others[0]["device_ref"],
        reference.as_str(),
        "two vendors cannot match up the same machine"
    );
    // The holder's own route is unchanged: it still sees its full record.
    let resp = test::call_service(
        &app,
        devices_of(&buyer, format!("/api/v1/licenses/{sold}/devices")),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let holder_view: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(holder_view[0]["name"], "Jane Doe laptop");
    assert_eq!(holder_view[0]["fingerprint"], fingerprint.as_str());
    assert_eq!(holder_view[0]["os_version"], "6.8.0-45");
    // Refused to the unrelated vendor; the holder route still refuses the vendor.
    let resp = test::call_service(
        &app,
        devices_of(&other, format!("/api/v1/issuer/licenses/{sold}/devices")),
    )
    .await;
    assert_eq!(
        resp.status(),
        403,
        "another vendor lists the sale's devices"
    );
    let resp = test::call_service(
        &app,
        devices_of(&vendor, format!("/api/v1/licenses/{sold}/devices")),
    )
    .await;
    assert_eq!(
        resp.status(),
        403,
        "the holder device route still answers for the holder"
    );
    let resp = test::call_service(
        &app,
        devices_of(
            &vendor,
            format!("/api/v1/issuer/licenses/{}/devices", uuid::Uuid::new_v4()),
        ),
    )
    .await;
    assert_eq!(resp.status(), 404, "an unknown licence");

    // Revoking: refused to the unrelated vendor, done for the vendor.
    let resp = test::call_service(
        &app,
        as_tenant(
            "POST",
            format!("/api/v1/issuer/licenses/{sold}/revoke"),
            &other,
        ),
    )
    .await;
    assert_eq!(resp.status(), 403);
    assert_eq!(licence_row(state.db(), &sold).await.0, "active");
    let resp = test::call_service(
        &app,
        as_tenant(
            "POST",
            format!("/api/v1/issuer/licenses/{sold}/revoke"),
            &vendor,
        ),
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(licence_row(state.db(), &sold).await.0, "revoked");
    let (audits,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM license_audit_log WHERE license_id = $1::uuid AND event = 'revoke'",
    )
    .bind(&sold)
    .fetch_one(state.db())
    .await
    .unwrap();
    assert_eq!(audits, 1, "the issuer's revocation is recorded");
}

// ── Rotation keeps the licence; only the key changes ────────────────────────

/// Equal, where a timestamp is compared at the microsecond the database
/// stores: the create response carries the in-memory nanoseconds, a row read
/// back carries microseconds, and both are the same instant.
fn same_value(a: &serde_json::Value, b: &serde_json::Value) -> bool {
    let instant = |v: &serde_json::Value| {
        v.as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|t| t.timestamp_micros())
    };
    match (instant(a), instant(b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

/// The `{env}` segment of a key: `{prefix}_{tenant}_{product}_{env}_{hex}_{check}`.
fn env_segment(key: &str) -> &str {
    let parts: Vec<&str> = key.split('_').collect();
    parts[parts.len() - 3]
}

/// A gateway replacing a customer's key must keep that customer's terms. Rotate
/// is that operation: same row, so the short expiry, the plan, the seat model,
/// the ceiling and the environment all survive. And a licence that is not
/// usable is refused with the code `/validate` would give, at the route's 409.
#[actix_web::test]
#[serial]
async fn rotation_keeps_every_term_and_refuses_an_expired_source() {
    let state = admin_test_state().await;
    let pool = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let tenant = format!("rot-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let slug = format!("rot-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let (product_id, plan_id) = create_product_and_plan(&app, &tenant, &slug).await;

    let mint = |days: i64| {
        test::TestRequest::post()
            .uri("/api/v1/licenses")
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .insert_header(("X-Tenant-Id", tenant.clone()))
            .set_json(json!({
                "product_id": product_id, "plan_id": plan_id,
                "max_activations": 7, "duration_days": days, "device_capped": false
            }))
            .to_request()
    };
    let rotate = |id: &str| {
        test::TestRequest::post()
            .uri(&format!("/api/v1/licenses/{id}/rotate"))
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .to_request()
    };

    // A two-day licence.
    let source: serde_json::Value =
        test::read_body_json(test::call_service(&app, mint(2)).await).await;
    let id = source["id"].as_str().unwrap().to_string();

    let resp = test::call_service(&app, rotate(&id)).await;
    assert_eq!(resp.status(), 200);
    let rotated: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        rotated["id"], source["id"],
        "the same licence, not a new one"
    );
    for field in [
        "expires_at",
        "issued_at",
        "plan_id",
        "product_id",
        "environment",
        "device_capped",
        "max_activations",
        "tenant_id",
    ] {
        assert!(
            same_value(&rotated[field], &source[field]),
            "{field} changed on rotation: {} vs {}",
            rotated[field],
            source[field]
        );
    }
    assert_ne!(rotated["key"], source["key"]);
    // The key says the environment the row stores — the licence's own, not
    // the server's.
    let new_key = rotated["key"].as_str().unwrap();
    assert_eq!(
        env_segment(new_key),
        rotated["environment"].as_str().unwrap(),
        "{new_key}"
    );

    // The same licence, now past its date: refused, coded, untouched.
    sqlx::query("UPDATE licenses SET expires_at = NOW() - INTERVAL '1 day' WHERE id = $1")
        .bind(uuid::Uuid::parse_str(&id).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let resp = test::call_service(&app, rotate(&id)).await;
    assert_eq!(resp.status(), 409, "an expired licence was rotated");
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["reason"], "license_expired", "{body}");
    let (hash,): (String,) = sqlx::query_as("SELECT key_hash FROM licenses WHERE id = $1")
        .bind(uuid::Uuid::parse_str(&id).unwrap())
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        hash,
        rotated["key_hash"].as_str().unwrap(),
        "a refused rotation changed the key"
    );
}

// ── The key's environment is the credential's ──────────────────────────────

const TEST_ENV_KEY: &str = "write-key-in-the-test-environment";

async fn mint_with<S, B>(app: &S, key: &str, tenant: &str) -> serde_json::Value
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let slug = format!("env-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let (product_id, plan_id) = create_product_and_plan(app, tenant, &slug).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {key}")))
        .insert_header(("X-Tenant-Id", tenant.to_string()))
        .set_json(json!({
            "product_id": product_id, "plan_id": plan_id,
            "max_activations": 1, "duration_days": 30
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(st.is_success(), "mint: {st} {body}");
    body
}

/// A test credential on a PRODUCTION engine minted `_live_` keys stored as
/// `test`; a live credential on a development engine, `_test_` keys stored as
/// `live`. The key and the row now say the same thing, and it is the
/// credential's environment.
#[actix_web::test]
#[serial]
async fn the_key_segment_and_the_stored_environment_agree() {
    let tenant = format!("env-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);

    let state = admin_test_state_with(|cfg| {
        cfg.server.environment = "production".to_string();
        cfg.api_keys.keys.push(TEST_ENV_KEY.to_string());
        cfg.api_keys.test_keys.push(TEST_ENV_KEY.to_string());
    })
    .await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let lic = mint_with(&app, TEST_ENV_KEY, &tenant).await;
    assert_eq!(lic["environment"], "test", "{lic}");
    assert_eq!(env_segment(lic["key"].as_str().unwrap()), "test", "{lic}");

    let state = admin_test_state_with(|cfg| {
        cfg.server.environment = "development".to_string();
    })
    .await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let lic = mint_with(&app, ADMIN_KEY, &tenant).await;
    assert_eq!(lic["environment"], "live", "{lic}");
    assert_eq!(env_segment(lic["key"].as_str().unwrap()), "live", "{lic}");
}

// ── Reissue: a replacement on the source's exact terms ──────────────────────

/// What a gateway replacing a customer's key in two steps needs: a NEW licence,
/// pending until delivered, carrying the old one's term, plan, environment,
/// seat model, ceiling and billing — while the old one keeps working until it
/// is revoked. A source that is not usable is refused with its code and
/// nothing is written.
#[actix_web::test]
#[serial]
async fn reissue_copies_the_source_exactly_and_leaves_it_alone() {
    let state = admin_test_state().await;
    let pool = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let tenant = format!("reiss-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let slug = format!("reiss-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let (product_id, plan_id) = create_product_and_plan(&app, &tenant, &slug).await;

    let mint = || {
        test::TestRequest::post()
            .uri("/api/v1/licenses")
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .insert_header(("X-Tenant-Id", tenant.clone()))
            .set_json(json!({
                "product_id": product_id, "plan_id": plan_id,
                "max_activations": 7, "duration_days": 2, "device_capped": false
            }))
            .to_request()
    };
    let reissue = |id: &str, body: Option<serde_json::Value>| {
        let mut req = test::TestRequest::post()
            .uri(&format!("/api/v1/licenses/{id}/reissue"))
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)));
        if let Some(b) = body {
            req = req.set_json(b);
        }
        req.to_request()
    };
    let licences_of_tenant = |pool: sqlx::PgPool, tenant: String| async move {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM licenses WHERE tenant_id = $1")
            .bind(tenant)
            .fetch_one(&pool)
            .await
            .unwrap();
        n
    };

    // A two-day, hosted, seven-seat licence, paid for by a subscription.
    let source: serde_json::Value =
        test::read_body_json(test::call_service(&app, mint()).await).await;
    let source_id = source["id"].as_str().unwrap().to_string();
    let source_uuid = uuid::Uuid::parse_str(&source_id).unwrap();
    sawabona_core::db::repositories::record_license_subscription(
        &pool,
        source_uuid,
        "stripe",
        "acct_reissue",
        &format!("sub_{source_id}"),
    )
    .await
    .unwrap();

    // No body: a pending replacement.
    let resp = test::call_service(&app, reissue(&source_id, None)).await;
    let st = resp.status();
    let copy: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(st, 201, "{copy}");
    assert_ne!(copy["id"], source["id"], "a new licence");
    assert_eq!(copy["status"], "pending_activation", "{copy}");
    for field in [
        "expires_at",
        "plan_id",
        "product_id",
        "environment",
        "device_capped",
        "max_activations",
        "tenant_id",
    ] {
        assert!(
            same_value(&copy[field], &source[field]),
            "{field} was not copied: {} vs {}",
            copy[field],
            source[field]
        );
    }
    let key = copy["key"].as_str().expect("the new key, once");
    assert_eq!(
        env_segment(key),
        copy["environment"].as_str().unwrap(),
        "{key}"
    );
    // The subscription reaches the replacement.
    let copy_uuid = uuid::Uuid::parse_str(copy["id"].as_str().unwrap()).unwrap();
    let (sub,): (String,) =
        sqlx::query_as("SELECT subscription_ref FROM license_subscriptions WHERE license_id = $1")
            .bind(copy_uuid)
            .fetch_one(&pool)
            .await
            .expect("the replacement carries the source's subscription");
    assert_eq!(sub, format!("sub_{source_id}"));
    // The source is untouched until the caller revokes it.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/licenses/{source_id}"))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let now: serde_json::Value = test::read_body_json(test::call_service(&app, req).await).await;
    assert_eq!(now["status"], "active");
    assert_eq!(now["key_hash"], source["key_hash"]);

    // `pending: false` mints it active.
    let resp =
        test::call_service(&app, reissue(&source_id, Some(json!({ "pending": false })))).await;
    assert_eq!(resp.status(), 201);
    let active: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(active["status"], "active");

    // Revoked source: refused, coded, nothing written.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{source_id}/revoke"))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    assert!(test::call_service(&app, req).await.status().is_success());
    let before = licences_of_tenant(pool.clone(), tenant.clone()).await;
    let resp = test::call_service(&app, reissue(&source_id, None)).await;
    assert_eq!(resp.status(), 409);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["reason"], "license_revoked", "{body}");
    assert_eq!(
        licences_of_tenant(pool.clone(), tenant.clone()).await,
        before
    );

    // Expired source: the same.
    let other: serde_json::Value =
        test::read_body_json(test::call_service(&app, mint()).await).await;
    let other_id = other["id"].as_str().unwrap().to_string();
    sqlx::query("UPDATE licenses SET expires_at = NOW() - INTERVAL '1 hour' WHERE id = $1")
        .bind(uuid::Uuid::parse_str(&other_id).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    let before = licences_of_tenant(pool.clone(), tenant.clone()).await;
    let resp = test::call_service(&app, reissue(&other_id, None)).await;
    assert_eq!(resp.status(), 409);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["reason"], "license_expired", "{body}");
    assert_eq!(licences_of_tenant(pool, tenant).await, before);
}

// ── Heartbeat: a switched-off product holds no seat ─────────────────────────

/// `/validate` refused a licence whose product was switched off, but the
/// heartbeat kept answering `active: true`, so a client that only pings kept
/// running after the billing kill-switch. It now answers like an invalid
/// licence, and leaves the seat untouched.
#[actix_web::test]
#[serial]
async fn the_heartbeat_reports_a_switched_off_product_as_invalid() {
    let state = admin_test_state().await;
    let pool = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let tenant = format!("hb-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let (id, key) = seed_one_license(&app, &tenant, false).await;
    let license_id = uuid::Uuid::parse_str(&id).unwrap();
    let fingerprint = format!("fp-{}", uuid::Uuid::new_v4().simple());
    sqlx::query(
        "INSERT INTO devices (id, license_id, tenant_id, fingerprint, name, device_type, \
         is_active, last_seen_at, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, 'hb', 'desktop', TRUE, \
                 NOW() - INTERVAL '1 hour', NOW(), NOW())",
    )
    .bind(uuid::Uuid::new_v4())
    .bind(license_id)
    .bind(&tenant)
    .bind(&fingerprint)
    .execute(&pool)
    .await
    .unwrap();
    let beat = || {
        test::TestRequest::post()
            .uri("/api/v1/licenses/heartbeat")
            .set_json(json!({ "license_key": key, "device_fingerprint": fingerprint }))
            .to_request()
    };
    let switch = |on: bool| {
        sqlx::query(
            "UPDATE products SET is_active = $1 \
             WHERE id = (SELECT product_id FROM licenses WHERE id = $2)",
        )
        .bind(on)
        .bind(license_id)
        .execute(&pool)
    };
    let last_seen = || {
        sqlx::query_as::<_, (chrono::DateTime<chrono::Utc>,)>(
            "SELECT last_seen_at FROM devices WHERE license_id = $1",
        )
        .bind(license_id)
        .fetch_one(&pool)
    };

    let body: serde_json::Value =
        test::read_body_json(test::call_service(&app, beat()).await).await;
    assert_eq!(body["active"], true, "{body}");

    switch(false).await.unwrap();
    let before = last_seen().await.unwrap().0;
    let resp = test::call_service(&app, beat()).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        body["active"], false,
        "a switched-off product kept its seat: {body}"
    );
    assert_eq!(body["reason"], "license_invalid", "{body}");
    assert_eq!(last_seen().await.unwrap().0, before, "the seat was renewed");

    switch(true).await.unwrap();
    let body: serde_json::Value =
        test::read_body_json(test::call_service(&app, beat()).await).await;
    assert_eq!(body["active"], true, "switched back on: {body}");
}

// ── The issuer count to bill on: `state=usable` ─────────────────────────────

/// `status=active` reads the stored status: an expired licence keeps it, and
/// so does every licence of a switched-off product, so a count read that way
/// billed a vendor for licences that had stopped working. `state=usable`
/// counts what would validate now, and `total` follows it.
#[actix_web::test]
#[serial]
async fn the_usable_state_counts_what_would_validate_now() {
    let sfx = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let vendor = format!("usable-{sfx}");
    let buyer = format!("usable-buyer-{sfx}");
    let state = admin_test_state().await;
    let pool = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let (live, live_plan) = create_product_and_plan(&app, &vendor, &format!("ul-{sfx}")).await;
    let (off, off_plan) = create_product_and_plan(&app, &vendor, &format!("uo-{sfx}")).await;
    let working = issue_for(&app, &buyer, &live, &live_plan).await;
    let expired = issue_for(&app, &buyer, &live, &live_plan).await;
    let on_off_product = issue_for(&app, &buyer, &off, &off_plan).await;
    sqlx::query("UPDATE licenses SET expires_at = NOW() - INTERVAL '1 day' WHERE id = $1")
        .bind(uuid::Uuid::parse_str(&expired).unwrap())
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE products SET is_active = FALSE WHERE id = $1")
        .bind(uuid::Uuid::parse_str(&off).unwrap())
        .execute(&pool)
        .await
        .unwrap();

    let list = |query: &str| {
        test::TestRequest::get()
            .uri(&format!("/api/v1/issuer/licenses{query}"))
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .insert_header(("X-Act-As-Tenant", vendor.clone()))
            .to_request()
    };
    let ids_of = |body: &serde_json::Value| -> std::collections::BTreeSet<String> {
        body["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l["id"].as_str().unwrap().to_string())
            .collect()
    };

    // The stored status: all three still say active.
    let body: serde_json::Value =
        test::read_body_json(test::call_service(&app, list("?status=active")).await).await;
    assert_eq!(body["total"], 3, "{body}");
    assert_eq!(
        ids_of(&body),
        [working.clone(), expired, on_off_product]
            .into_iter()
            .collect()
    );

    // What would validate now: one.
    let resp = test::call_service(&app, list("?state=usable")).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["total"], 1, "{body}");
    assert_eq!(ids_of(&body), [working.clone()].into_iter().collect());
    // The one-call count, and combined with the stored status.
    let body: serde_json::Value =
        test::read_body_json(test::call_service(&app, list("?state=usable&limit=1")).await).await;
    assert_eq!(body["total"], 1, "{body}");
    let body: serde_json::Value =
        test::read_body_json(test::call_service(&app, list("?state=usable&status=active")).await)
            .await;
    assert_eq!(body["total"], 1, "{body}");
    let body: serde_json::Value =
        test::read_body_json(test::call_service(&app, list("?state=usable&status=revoked")).await)
            .await;
    assert_eq!(body["total"], 0, "{body}");

    // A typo must not count zero.
    let resp = test::call_service(&app, list("?state=useable")).await;
    assert_eq!(resp.status(), 400);
}

// listings-show-the-plan
/// Both licence listings name each licence's plan: its slug and its name, next
/// to the `plan_id` they always carried, so the console can show the plan
/// without one lookup per row.
#[actix_web::test]
#[serial]
async fn the_licence_listings_name_the_plan() {
    let sfx = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let vendor = format!("plan-vendor-{sfx}");
    let buyer = format!("plan-buyer-{sfx}");
    let state = admin_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let (product, plan) = create_product_and_plan(&app, &vendor, &format!("pl-{sfx}")).await;
    let sold = issue_for(&app, &buyer, &product, &plan).await;
    let (plan_slug, plan_name): (String, String) =
        sqlx::query_as("SELECT slug, name FROM plans WHERE id = $1::uuid")
            .bind(&plan)
            .fetch_one(state.db())
            .await
            .expect("the plan row");
    assert_eq!(plan_name, "Pro");

    let list = |tenant: &str, uri: &str| {
        test::TestRequest::get()
            .uri(uri)
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .insert_header(("X-Act-As-Tenant", tenant.to_string()))
            .to_request()
    };
    // The holder's listing and the vendor's: the same licence, the same plan.
    for (tenant, uri) in [
        (&buyer, "/api/v1/licenses?limit=200"),
        (&vendor, "/api/v1/issuer/licenses?limit=200"),
    ] {
        let resp = test::call_service(&app, list(tenant, uri)).await;
        assert_eq!(resp.status(), 200, "{uri}");
        let body: serde_json::Value = test::read_body_json(resp).await;
        let items = body["items"].as_array().expect("items");
        let row = items
            .iter()
            .find(|l| l["id"] == sold.as_str())
            .unwrap_or_else(|| panic!("{uri} lists the licence: {body}"));
        assert_eq!(row["plan_id"], plan.as_str(), "{uri}: plan_id is kept");
        assert_eq!(row["plan_slug"], plan_slug.as_str(), "{uri}: {row}");
        assert_eq!(row["plan_name"], "Pro", "{uri}: {row}");
    }
}
