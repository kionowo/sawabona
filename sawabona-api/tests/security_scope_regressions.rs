//! Dynamic regressions for operator scope, environment isolation and UTF-8 devices.
mod common;

#[actix_web::test]
async fn invalid_bearer_and_totp_attempts_are_rate_limited() {
    for totp in [false, true] {
        let mut state = test_state().await;
        let mut config = (*state.config).clone();
        config.rate_limit.enabled = true;
        config.rate_limit.requests_per_second = 1;
        config.rate_limit.burst_size = 1;
        config.security.enable_totp = totp;
        state.config = Arc::new(config);
        let app = test::init_service(create_router(web::Data::new(state))).await;
        let mut statuses = Vec::new();
        for _ in 0..12 {
            let req = test::TestRequest::get()
                .uri("/api/v1/licenses")
                .peer_addr("192.0.2.55:32123".parse().unwrap())
                .insert_header((
                    "Authorization",
                    if totp {
                        format!("ApiKey {ADMIN_KEY}")
                    } else {
                        "Bearer invalid".into()
                    },
                ))
                .to_request();
            statuses.push(match test::try_call_service(&app, req).await {
                Ok(res) => res.status().as_u16(),
                Err(err) => err.as_response_error().status_code().as_u16(),
            });
        }
        assert_eq!(statuses[0], 401, "{statuses:?}");
        assert!(
            statuses.contains(&429),
            "failed auth bypassed rate limiting: {statuses:?}"
        );
    }
}

use actix_web::{test, web};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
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

const ADMIN_KEY: &str = "issuance-integrity-admin-key";
const MIGRATION_LOCK: i64 = 0x5A_11_10_C0;

/// The engine's own catalog key.
fn engine_seed() -> [u8; 32] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
}

async fn test_state() -> AppState {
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
    config.catalog.signing_key_b64 = Some(B64.encode(engine_seed()));

    let db = create_pool(&config.database)
        .await
        .expect("test DB connection failed");

    // Serialised with every other suite that migrates the same database.
    let mut conn = db.acquire().await.expect("acquire");
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&mut *conn)
        .await
        .expect("take migration lock");
    let migrated = sawabona_core::db::migrations::run_migrations(&db).await;
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&mut *conn)
        .await
        .expect("release migration lock");
    drop(conn);
    migrated.expect("migrations");

    let totp_manager = Arc::new(
        TotpManager::new(
            "JBSWY3DPEBLW64TMMQ======".to_string(),
            "sawabona".to_string(),
            "Sawabona".to_string(),
        )
        .expect("TOTP init"),
    );
    let tenant_service = Arc::new(TenantService::new(config.tenancy.default_tenant.clone()));
    let jwt_secret = Arc::new(config.jwt.secret.clone());
    let api_keys = Arc::new(config.api_keys.keys.clone());
    let admin_keys = Arc::new(config.api_keys.admin_keys.clone());

    AppState {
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
    }
}

/// A product + plan owned by `vendor`; returns (product_id, plan_id, slug).
async fn seed_product<S, B>(app: &S, vendor: &str) -> (String, String, String)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let slug = format!("integ-{suffix}");
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", vendor.to_string()))
        .set_json(json!({ "name": slug, "slug": slug, "version": "1.0",
                          "key_slug": format!("ig{}", &suffix[..6]) }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "create product: {}",
        resp.status()
    );
    let product_id = test::read_body_json::<Value, _>(resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", vendor.to_string()))
        .set_json(
            json!({ "name": "Pro", "product_id": product_id, "tier": "pro",
                          "price_monthly": 999, "max_devices": 3 }),
        )
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let plan_id = test::read_body_json::<Value, _>(resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();
    (product_id, plan_id, slug)
}

/// A licence for `holder` on that product; returns (license_id, plaintext key).
async fn seed_license<S, B>(
    app: &S,
    holder: &str,
    product: &(String, String, String),
) -> (String, String)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let (product_id, plan_id, slug) = product;
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", holder.to_string()))
        .set_json(
            json!({ "product_id": product_id, "plan_id": plan_id, "max_activations": 3,
                          "duration_days": 365, "product_slug": slug }),
        )
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "create license: {}",
        resp.status()
    );
    let lic: Value = test::read_body_json(resp).await;
    (
        lic["id"].as_str().unwrap().to_string(),
        lic["key"].as_str().unwrap().to_string(),
    )
}

#[actix_web::test]
async fn security_scope_regressions() {
    const ADMIN_A: &str = "review-tenant-admin";
    const READER_A: &str = "review-confined-reader";
    const LIVE_A: &str = "review-live-key";
    const TEST_A: &str = "review-test-key";
    const TENANT_A: &str = "review-vendor-a";
    // This suite rewrites the engine owner's Stripe configuration below, and
    // that row outlives it: on CI the e2e suites run next against an engine
    // started with the job's key. Sealed under a key of this suite's own, the
    // row could not be read by that engine, and every Stripe webhook answered
    // 503 — the account could not be resolved. Pin a key only when the
    // environment provides none.
    if std::env::var("SAWABONA_ENCRYPTION_KEY").is_err()
        && std::env::var("SAWABONA_ENCRYPTION_KEYS").is_err()
    {
        std::env::set_var("SAWABONA_ENCRYPTION_KEY", B64.encode([37u8; 32]));
    }
    let mut s = test_state().await;
    let mut c = Config::default();
    c.database.url = s.config.database.url.clone();
    c.api_keys.keys = [ADMIN_KEY, ADMIN_A, READER_A, TEST_A, LIVE_A]
        .map(str::to_string)
        .to_vec();
    c.api_keys.admin_keys = vec![ADMIN_KEY.into(), ADMIN_A.into()];
    c.api_keys.readonly_keys = vec![READER_A.into()];
    c.api_keys.test_keys = vec![TEST_A.into()];
    for key in [ADMIN_A, READER_A, TEST_A, LIVE_A] {
        c.api_keys.key_tenants.insert(key.into(), TENANT_A.into());
    }
    c.api_keys.product_keys = vec![format!("{READER_A}:review-unrelated-product")];
    c.catalog.signing_key_b64 = Some(B64.encode(engine_seed()));
    c.rate_limit.enabled = false;
    s.api_keys = Arc::new(c.api_keys.keys.clone());
    s.admin_keys = Arc::new(c.api_keys.admin_keys.clone());
    s.jwt_secret = Arc::new(c.jwt.secret.clone());
    s.config = Arc::new(c);
    let state = web::Data::new(s);
    let app = test::init_service(create_router(state.clone())).await;

    // Tenant-bound and act-as admin requests cannot administer platform resources.
    // Product-confined read keys and ordinary write keys cannot read them either.
    for (credential, act_as) in [
        (ADMIN_A, None),
        (READER_A, None),
        (LIVE_A, None),
        (ADMIN_KEY, Some(TENANT_A)),
    ] {
        for path in [
            "/api/v1/admin/read-tokens",
            "/api/v1/admin/payments/providers",
            "/api/v1/admin/payments/providers/stripe",
            "/api/v1/audit/unresolved",
            "/api/v1/audit/unresolved/summary",
            "/api/v1/admin/unresolved-payments",
            "/api/v1/admin/unattributed-licenses",
        ] {
            let mut req = test::TestRequest::get()
                .uri(path)
                .insert_header(("Authorization", format!("ApiKey {credential}")));
            if let Some(tenant) = act_as {
                req = req.insert_header(("X-Act-As-Tenant", tenant));
            }
            assert_eq!(
                test::call_service(&app, req.to_request()).await.status(),
                403,
                "{credential} must not read global resource {path}"
            );
        }
        // Read-only mutations are already refused by middleware (as service errors).
        if credential == READER_A {
            continue;
        }
        let mut req = test::TestRequest::put()
            .uri("/api/v1/admin/payments/providers/stripe")
            .insert_header(("Authorization", format!("ApiKey {credential}")))
            .set_json(json!({"enabled":false,"api_key":"sk_test_review_dummy_never_sent","webhook_secret":"whsec_review_dummy"}));
        if let Some(tenant) = act_as {
            req = req.insert_header(("X-Act-As-Tenant", tenant));
        }
        assert_eq!(
            test::call_service(&app, req.to_request()).await.status(),
            403
        );
        let mut req = test::TestRequest::post()
            .uri("/api/v1/admin/read-tokens")
            .insert_header(("Authorization", format!("ApiKey {credential}")))
            .set_json(json!({"name":"forbidden-reader"}));
        if let Some(tenant) = act_as {
            req = req.insert_header(("X-Act-As-Tenant", tenant));
        }
        assert_eq!(
            test::call_service(&app, req.to_request()).await.status(),
            403
        );
    }

    // An operator can still configure a disabled provider, without contacting it.
    let req = test::TestRequest::put().uri("/api/v1/admin/payments/providers/stripe")
        .insert_header(("Authorization",format!("ApiKey {ADMIN_KEY}")))
        .set_json(json!({"enabled":false,"api_key":"sk_test_review_dummy_never_sent","webhook_secret":"whsec_review_dummy"})).to_request();
    assert_eq!(test::call_service(&app, req).await.status(), 200);

    let req = test::TestRequest::post()
        .uri("/api/v1/admin/read-tokens")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .set_json(json!({"name":"root-catalog-reader"}))
        .to_request();
    let res = test::call_service(&app, req).await;
    assert_eq!(res.status(), 201);
    let token: Value = test::read_body_json(res).await;
    let token_id = token["id"].as_str().unwrap();
    for (credential, act_as) in [(ADMIN_A, None), (ADMIN_KEY, Some(TENANT_A))] {
        let mut req = test::TestRequest::delete()
            .uri(&format!("/api/v1/admin/read-tokens/{token_id}"))
            .insert_header(("Authorization", format!("ApiKey {credential}")));
        if let Some(tenant) = act_as {
            req = req.insert_header(("X-Act-As-Tenant", tenant));
        }
        assert_eq!(
            test::call_service(&app, req.to_request()).await.status(),
            403
        );
    }
    let revoked: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT revoked_at FROM read_tokens WHERE id=$1")
            .bind(uuid::Uuid::parse_str(token_id).unwrap())
            .fetch_one(state.db())
            .await
            .unwrap();
    assert!(revoked.is_none(), "refused calls must not revoke the token");
    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/admin/read-tokens/{token_id}"))
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status(), 204);

    use sawabona_core::db::repositories::license_repository::{record_audit, AuditEntry};
    record_audit(
        state.db(),
        AuditEntry {
            event: "unknown_key",
            tenant_id: "review-victim-b",
            ip_address: Some("192.0.2.123"),
            user_agent: Some("victim-client"),
            key_fingerprint: Some("0123456789abcdef"),
            ..Default::default()
        },
    )
    .await;
    for path in [
        "/api/v1/audit/unresolved",
        "/api/v1/audit/unresolved/summary",
    ] {
        let req = test::TestRequest::get()
            .uri(path)
            .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
            .to_request();
        let res = test::call_service(&app, req).await;
        assert_eq!(res.status(), 200);
        let body: Value = test::read_body_json(res).await;
        assert!(body.to_string().contains("0123456789abcdef"), "{body}");
    }

    let product = seed_product(&app, TENANT_A).await;
    let (license_id, key) = seed_license(&app, TENANT_A, &product).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {TEST_A}")))
        .set_json(json!({"product_id":product.0,"plan_id":product.1,
            "max_activations":3,"duration_days":365,"product_slug":product.2}))
        .to_request();
    let res = test::call_service(&app, req).await;
    assert_eq!(res.status(), 201);
    let test_license: Value = test::read_body_json(res).await;
    let test_id = test_license["id"].as_str().unwrap();

    for (credential, wrong_id, own_id) in [
        (TEST_A, license_id.as_str(), test_id),
        (LIVE_A, test_id, license_id.as_str()),
    ] {
        let req = test::TestRequest::get()
            .uri("/api/v1/licenses")
            .insert_header(("Authorization", format!("ApiKey {credential}")))
            .to_request();
        let res = test::call_service(&app, req).await;
        assert_eq!(res.status(), 200);
        let listing: Value = test::read_body_json(res).await;
        assert!(!listing.to_string().contains(wrong_id));
        assert!(listing.to_string().contains(own_id));
        let req = test::TestRequest::get()
            .uri(&format!("/api/v1/licenses/{own_id}"))
            .insert_header(("Authorization", format!("ApiKey {credential}")))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 200);
        for suffix in ["", "/devices"] {
            let req = test::TestRequest::get()
                .uri(&format!("/api/v1/licenses/{wrong_id}{suffix}"))
                .insert_header(("Authorization", format!("ApiKey {credential}")))
                .to_request();
            assert_eq!(
                test::call_service(&app, req).await.status(),
                403,
                "cross-environment GET {suffix}"
            );
        }
        for action in ["revoke", "rotate", "activate", "pending-key"] {
            let req = test::TestRequest::post()
                .uri(&format!("/api/v1/licenses/{wrong_id}/{action}"))
                .insert_header(("Authorization", format!("ApiKey {credential}")))
                .to_request();
            assert_eq!(
                test::call_service(&app, req).await.status(),
                403,
                "cross-environment {action}"
            );
        }
        for suffix in ["", "/devices"] {
            let req = test::TestRequest::get()
                .uri(&format!("/api/v1/issuer/licenses/{wrong_id}{suffix}"))
                .insert_header(("Authorization", format!("ApiKey {credential}")))
                .to_request();
            assert_eq!(test::call_service(&app, req).await.status(), 403);
        }
        let req = test::TestRequest::post()
            .uri(&format!("/api/v1/issuer/licenses/{wrong_id}/revoke"))
            .insert_header(("Authorization", format!("ApiKey {credential}")))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 403);
        let status: String = sqlx::query_scalar("SELECT status FROM licenses WHERE id=$1")
            .bind(uuid::Uuid::parse_str(wrong_id).unwrap())
            .fetch_one(state.db())
            .await
            .unwrap();
        assert_eq!(
            status.to_lowercase(),
            "active",
            "refused mutations must not alter the licence"
        );
    }
    let fingerprint = "aaaaaaaé";
    let req = test::TestRequest::post()
        .uri("/api/v1/geometric-proof/challenge")
        .set_json(json!({"license_key":key,"product_slug":product.2,"device_hash":fingerprint}))
        .to_request();
    let res = test::call_service(&app, req).await;
    let status = res.status();
    let challenge: Value = test::read_body_json(res).await;
    assert_eq!(status, 200, "{challenge}");
    let cid = challenge["challenge_id"].as_str().unwrap();
    let code_hash = sawabona_core::crypto::sha256_hex(b"geometric_proof_core");
    let secret = sawabona_core::crypto::derive_key(
        key.as_bytes(),
        format!("{fingerprint}:{code_hash}:{cid}").as_bytes(),
        32,
    )
    .unwrap();
    let target = sawabona_core::proof::derive_target_set(&secret, cid);
    let collection = sawabona_core::targets::resolve_collection(target).unwrap();
    let idx = sawabona_core::proof::derive_figure_index(&secret, cid, collection.count());
    let descriptor = sawabona_core::proof::figure_descriptor(collection.as_ref(), idx).unwrap();
    let proof_key = sawabona_core::proof::derive_proof_key(&secret, cid, &descriptor);
    let mut data = challenge["seed"].as_u64().unwrap().to_le_bytes().to_vec();
    data.extend_from_slice(cid.as_bytes());
    for op in challenge["ops"].as_array().unwrap() {
        data.extend_from_slice(&sawabona_core::crypto::hmac_sha256(
            &proof_key,
            serde_json::to_string(op).unwrap().as_bytes(),
        ));
    }
    let proof = B64.encode(sawabona_core::crypto::hmac_sha256(&proof_key, &data));
    let req = test::TestRequest::post().uri("/api/v1/licenses/validate")
        .set_json(json!({"license_key":key,"device_fingerprint":fingerprint,"proof":{"challenge_id":cid,"proof":proof}})).to_request();

    let res = test::call_service(&app, req).await;
    let status = res.status();
    let validation: Value = test::read_body_json(res).await;
    assert_eq!(
        status, 200,
        "Unicode fingerprint must validate: {validation}"
    );
    let name: String =
        sqlx::query_scalar("SELECT name FROM devices WHERE license_id=$1 AND fingerprint=$2")
            .bind(uuid::Uuid::parse_str(&license_id).unwrap())
            .bind(fingerprint)
            .fetch_one(state.db())
            .await
            .unwrap();
    assert_eq!(name, "Device-aaaaaaaé");

    let device_id: uuid::Uuid =
        sqlx::query_scalar("SELECT id FROM devices WHERE license_id=$1 AND fingerprint=$2")
            .bind(uuid::Uuid::parse_str(&license_id).unwrap())
            .bind(fingerprint)
            .fetch_one(state.db())
            .await
            .unwrap();
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/devices/{device_id}/deactivate"))
        .insert_header(("Authorization", format!("ApiKey {TEST_A}")))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status(), 403);
    let req = test::TestRequest::delete()
        .uri(&format!("/api/v1/devices/{device_id}"))
        .insert_header(("Authorization", format!("ApiKey {TEST_A}")))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status(), 403);
    let active: bool = sqlx::query_scalar("SELECT is_active FROM devices WHERE id=$1")
        .bind(device_id)
        .fetch_one(state.db())
        .await
        .unwrap();
    assert!(
        active,
        "refused device mutations must leave the live device active"
    );

    // Both matching environments can still revoke their own licence.
    for (credential, id) in [(TEST_A, test_id), (LIVE_A, license_id.as_str())] {
        let req = test::TestRequest::post()
            .uri(&format!("/api/v1/licenses/{id}/revoke"))
            .insert_header(("Authorization", format!("ApiKey {credential}")))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 200);
        let status: String = sqlx::query_scalar("SELECT status FROM licenses WHERE id=$1")
            .bind(uuid::Uuid::parse_str(id).unwrap())
            .fetch_one(state.db())
            .await
            .unwrap();
        assert_eq!(status.to_lowercase(), "revoked");
    }
}
