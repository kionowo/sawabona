//! Integration tests for the proof-backed PACKAGE ENTITLEMENT mint (Comment 1).
//!
//! Drives the real Actix app + Postgres end-to-end:
//!
//!   * the package-access metadata lookup exposes `require_gpv` so a worker /
//!     SaaS gateway can fail closed;
//!   * `POST /licenses/package-entitlement` REJECTS a mint without a completed
//!     challenge/proof;
//!   * with a valid challenge + proof it returns a short-lived, Ed25519-signed
//!     package entitlement whose claims verify against the pinned public key.

use actix_web::{test, web};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::json;
use serial_test::serial;
use std::sync::{Arc, Mutex};

use sawabona_api::routes::create_router;
use sawabona_api::services::TenantService;
use sawabona_api::state::AppState;
use sawabona_core::catalog::{
    public_key_b64_from_seed, verify_package_entitlement, SignedEntitlement,
    PACKAGE_ENTITLEMENT_DEFAULT_TTL_SECS,
};
use sawabona_core::challenge::{
    ChallengeConfig, ChallengeEngine, ChallengeParameters, InMemoryChallengeStorage,
    OperationConfig,
};
use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};

const ADMIN_KEY: &str = "pkg-admin-key";

fn test_seed() -> [u8; 32] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(5).wrapping_add(9))
}

async fn pkg_test_state() -> AppState {
    pkg_test_state_with(|_| {}).await
}

async fn pkg_test_state_with(extra: impl FnOnce(&mut Config)) -> AppState {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) =
        std::env::var("DATABASE_URL").or_else(|_| std::env::var("SAWABONA_DATABASE__URL"))
    {
        config.database.url = url;
    }
    config.api_keys.keys = vec![ADMIN_KEY.to_string()];
    config.api_keys.admin_keys = vec![ADMIN_KEY.to_string()];
    config.catalog.signing_key_b64 = Some(B64.encode(test_seed()));
    extra(&mut config);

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
    B64.encode(&final_proof)
}

/// Seed a product (with `require_gpv`) + plan + license; return
/// (product_slug, tenant, license_id, plaintext_key).
async fn seed_license<S, B>(app: &S, require_gpv: bool) -> (String, String, String, String)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant = format!("test-pkg-{suffix}");
    let slug = format!("pkg-{suffix}");

    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        // `key_slug` because the slug carries a uuid suffix and is therefore
        // longer than the 8 characters a licence-key code allows.
        .set_json(json!({ "name": slug, "slug": slug, "version": "1.0",
                          "key_slug": format!("pk{}", &suffix[..6]),
                          "require_gpv": require_gpv }))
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
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({ "name": "Pro", "product_id": product_id, "tier": "pro", "price_monthly": 999, "max_devices": 3 }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let plan_id = test::read_body_json::<serde_json::Value, _>(resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({ "product_id": product_id, "plan_id": plan_id, "max_activations": 3, "duration_days": 365, "product_slug": slug }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "create license: {}",
        resp.status()
    );
    let lic: serde_json::Value = test::read_body_json(resp).await;
    (
        slug,
        tenant,
        lic["id"].as_str().unwrap().to_string(),
        lic["key"].as_str().unwrap().to_string(),
    )
}

// ── the package lookup exposes require_gpv (MUST-HAVE — fail-closed signal) ──

#[actix_web::test]
#[serial]
async fn test_package_lookup_exposes_require_gpv() {
    let state = pkg_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    // GPV-gated product → require_gpv=true on the metadata lookup.
    let (_slug, _tenant, _id, key_gpv) = seed_license(&app, true).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/key/lookup")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .set_json(json!({ "license_key": key_gpv }))
        .to_request();
    let body: serde_json::Value = test::read_body_json(test::call_service(&app, req).await).await;
    assert_eq!(
        body["require_gpv"],
        json!(true),
        "GPV product lookup must expose require_gpv=true: {body}"
    );
    assert!(
        body.get("product_slug").is_some(),
        "lookup must populate product_slug for the worker"
    );

    // Open product → require_gpv=false.
    let (_slug, _tenant, _id, key_open) = seed_license(&app, false).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/key/lookup")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .set_json(json!({ "license_key": key_open }))
        .to_request();
    let body: serde_json::Value = test::read_body_json(test::call_service(&app, req).await).await;
    assert_eq!(
        body["require_gpv"],
        json!(false),
        "open product lookup must expose require_gpv=false: {body}"
    );
}

// ── minting WITHOUT a completed proof is rejected ────────────────────────────

#[actix_web::test]
#[serial]
async fn test_mint_package_entitlement_without_proof_rejected() {
    let state = pkg_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let (_slug, _tenant, _id, key) = seed_license(&app, false).await;

    // No challenge was ever issued → the challenge is "not found", 400, no token.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/package-entitlement")
        .set_json(json!({
            "license_key": key,
            "proof": { "challenge_id": "never-issued", "proof": "AAAA" },
            "package": "some-pkg"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        400,
        "minting without a valid challenge/proof must be rejected"
    );
}

// ── valid proof → short-lived signed entitlement whose claims verify ─────────

#[actix_web::test]
#[serial]
async fn test_mint_package_entitlement_with_valid_proof() {
    let state = pkg_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let (slug, tenant, license_id, key) = seed_license(&app, false).await;

    let device = "pkg-worker-device-1111";

    // 1. Fresh challenge for this license/device.
    let req = test::TestRequest::post()
        .uri("/api/v1/geometric-proof/challenge")
        .set_json(json!({ "license_key": key, "product_slug": slug, "device_hash": device }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "challenge: {}", resp.status());
    let ch: serde_json::Value = test::read_body_json(resp).await;
    let cid = ch["challenge_id"].as_str().unwrap().to_string();
    let seed = ch["seed"].as_u64().unwrap();
    let ops: Vec<serde_json::Value> = ch["ops"].as_array().unwrap().clone();
    let proof = compute_valid_proof(&key, device, &cid, seed, &ops);

    // 2. Mint a package entitlement scoped to a package.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/package-entitlement")
        .set_json(json!({
            "license_key": key,
            "proof": { "challenge_id": cid, "proof": proof },
            "device_fingerprint": device,
            "package": "acme-widget"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "mint with valid proof must succeed: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;

    // 3. The signed envelope's claims verify against the pinned public key.
    let env: SignedEntitlement = serde_json::from_value(body["package_entitlement"].clone())
        .expect("response must carry a signed package_entitlement envelope");
    let pubkey = B64.decode(public_key_b64_from_seed(&test_seed())).unwrap();
    let claims = verify_package_entitlement(&env, &pubkey)
        .expect("package entitlement must verify against the pinned key");

    // Claims carry the license fingerprint + scope, and are short-lived.
    assert_eq!(
        claims.license_id, license_id,
        "entitlement must bind the license id"
    );
    assert_eq!(
        claims.tenant_id, tenant,
        "entitlement must carry the tenant scope"
    );
    assert_eq!(
        claims.product_slug, slug,
        "entitlement must carry the product slug"
    );
    assert_eq!(
        claims.package_scope.as_deref(),
        Some("acme-widget"),
        "entitlement must carry the package scope"
    );
    assert_eq!(
        claims.challenge_nonce.as_deref(),
        Some(cid.as_str()),
        "entitlement must bind the proof challenge"
    );
    assert_eq!(
        claims.exp - claims.iat,
        PACKAGE_ENTITLEMENT_DEFAULT_TTL_SECS,
        "entitlement must be short-lived (600s)"
    );
    assert!(
        claims
            .check_temporal(chrono::Utc::now().timestamp())
            .is_ok(),
        "freshly minted entitlement must be temporally valid"
    );

    // Cross-check the license fingerprint matches the row's key hash.
    let (key_hash,): (String,) =
        sqlx::query_as("SELECT key_hash FROM licenses WHERE id = $1::uuid")
            .bind(&license_id)
            .fetch_one(state.db())
            .await
            .unwrap();
    assert_eq!(
        claims.license_key_hash, key_hash,
        "entitlement fingerprint must equal the license key hash"
    );

    // 4. Replaying the SAME (already-consumed) challenge must now fail.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/package-entitlement")
        .set_json(json!({
            "license_key": key,
            "proof": { "challenge_id": cid, "proof": proof },
            "device_fingerprint": device,
            "package": "acme-widget"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        400,
        "a consumed single-use challenge must not mint a second entitlement"
    );
}

// ── a key confined to another product learns nothing of the licence ─────────

const OTHER_PRODUCT_KEY: &str = "product-key-confined-to-another-product";
const OWN_PRODUCT_KEY: &str = "product-key-confined-to-the-licence-product";
const TEST_ENV_KEY: &str = "admin-key-of-the-test-environment";

/// One product's gateway looked up another product's licence with its key
/// confined to its own, got 403 "confined to another product", read it as its own
/// credential rejected, and answered 503 "temporarily unavailable". The
/// confined key is told what an unknown key is told — nothing of the licence,
/// its existence included.
#[actix_web::test]
#[serial]
async fn a_lookup_by_a_key_of_another_product_reads_as_an_unknown_key() {
    let admin = test::init_service(create_router(web::Data::new(pkg_test_state().await))).await;
    let (slug, _tenant, _id, key) = seed_license(&admin, false).await;

    let state = pkg_test_state_with(|cfg| {
        cfg.api_keys
            .product_keys
            .push(format!("{OTHER_PRODUCT_KEY}:some-other-product"));
        cfg.api_keys
            .product_keys
            .push(format!("{OWN_PRODUCT_KEY}:{slug}"));
        cfg.api_keys.keys.push(TEST_ENV_KEY.to_string());
        cfg.api_keys.admin_keys.push(TEST_ENV_KEY.to_string());
        cfg.api_keys.test_keys.push(TEST_ENV_KEY.to_string());
        cfg.api_keys.normalize();
    })
    .await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let lookup = |api_key: &str| {
        test::TestRequest::post()
            .uri("/api/v1/licenses/key/lookup")
            .insert_header(("Authorization", format!("ApiKey {api_key}")))
            .set_json(json!({ "license_key": key }))
            .to_request()
    };

    let resp = test::call_service(&app, lookup(OTHER_PRODUCT_KEY)).await;
    let status = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["reason"], json!("license_not_found"), "{body}");

    // A key of the test environment, on a live licence: the same answer.
    let resp = test::call_service(&app, lookup(TEST_ENV_KEY)).await;
    let status = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["reason"], json!("license_not_found"), "{body}");

    let resp = test::call_service(&app, lookup(OWN_PRODUCT_KEY)).await;
    assert_eq!(
        resp.status(),
        200,
        "the licence's own product still sees it"
    );
}
