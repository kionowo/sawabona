//! Contract test for hosted (SaaS) plans/licenses (Comment 2).
//!
//! The sawabona-saas provisioning path sends `features` + an explicit
//! `device_capped=false` (hosted) seat model. This test drives the real
//! Actix app end-to-end (real Postgres) and asserts the CORE honours it:
//!
//!   1. A plan created with `features` + `device_capped=false` persists both.
//!   2. A license issued for that plan INHERITS the hosted (uncapped) seat
//!      model — it is NOT silently forced to single-device.
//!   3. The plan `features` flow into the Ed25519-SIGNED entitlement claims
//!      returned by `/licenses/validate` (verifiable against the public key).
//!   4. Repeated hosted validations do NOT consume a device activation — the
//!      device count and `current_activations` stay flat at zero.
//!   5. The top-level `features` — the list every SDK's `has_feature` reads —
//!      is the plan's feature list in all three places an SDK can read it: the
//!      response body, the JWT and the signed entitlement. The plan's tier
//!      (`cloud_pro`) is deliberately unlike its features, so a `features`
//!      that carried the tier instead (as it once did) fails here.

use actix_web::{test, web};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::json;
use serial_test::serial;
use std::sync::{Arc, Mutex};

use sawabona_api::routes::create_router;
use sawabona_api::services::TenantService;
use sawabona_api::state::AppState;
use sawabona_core::catalog::{public_key_b64_from_seed, verify_entitlement, SignedEntitlement};
use sawabona_core::challenge::{
    ChallengeConfig, ChallengeEngine, ChallengeParameters, InMemoryChallengeStorage,
    OperationConfig,
};
use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};

const ADMIN_KEY: &str = "hosted-admin-key";

/// Deterministic 32-byte Ed25519 seed so the test can pin the matching
/// public key and verify the signed entitlement it gets back.
fn test_seed() -> [u8; 32] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
}

async fn hosted_test_state() -> AppState {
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
    // Configure the catalog signing key so `/validate` co-signs the entitlement
    // with Ed25519 (the whole point of assertion #3).
    config.catalog.signing_key_b64 = Some(B64.encode(test_seed()));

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
    B64.encode(&final_proof)
}

#[actix_web::test]
#[serial]
async fn test_hosted_plan_features_signed_and_no_device_activation() {
    let suffix = uuid::Uuid::new_v4().simple().to_string();
    let tenant = format!("test-hosted-{suffix}");
    let slug = format!("hosted-{suffix}");

    let state = hosted_test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    // 1. Product (no GPV, keep the flow simple).
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        // `key_slug` because the slug carries a uuid suffix and is therefore
        // longer than the 8 characters a licence-key code allows.
        .set_json(json!({ "name": slug, "slug": slug, "version": "1.0",
                          "key_slug": format!("hp{}", &suffix[..6]),
                          "require_gpv": false }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "create product: {}",
        resp.status()
    );
    let product_id = test::read_body_json::<serde_json::Value, _>(resp).await["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. HOSTED plan: explicit feature list + device_capped=false.
    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({
            "name": "Cloud Pro",
            "product_id": product_id,
            "tier": "cloud_pro",
            "price_monthly": 4999,
            "max_devices": 3,
            "features": ["export", "sso"],
            "device_capped": false
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let plan_body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = plan_body["id"].as_str().unwrap().to_string();
    // The plan persisted both new fields.
    assert_eq!(
        plan_body["device_capped"],
        json!(false),
        "plan must persist device_capped=false: {plan_body}"
    );
    assert_eq!(
        plan_body["features"],
        json!(["export", "sso"]),
        "plan must persist features verbatim: {plan_body}"
    );

    // 3. License issued WITHOUT an explicit seat model → inherits the plan's
    //    hosted (uncapped) model instead of being forced single-device.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({
            "product_id": product_id,
            "plan_id": plan_id,
            "max_activations": 3,
            "duration_days": 365,
            "product_slug": slug
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "create license: {}",
        resp.status()
    );
    let lic: serde_json::Value = test::read_body_json(resp).await;
    let license_id = lic["id"].as_str().unwrap().to_string();
    let plaintext = lic["key"].as_str().unwrap().to_string();
    assert_eq!(
        lic["device_capped"],
        json!(false),
        "hosted license must inherit device_capped=false, got {lic}"
    );

    let device = "hosted-gateway-fingerprint-AAAA";
    let pubkey = B64.decode(public_key_b64_from_seed(&test_seed())).unwrap();

    // 4. Validate TWICE (fresh challenge each time). Each validation binds a
    //    device-A challenge; a hosted license must NOT register/activate it.
    for round in 0..2 {
        let req = test::TestRequest::post()
            .uri("/api/v1/geometric-proof/challenge")
            .set_json(
                json!({ "license_key": plaintext, "product_slug": slug, "device_hash": device }),
            )
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert!(
            resp.status().is_success(),
            "challenge (round {round}): {}",
            resp.status()
        );
        let ch: serde_json::Value = test::read_body_json(resp).await;
        let cid = ch["challenge_id"].as_str().unwrap().to_string();
        let seed = ch["seed"].as_u64().unwrap();
        let ops: Vec<serde_json::Value> = ch["ops"].as_array().unwrap().clone();
        let proof = compute_valid_proof(&plaintext, device, &cid, seed, &ops);

        let req = test::TestRequest::post()
            .uri("/api/v1/licenses/validate")
            .set_json(json!({
                "license_key": plaintext,
                "proof": { "challenge_id": cid, "proof": proof },
                "device_fingerprint": device,
            }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert!(
            resp.status().is_success(),
            "validate (round {round}): {}",
            resp.status()
        );
        let vr: serde_json::Value = test::read_body_json(resp).await;

        // The plan features must be present in the Ed25519-signed entitlement
        // (verify the signature against the pinned public key, then read the
        // canonical `entitlements.features`).
        let env: SignedEntitlement = serde_json::from_value(vr["signed_entitlement"].clone())
            .expect("validate must return a signed entitlement when a signing key is configured");
        let claims = verify_entitlement(&env, &pubkey)
            .expect("signed entitlement must verify against the pinned key");
        let granted = vec!["export".to_string(), "sso".to_string()];
        let feats = claims
            .entitlements
            .clone()
            .expect("entitlements present")
            .features;
        assert_eq!(
            feats, granted,
            "signed entitlement must carry the plan features"
        );

        // 5. What the SDKs read. Each prefers the signed entitlement's
        //    top-level `features`, falls back to the JWT's, and none of them
        //    reads `entitlements`. All three must name the plan's features and
        //    agree; the tier travels on its own field and nowhere else.
        assert_eq!(
            claims.features, granted,
            "signed entitlement top-level features (round {round})"
        );
        assert_eq!(claims.tier.as_deref(), Some("cloud_pro"));
        let jwt = sawabona_core::services::LicenseService::new(state.db().clone())
            .with_jwt_secret(state.jwt_secret().to_string())
            .verify_token(vr["token"].as_str().expect("token"))
            .expect("the JWT verifies under the engine's secret");
        assert_eq!(jwt.features, granted, "JWT features (round {round})");
        assert_eq!(jwt.tier.as_deref(), Some("cloud_pro"));
        assert_eq!(
            vr["features"],
            json!(["export", "sso"]),
            "response body features (round {round})"
        );
        assert_eq!(vr["tier"], json!("cloud_pro"));
        assert_eq!(vr["entitlements"]["features"], vr["features"]);
    }

    // Repeated hosted validations consumed NO device activation.
    let (dev_count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM devices WHERE license_id = $1::uuid")
            .bind(&license_id)
            .fetch_one(state.db())
            .await
            .unwrap();
    assert_eq!(
        dev_count, 0,
        "hosted (device_capped=false) validations must not create device rows"
    );

    let (activations, capped): (i32, bool) = sqlx::query_as(
        "SELECT current_activations, device_capped FROM licenses WHERE id = $1::uuid",
    )
    .bind(&license_id)
    .fetch_one(state.db())
    .await
    .unwrap();
    assert_eq!(
        activations, 0,
        "hosted validations must not increment current_activations"
    );
    assert!(!capped, "license row must persist device_capped=false");
}
