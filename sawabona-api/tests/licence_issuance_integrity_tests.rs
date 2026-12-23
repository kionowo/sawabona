//! Two things a signed answer must get right, driven through the real HTTP app
//! and Postgres.
//!
//! * **An offline token is never issued for a licence that is not active**,
//!   and never outlives the licence. It is the one artefact the engine cannot
//!   withdraw, so the status is checked on the row locked against revocation,
//!   and the token's `expires_at` is capped at the licence's own.
//! * **A vendor's entitlement is signed under the vendor's key.** On an ISV
//!   sale the licence belongs to the buyer, but the SDK checking the envelope
//!   ships in the vendor's product and pins the vendor's public key.
//!
//! Needs a disposable database (`DATABASE_URL` / `SAWABONA_DATABASE__URL`
//! naming one with "test" in it) and, for the signing-key test, a 32-byte
//! base64 `SAWABONA_ENCRYPTION_KEY` (one is pinned here when unset).

mod common;

use actix_web::{test, web};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};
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

const ADMIN_KEY: &str = "issuance-integrity-admin-key";
const MIGRATION_LOCK: i64 = 0x5A_11_10_C0;

/// The engine's own catalog key.
fn engine_seed() -> [u8; 32] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(1))
}
fn vendor_seed() -> [u8; 32] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(13).wrapping_add(2))
}
fn buyer_seed() -> [u8; 32] {
    std::array::from_fn(|i| (i as u8).wrapping_mul(17).wrapping_add(3))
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

fn offline_token_request(license_id: &str, tenant: &str, ttl_days: i64) -> actix_http::Request {
    test::TestRequest::post()
        .uri(&format!(
            "/api/v1/licenses/{license_id}/offline-token?ttl_days={ttl_days}"
        ))
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", tenant.to_string()))
        .to_request()
}

async fn offline_token_audit_rows(state: &AppState, license_id: &str) -> i64 {
    sqlx::query_scalar(
        "SELECT COUNT(*) FROM license_audit_log \
         WHERE license_id = $1::uuid AND event = 'offline_token'",
    )
    .bind(license_id)
    .fetch_one(state.db())
    .await
    .unwrap()
}

fn token_payload(envelope: &Value) -> Value {
    let bytes = B64
        .decode(envelope["payload_b64"].as_str().expect("payload_b64"))
        .expect("payload base64");
    serde_json::from_slice(&bytes).expect("payload json")
}

// ── offline tokens: inactive licences are refused, with the code /validate uses ──

#[actix_web::test]
#[serial]
async fn offline_token_is_refused_for_every_inactive_licence() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let product = seed_product(&app, &tenant).await;

    // (status written to the row, expires_at shift in days, expected reason)
    let cases: &[(&str, i64, &str)] = &[
        ("revoked", 30, "license_revoked"),
        ("suspended", 30, "license_suspended"),
        ("pending_activation", 30, "license_pending_activation"),
        ("expired", -1, "license_expired"),
        // Still marked active, but its period ended: expired to the holder.
        ("active", -1, "license_expired"),
    ];

    for (status, shift_days, reason) in cases {
        let (license_id, _key) = seed_license(&app, &tenant, &product).await;
        sqlx::query(
            "UPDATE licenses SET status = $2, expires_at = NOW() + make_interval(days => $3) \
             WHERE id = $1::uuid",
        )
        .bind(&license_id)
        .bind(*status)
        .bind(*shift_days as i32)
        .execute(state.db())
        .await
        .unwrap();

        let resp = test::call_service(&app, offline_token_request(&license_id, &tenant, 90)).await;
        assert_eq!(
            resp.status().as_u16(),
            400,
            "a {status} licence (expires in {shift_days}d) must not get an offline token"
        );
        let body: Value = test::read_body_json(resp).await;
        assert_eq!(
            body["reason"],
            json!(reason),
            "a {status} licence must be refused as {reason}: {body}"
        );
        assert!(
            body.get("payload_b64").is_none(),
            "a refusal carries no token: {body}"
        );
        assert_eq!(
            offline_token_audit_rows(&state, &license_id).await,
            0,
            "a refused request is not an issuance and must leave no offline_token row"
        );
    }
}

// ── offline tokens: never outlive the licence ───────────────────────────────

// ── the challenge: the first request of a validation refuses with the same codes ──

#[actix_web::test]
#[serial]
async fn a_challenge_is_refused_for_every_inactive_licence_with_the_code_validate_uses() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let product = seed_product(&app, &tenant).await;
    let slug = product.2.clone();

    let challenge = |key: &str| {
        test::TestRequest::post()
            .uri("/api/v1/geometric-proof/challenge")
            .set_json(json!({
                "license_key": key, "product_slug": slug, "device_hash": "dev-1",
            }))
            .to_request()
    };

    // The SDK resolves its key here, before any proof: this is the refusal
    // it sees for a licence that is not usable, and it answered "License is
    // not active (status: Revoked)" with no `reason` — the one refusal on the
    // path a client could not branch on.
    let cases: &[(&str, i64, &str)] = &[
        ("revoked", 30, "license_revoked"),
        ("suspended", 30, "license_suspended"),
        ("pending_activation", 30, "license_pending_activation"),
        ("expired", -1, "license_expired"),
        // Still marked active, but its period ended: expired to the holder,
        // and refused at this step instead of one request later.
        ("active", -1, "license_expired"),
    ];
    for (status, shift_days, reason) in cases {
        let (license_id, key) = seed_license(&app, &tenant, &product).await;
        sqlx::query(
            "UPDATE licenses SET status = $2, expires_at = NOW() + make_interval(days => $3) \
             WHERE id = $1::uuid",
        )
        .bind(&license_id)
        .bind(*status)
        .bind(*shift_days as i32)
        .execute(state.db())
        .await
        .unwrap();

        let resp = test::call_service(&app, challenge(&key)).await;
        assert_eq!(
            resp.status().as_u16(),
            400,
            "a {status} licence gets no challenge"
        );
        let body: Value = test::read_body_json(resp).await;
        assert_eq!(body["reason"], json!(reason), "a {status} licence: {body}");
        assert!(
            body.get("challenge_id").is_none(),
            "a refusal carries no challenge: {body}"
        );
    }

    // A key that resolves to nothing: 404, and the code says so.
    let resp = test::call_service(&app, challenge("SAW-no-such-key")).await;
    assert_eq!(resp.status().as_u16(), 404);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["reason"], json!("license_not_found"), "{body}");

    // And a usable one still gets its challenge.
    let (_, key) = seed_license(&app, &tenant, &product).await;
    let resp = test::call_service(&app, challenge(&key)).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "an active licence gets a challenge"
    );
}

#[actix_web::test]
#[serial]
async fn offline_token_expiry_is_capped_at_the_licence_expiry() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let product = seed_product(&app, &tenant).await;
    let (license_id, _key) = seed_license(&app, &tenant, &product).await;

    // Two days left; ninety asked for.
    let licence_expiry: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
        "UPDATE licenses SET expires_at = date_trunc('second', NOW() + INTERVAL '2 days') \
         WHERE id = $1::uuid RETURNING expires_at",
    )
    .bind(&license_id)
    .fetch_one(state.db())
    .await
    .unwrap();

    let resp = test::call_service(&app, offline_token_request(&license_id, &tenant, 90)).await;
    assert!(
        resp.status().is_success(),
        "near-expiry issuance: {}",
        resp.status()
    );
    let envelope: Value = test::read_body_json(resp).await;
    // No key registered for this product's owner: the engine's key signs.
    let signed = B64
        .decode(envelope["payload_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        envelope["signature"].as_str().unwrap(),
        sawabona_core::catalog::sign_payload_bytes(&signed, &engine_seed()).1,
        "with no vendor key, the engine's key signs the token"
    );
    let payload = token_payload(&envelope);
    assert_eq!(
        payload["expires_at"],
        json!(licence_expiry.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
        "the token must end when the licence ends, not 90 days out: {payload}"
    );
    assert!(
        payload.get("scope").is_none(),
        "a licence covering the whole product carries no scope: {payload}"
    );
    assert_eq!(
        offline_token_audit_rows(&state, &license_id).await,
        1,
        "a successful issuance is recorded once"
    );

    // A window shorter than what remains is kept as asked.
    sqlx::query("UPDATE licenses SET expires_at = NOW() + INTERVAL '365 days' WHERE id = $1::uuid")
        .bind(&license_id)
        .execute(state.db())
        .await
        .unwrap();
    let resp = test::call_service(&app, offline_token_request(&license_id, &tenant, 7)).await;
    assert!(
        resp.status().is_success(),
        "short window: {}",
        resp.status()
    );
    let payload = token_payload(&test::read_body_json(resp).await);
    let issued =
        chrono::DateTime::parse_from_rfc3339(payload["issued_at"].as_str().unwrap()).unwrap();
    let expires =
        chrono::DateTime::parse_from_rfc3339(payload["expires_at"].as_str().unwrap()).unwrap();
    assert_eq!(expires - issued, chrono::Duration::days(7), "{payload}");
}

// ── offline tokens: a revocation racing the issuance wins ───────────────────

#[actix_web::test]
#[serial]
async fn offline_token_is_refused_when_a_revocation_commits_while_it_waits() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let product = seed_product(&app, &tenant).await;
    let (license_id, _key) = seed_license(&app, &tenant, &product).await;

    // A revocation in flight: it holds the row lock, exactly as
    // `catalog::revoke_license` does, and has not committed yet. The request
    // reads the licence as active before the lock, then has to wait for it.
    let mut revoke = state.db().begin().await.unwrap();
    sqlx::query("SELECT id FROM licenses WHERE id = $1::uuid FOR UPDATE")
        .bind(&license_id)
        .execute(&mut *revoke)
        .await
        .unwrap();

    let request = test::call_service(&app, offline_token_request(&license_id, &tenant, 90));
    let revocation = async {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        sqlx::query(
            "UPDATE licenses SET status = 'revoked', updated_at = NOW() WHERE id = $1::uuid",
        )
        .bind(&license_id)
        .execute(&mut *revoke)
        .await
        .unwrap();
        revoke.commit().await.unwrap();
    };
    let (resp, ()) = tokio::join!(request, revocation);

    assert_eq!(
        resp.status().as_u16(),
        400,
        "a token signed after the revocation committed would outlive it"
    );
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["reason"], json!("license_revoked"), "{body}");
    assert_eq!(offline_token_audit_rows(&state, &license_id).await, 0);
}

// ── validation: the vendor's key signs, the buyer's tenant is in the claims ──

fn compute_valid_proof(
    license_key: &str,
    device_hash: &str,
    challenge_id: &str,
    seed: u64,
    ops: &[Value],
) -> String {
    let code_hash = sawabona_core::crypto::sha256_hex(b"geometric_proof_core");
    let info = format!("{}:{}:{}", device_hash, code_hash, challenge_id);
    let bootstrap =
        sawabona_core::crypto::derive_key(license_key.as_bytes(), info.as_bytes(), 32).unwrap();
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
        proof_data.extend_from_slice(&sawabona_core::crypto::hmac_sha256(
            &proof_key,
            op_json.as_bytes(),
        ));
    }
    B64.encode(sawabona_core::crypto::hmac_sha256(&proof_key, &proof_data))
}

async fn register_signing_key<S, B>(app: &S, tenant: &str, kid: &str, seed: [u8; 32])
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/admin/signing-key/tenants/{tenant}"))
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .set_json(json!({ "kid": kid, "secret_seed_b64": B64.encode(seed) }))
        .to_request();
    let resp = test::call_service(app, req).await;
    assert!(
        resp.status().is_success(),
        "register signing key for {tenant}: {}",
        resp.status()
    );
}

#[actix_web::test]
#[serial]
async fn managed_signing_key_is_private_and_create_only() {
    if std::env::var("SAWABONA_ENCRYPTION_KEY").is_err()
        && std::env::var("SAWABONA_ENCRYPTION_KEYS").is_err()
    {
        std::env::set_var("SAWABONA_ENCRYPTION_KEY", B64.encode([42u8; 32]));
    }
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("managed-{}", uuid::Uuid::new_v4().simple());
    let path = format!("/api/v1/admin/signing-key/tenants/{tenant}/managed");
    let request = |kid: &str, replace: bool| {
        test::TestRequest::put()
            .uri(&path)
            .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
            .set_json(json!({"kid": kid, "replace": replace}))
            .to_request()
    };
    let response = test::call_service(&app, request("one", false)).await;
    assert!(response.status().is_success());
    let body: Value = test::read_body_json(response).await;
    assert_eq!(body["kid"], "one");
    assert!(body.get("secret_seed_b64").is_none());
    let stored = sawabona_core::db::repositories::get_tenant_signing_key(state.db(), &tenant)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.public_key_b64, body["public_key_b64"]);
    let conflict = test::call_service(&app, request("two", false)).await;
    assert_eq!(conflict.status(), actix_web::http::StatusCode::CONFLICT);
    let after = sawabona_core::db::repositories::get_tenant_signing_key(state.db(), &tenant)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.public_key_b64, after.public_key_b64);
    let replacement = test::call_service(&app, request("two", true)).await;
    assert!(replacement.status().is_success());
    let body: Value = test::read_body_json(replacement).await;
    assert_eq!(body["kid"], "two");
    assert!(body.get("secret_seed_b64").is_none());
}

#[actix_web::test]
#[serial]
async fn a_vendor_issued_licence_validates_under_the_vendor_key() {
    // The keys are sealed at rest; the route needs a keyring to seal them.
    if std::env::var("SAWABONA_ENCRYPTION_KEY").is_err()
        && std::env::var("SAWABONA_ENCRYPTION_KEYS").is_err()
    {
        let raw: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(5));
        std::env::set_var("SAWABONA_ENCRYPTION_KEY", B64.encode(raw));
    }

    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let vendor = format!("vendor-{suffix}");
    let buyer = format!("buyer-{suffix}");

    // The vendor owns the product; the licence belongs to the buyer, as an
    // ISV checkout writes it. Each has registered a key of its own.
    let product = seed_product(&app, &vendor).await;
    let (license_id, key) = seed_license(&app, &buyer, &product).await;
    register_signing_key(&app, &vendor, "vendor-kid", vendor_seed()).await;
    register_signing_key(&app, &buyer, "buyer-kid", buyer_seed()).await;

    let device = "integ-device-0001";
    let req = test::TestRequest::post()
        .uri("/api/v1/geometric-proof/challenge")
        .set_json(json!({ "license_key": key, "product_slug": product.2, "device_hash": device }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "challenge: {}", resp.status());
    let ch: Value = test::read_body_json(resp).await;
    let cid = ch["challenge_id"].as_str().unwrap().to_string();
    let proof = compute_valid_proof(
        &key,
        device,
        &cid,
        ch["seed"].as_u64().unwrap(),
        ch["ops"].as_array().unwrap(),
    );

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/validate")
        .set_json(json!({
            "license_key": key,
            "proof": { "challenge_id": cid, "proof": proof },
            "device_fingerprint": device,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "validate: {}", resp.status());
    let body: Value = test::read_body_json(resp).await;
    let envelope: SignedEntitlement = serde_json::from_value(body["signed_entitlement"].clone())
        .expect("the validation must carry a signed entitlement");

    let public = |seed: [u8; 32]| B64.decode(public_key_b64_from_seed(&seed)).unwrap();

    let claims = verify_entitlement(&envelope, &public(vendor_seed()))
        .expect("the vendor's public key must verify the vendor's entitlement");
    assert_eq!(
        claims.kid, "vendor-kid",
        "the envelope names the vendor's key"
    );
    assert_eq!(
        claims.tenant_id, buyer,
        "the claims still say whom the entitlement is for: the buyer"
    );
    assert_eq!(claims.license_id, license_id);
    assert_eq!(claims.product_slug, product.2);

    assert!(
        verify_entitlement(&envelope, &public(buyer_seed())).is_err(),
        "the buyer's key must not verify it: the buyer does not sign the vendor's product"
    );
    assert!(
        verify_entitlement(&envelope, &public(engine_seed())).is_err(),
        "the engine's key must not verify it: the vendor registered its own"
    );
}

// ── offline tokens: signed with the key the vendor's software pins ──

#[actix_web::test]
#[serial]
async fn a_vendor_issued_offline_token_is_signed_with_the_vendor_key() {
    // The keys are sealed at rest; the route needs a keyring to seal them.
    if std::env::var("SAWABONA_ENCRYPTION_KEY").is_err()
        && std::env::var("SAWABONA_ENCRYPTION_KEYS").is_err()
    {
        let raw: [u8; 32] = std::array::from_fn(|i| (i as u8).wrapping_mul(29).wrapping_add(5));
        std::env::set_var("SAWABONA_ENCRYPTION_KEY", B64.encode(raw));
    }

    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let vendor = format!("vendor-{suffix}");
    let buyer = format!("buyer-{suffix}");

    let product = seed_product(&app, &vendor).await;
    let (license_id, _key) = seed_license(&app, &buyer, &product).await;
    register_signing_key(&app, &vendor, "vendor-kid", vendor_seed()).await;
    register_signing_key(&app, &buyer, "buyer-kid", buyer_seed()).await;

    let resp = test::call_service(&app, offline_token_request(&license_id, &buyer, 30)).await;
    assert!(
        resp.status().is_success(),
        "offline token: {}",
        resp.status()
    );
    let envelope: Value = test::read_body_json(resp).await;

    // Ed25519 is deterministic: the signature identifies the key that made it.
    let payload = B64
        .decode(envelope["payload_b64"].as_str().expect("payload_b64"))
        .expect("payload base64");
    let signed_by = |seed: [u8; 32]| sawabona_core::catalog::sign_payload_bytes(&payload, &seed).1;
    let signature = envelope["signature"].as_str().expect("signature");

    assert_eq!(
        signature,
        signed_by(vendor_seed()),
        "the vendor's key must sign the token their software checks offline"
    );
    assert_ne!(signature, signed_by(engine_seed()), "not the engine's key");
    assert_ne!(signature, signed_by(buyer_seed()), "not the buyer's key");
    assert_eq!(
        envelope["kid"], "vendor-kid",
        "the envelope names the vendor's key"
    );
    assert_eq!(
        token_payload(&envelope)["tenant_id"],
        buyer.as_str(),
        "the token is still for the buyer"
    );
}

// ── a licence's scope: kept as issued, carried by copies, signed offline ────

#[actix_web::test]
#[serial]
async fn a_scope_is_kept_carried_by_a_reissue_and_signed_into_the_offline_token() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let (product_id, plan_id, slug) = seed_product(&app, &tenant).await;
    let create = |scope: Value| {
        test::TestRequest::post()
            .uri("/api/v1/licenses")
            .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
            .insert_header(("X-Tenant-Id", tenant.clone()))
            .set_json(json!({ "product_id": product_id, "plan_id": plan_id,
                              "max_activations": 3, "duration_days": 365,
                              "product_slug": slug, "scope": scope }))
            .to_request()
    };

    // A word the vendor's software could not use is refused, and nothing is written.
    for bad in [
        json!(["Healthcare"]),
        json!(["two words"]),
        json!([""]),
        json!(["-x"]),
    ] {
        let resp = test::call_service(&app, create(bad.clone())).await;
        assert_eq!(resp.status(), 400, "scope {bad} must be refused");
    }

    // Stored sorted and without repeats.
    let resp =
        test::call_service(&app, create(json!(["healthcare", "finance", "healthcare"]))).await;
    assert_eq!(resp.status(), 201, "create with a scope");
    let lic: Value = test::read_body_json(resp).await;
    assert_eq!(lic["scope"], json!(["finance", "healthcare"]), "{lic}");
    let license_id = lic["id"].as_str().unwrap().to_string();

    let resp = test::call_service(&app, offline_token_request(&license_id, &tenant, 30)).await;
    assert!(
        resp.status().is_success(),
        "offline token: {}",
        resp.status()
    );
    let payload = token_payload(&test::read_body_json(resp).await);
    assert_eq!(
        payload["scope"],
        json!(["finance", "healthcare"]),
        "{payload}"
    );

    // A reissue is the same licence's terms: the scope comes with it.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{license_id}/reissue"))
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({ "pending": false }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 201, "reissue");
    let copy: Value = test::read_body_json(resp).await;
    assert_eq!(copy["scope"], json!(["finance", "healthcare"]), "{copy}");
}

// ── metadata and quantity: kept as issued, carried by copies, signed offline ─

#[actix_web::test]
#[serial]
async fn metadata_and_a_quantity_are_kept_carried_and_signed_into_the_offline_token() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let (product_id, plan_id, slug) = seed_product(&app, &tenant).await;
    let create = |extra: Value| {
        let mut body = json!({ "product_id": product_id, "plan_id": plan_id,
                               "max_activations": 3, "duration_days": 365,
                               "product_slug": slug });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        test::TestRequest::post()
            .uri("/api/v1/licenses")
            .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
            .insert_header(("X-Tenant-Id", tenant.clone()))
            .set_json(body)
            .to_request()
    };

    // A name the vendor's software could not use, a value it could not print,
    // or a quantity that buys nothing is refused, and nothing is written.
    for bad in [
        json!({ "metadata": { "Application": "payroll" } }),
        json!({ "metadata": { "application": "" } }),
        json!({ "metadata": { "application": "two\nlines" } }),
        json!({ "metadata": { "application": "x".repeat(257) } }),
        json!({ "quantity": 0 }),
        json!({ "quantity": -5 }),
    ] {
        let resp = test::call_service(&app, create(bad.clone())).await;
        assert_eq!(resp.status(), 400, "{bad} must be refused");
    }

    let facts = json!({ "application": "Paie 2026", "region": "eu" });
    let resp = test::call_service(&app, create(json!({ "metadata": facts, "quantity": 50 }))).await;
    assert_eq!(resp.status(), 201, "create with metadata and a quantity");
    let lic: Value = test::read_body_json(resp).await;
    assert_eq!(lic["metadata"], facts, "{lic}");
    assert_eq!(lic["quantity"], json!(50), "{lic}");
    let license_id = lic["id"].as_str().unwrap().to_string();

    let resp = test::call_service(&app, offline_token_request(&license_id, &tenant, 30)).await;
    assert!(
        resp.status().is_success(),
        "offline token: {}",
        resp.status()
    );
    let payload = token_payload(&test::read_body_json(resp).await);
    assert_eq!(payload["metadata"], facts, "{payload}");
    assert_eq!(payload["quantity"], json!(50), "{payload}");

    // A reissue is the same licence's terms: both come with it.
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/licenses/{license_id}/reissue"))
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", tenant.clone()))
        .set_json(json!({ "pending": false }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status(), 201, "reissue");
    let copy: Value = test::read_body_json(resp).await;
    assert_eq!(copy["metadata"], facts, "{copy}");
    assert_eq!(copy["quantity"], json!(50), "{copy}");

    // A licence with neither carries neither, so every other token reads as before.
    let resp = test::call_service(&app, create(json!({}))).await;
    let plain: Value = test::read_body_json(resp).await;
    assert!(
        plain.get("metadata").is_none() && plain.get("quantity").is_none(),
        "{plain}"
    );
    let resp = test::call_service(
        &app,
        offline_token_request(plain["id"].as_str().unwrap(), &tenant, 30),
    )
    .await;
    let payload = token_payload(&test::read_body_json(resp).await);
    assert!(
        payload.get("metadata").is_none() && payload.get("quantity").is_none(),
        "{payload}"
    );
}

// ── the machine ceiling: signed for a licence that counts machines ─────────

/// A licence created as the CLI and the console create one, with nothing but
/// its "Max activations", and the payload of its offline token.
async fn ceiling_in_token<S, B>(app: &S, tenant: &str, extra: Value) -> (Value, Value)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
    B: actix_web::body::MessageBody,
{
    let (product_id, plan_id, slug) = seed_product(app, tenant).await;
    let mut body = json!({ "product_id": product_id, "plan_id": plan_id,
                           "max_activations": 4, "duration_days": 365,
                           "product_slug": slug });
    for (k, v) in extra.as_object().unwrap() {
        body[k] = v.clone();
    }
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .insert_header(("X-Tenant-Id", tenant.to_string()))
        .set_json(body)
        .to_request();
    let resp = test::call_service(app, req).await;
    assert_eq!(resp.status(), 201, "create");
    let lic: Value = test::read_body_json(resp).await;
    let resp = test::call_service(
        app,
        offline_token_request(lic["id"].as_str().unwrap(), tenant, 30),
    )
    .await;
    assert!(
        resp.status().is_success(),
        "offline token: {}",
        resp.status()
    );
    (lic, token_payload(&test::read_body_json(resp).await))
}

#[actix_web::test]
#[serial]
async fn a_device_capped_licence_signs_its_machine_ceiling_into_the_offline_token() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);

    // No metadata, no quantity: the ceiling comes from "Max activations"
    // alone, the licence an offline product used to receive with no ceiling.
    let (lic, payload) = ceiling_in_token(&app, &tenant, json!({})).await;
    assert_eq!(lic["device_capped"], json!(true), "{lic}");
    assert_eq!(payload["max_activations"], json!(4), "{payload}");
    assert!(payload.get("metadata").is_none(), "{payload}");
}

#[actix_web::test]
#[serial]
async fn a_licence_that_counts_no_machine_signs_no_ceiling() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);

    // A SaaS licence keeps a `max_activations` the engine never counts
    // against; signing it would hand an offline product a limit nobody set.
    let (lic, payload) = ceiling_in_token(&app, &tenant, json!({ "device_capped": false })).await;
    assert_eq!(lic["device_capped"], json!(false), "{lic}");
    assert!(payload.get("max_activations").is_none(), "{payload}");
}

// ── offline tokens, fetched by the holder with the key alone ────────────────

fn own_offline_token_request(key: &str, ttl_days: Option<i64>) -> actix_http::Request {
    let mut body = json!({ "license_key": key });
    if let Some(days) = ttl_days {
        body["ttl_days"] = json!(days);
    }
    // No API key, no tenant: the licence key is the credential.
    test::TestRequest::post()
        .uri("/api/v1/licenses/self/offline-token")
        .set_json(body)
        .to_request()
}

async fn allow_self_service(state: &AppState, plan_id: &str, days: i64) {
    sqlx::query("UPDATE plans SET metadata = $2 WHERE id = $1::uuid")
        .bind(plan_id)
        .bind(json!({ "offline_self_service_days": days }))
        .execute(state.db())
        .await
        .unwrap();
}

fn days_of(payload: &Value) -> i64 {
    let issued =
        chrono::DateTime::parse_from_rfc3339(payload["issued_at"].as_str().unwrap()).unwrap();
    let expires =
        chrono::DateTime::parse_from_rfc3339(payload["expires_at"].as_str().unwrap()).unwrap();
    (expires - issued).num_days()
}

#[actix_web::test]
#[serial]
async fn a_holder_gets_no_token_unless_the_plan_allows_it() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let product = seed_product(&app, &tenant).await;
    let (license_id, key) = seed_license(&app, &tenant, &product).await;

    // A plan that says nothing keeps tokens with the supplier: a product sold
    // per seat must not hand a token that counts no machine to whoever asks.
    let resp = test::call_service(&app, own_offline_token_request(&key, None)).await;
    assert_eq!(resp.status(), 403);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["reason"], "offline_self_service_off", "{body}");
    assert_eq!(offline_token_audit_rows(&state, &license_id).await, 0);
}

#[actix_web::test]
#[serial]
async fn a_holder_fetches_a_token_no_longer_than_the_plan_allows() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let product = seed_product(&app, &tenant).await;
    let (license_id, key) = seed_license(&app, &tenant, &product).await;
    allow_self_service(&state, &product.1, 30).await;

    // Asked for nothing: the plan's maximum.
    let resp = test::call_service(&app, own_offline_token_request(&key, None)).await;
    assert!(
        resp.status().is_success(),
        "self-service: {}",
        resp.status()
    );
    let envelope: Value = test::read_body_json(resp).await;
    let signed = B64
        .decode(envelope["payload_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(
        envelope["signature"].as_str().unwrap(),
        sawabona_core::catalog::sign_payload_bytes(&signed, &engine_seed()).1,
        "the same key signs it as an operator's token"
    );
    let payload = token_payload(&envelope);
    assert_eq!(payload["license_id"], json!(license_id));
    assert_eq!(days_of(&payload), 30, "{payload}");

    // Asked for more: the plan's maximum still.
    let resp = test::call_service(&app, own_offline_token_request(&key, Some(365))).await;
    assert_eq!(
        days_of(&token_payload(&test::read_body_json(resp).await)),
        30
    );

    // Asked for less: as asked.
    let resp = test::call_service(&app, own_offline_token_request(&key, Some(7))).await;
    assert_eq!(
        days_of(&token_payload(&test::read_body_json(resp).await)),
        7
    );

    // A plan cannot open a window longer than the engine's own cap.
    allow_self_service(&state, &product.1, 400).await;
    let resp = test::call_service(&app, own_offline_token_request(&key, None)).await;
    assert_eq!(
        days_of(&token_payload(&test::read_body_json(resp).await)),
        90
    );

    let marked: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM license_audit_log WHERE license_id = $1::uuid \
         AND event = 'offline_token' AND error_message = 'self-service'",
    )
    .bind(&license_id)
    .fetch_one(state.db())
    .await
    .unwrap();
    assert_eq!(
        marked, 4,
        "each token is recorded, marked as the holder's own"
    );
}

#[actix_web::test]
#[serial]
async fn a_gpv_product_gives_no_token_on_the_key_alone() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let product = seed_product(&app, &tenant).await;
    let (license_id, key) = seed_license(&app, &tenant, &product).await;
    allow_self_service(&state, &product.1, 30).await;
    sqlx::query("UPDATE products SET require_gpv = TRUE WHERE id = $1::uuid")
        .bind(&product.0)
        .execute(state.db())
        .await
        .unwrap();

    // `/validate` demands the second factor for this product; a token on the
    // key alone would be that validation without it, whatever the plan says.
    let resp = test::call_service(&app, own_offline_token_request(&key, None)).await;
    assert_eq!(resp.status(), 403);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["reason"], "offline_self_service_off", "{body}");
    assert_eq!(offline_token_audit_rows(&state, &license_id).await, 0);
}

#[actix_web::test]
#[serial]
async fn a_holder_is_refused_what_validate_would_refuse() {
    let state = test_state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let tenant = format!("integ-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
    let product = seed_product(&app, &tenant).await;
    let (license_id, key) = seed_license(&app, &tenant, &product).await;
    allow_self_service(&state, &product.1, 30).await;

    let resp = test::call_service(&app, own_offline_token_request("saw_no_such_key", None)).await;
    assert_eq!(resp.status(), 404);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["reason"], "license_not_found", "{body}");

    sqlx::query("UPDATE licenses SET status = 'revoked' WHERE id = $1::uuid")
        .bind(&license_id)
        .execute(state.db())
        .await
        .unwrap();
    let resp = test::call_service(&app, own_offline_token_request(&key, None)).await;
    assert_eq!(resp.status(), 400);
    let body: Value = test::read_body_json(resp).await;
    assert_eq!(body["reason"], "license_revoked", "{body}");
    assert_eq!(offline_token_audit_rows(&state, &license_id).await, 0);
}
