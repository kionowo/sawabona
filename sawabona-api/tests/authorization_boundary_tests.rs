//! The authorization boundaries, exercised through the real routes.
//!
//! The predicates were already unit-tested, and a predicate that is right does
//! not prove a handler calls it. These drive `create_router`, so a handler that
//! forgets a guard fails here — which is how three of these boundaries were
//! missing in the first place.

mod common;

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

const BOUND_A: &str = "bound-to-tenant-a";
const BOUND_B: &str = "bound-to-tenant-b";
const ADMIN_BOUND_A: &str = "admin-bound-to-tenant-a";

/// A key bound to tenant A, and an admin key bound to tenant A.
async fn state_with_bound_keys(tenant_a: &str) -> AppState {
    let a = tenant_a.to_string();
    let a2 = tenant_a.to_string();
    admin_test_state_with(move |cfg| {
        cfg.api_keys.keys.push(BOUND_A.to_string());
        cfg.api_keys.keys.push(BOUND_B.to_string());
        cfg.api_keys.keys.push(ADMIN_BOUND_A.to_string());
        cfg.api_keys.admin_keys.push(ADMIN_BOUND_A.to_string());
        cfg.api_keys.key_tenants.insert(BOUND_A.to_string(), a);
        cfg.api_keys
            .key_tenants
            .insert(BOUND_B.to_string(), "tenant-b-elsewhere".to_string());
        cfg.api_keys
            .key_tenants
            .insert(ADMIN_BOUND_A.to_string(), a2);
    })
    .await
}

// ── The payment entry points ────────────────────────────────────────────
//
// Neither handler took the request, so neither could see the caller's scope:
// the body's tenant decided who a licence was minted for, whose subscription
// was read and whose provider account collected.

/// A bound key may not SELL for another tenant.
///
/// **The boundary moved, it did not go away.** This asserted that a bound key
/// could not name another tenant in `tenant` at all. On a checkout that field
/// is the BUYER — the vendor's own customer — so the old rule refused every
/// legitimate ISV sale, where the vendor is the key and the customer is
/// somebody else by construction.
///
/// What a bound credential must still not do is collect for somebody else, and
/// that is `seller`. A vendor naming another vendor there is a bound key trying
/// to move sideways, and it is refused before a session exists.
///
/// The buyer has its own, narrower rule — it may not be another VENDOR — and
/// that one is asserted in `checkout_intent_tests`, where a payment account can
/// be configured to make the case real.
#[tokio::test]
#[serial]
async fn checkout_refuses_a_bound_key_that_sells_for_another_tenant() {
    let tenant_a = format!("tenant-a-{}", uuid::Uuid::new_v4().simple());
    let state = state_with_bound_keys(&tenant_a).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/checkout")
        .insert_header(("Authorization", format!("ApiKey {}", BOUND_A)))
        .set_json(json!({
            "provider": "stripe",
            "price_id": "price_whatever",
            "seller": "someone-else-entirely",
            "tenant": "a-customer-of-theirs",
            "seats": 1,
            "one_off": false,
            "success_url": "https://example.test/ok",
            "cancel_url": "https://example.test/no"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(
        resp.status(),
        403,
        "a key bound to one tenant may not collect for another"
    );
}

#[tokio::test]
#[serial]
async fn billing_portal_refuses_a_bound_key_that_names_another_tenant() {
    let tenant_a = format!("tenant-a-{}", uuid::Uuid::new_v4().simple());
    let state = state_with_bound_keys(&tenant_a).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/billing-portal")
        .insert_header(("Authorization", format!("ApiKey {}", BOUND_A)))
        .set_json(json!({
            "provider": "stripe",
            "tenant": "someone-else-entirely",
            "return_url": "https://example.test/back"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(
        resp.status(),
        403,
        "a key bound to one tenant may not open another tenant's billing portal"
    );
}

#[tokio::test]
#[serial]
async fn a_bound_key_may_still_act_for_its_own_tenant() {
    // The refusal must be about the MISMATCH, not about being bound. A gateway
    // that narrowed every request to one tenant would be unable to sell.
    let tenant_a = format!("tenant-a-{}", uuid::Uuid::new_v4().simple());
    let state = state_with_bound_keys(&tenant_a).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/billing-portal")
        .insert_header(("Authorization", format!("ApiKey {}", BOUND_A)))
        .set_json(json!({
            "provider": "stripe",
            "tenant": tenant_a,
            "return_url": "https://example.test/back"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_ne!(
        resp.status(),
        403,
        "naming its own tenant is exactly what a bound key is for"
    );
}

// ── The webhook endpoint patch ──────────────────────────────────────────
//
// Its three neighbours on this resource call require_admin and
// enforce_tenant_ownership. This one called neither, and did not take the
// request at all.

#[tokio::test]
#[serial]
async fn patching_a_webhook_endpoint_needs_an_admin_key() {
    let tenant_a = format!("tenant-a-{}", uuid::Uuid::new_v4().simple());
    let state = state_with_bound_keys(&tenant_a).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::patch()
        .uri(&format!(
            "/api/v1/webhook-endpoints/{}",
            uuid::Uuid::new_v4()
        ))
        .insert_header(("Authorization", format!("ApiKey {}", STD_KEY)))
        .set_json(json!({ "is_active": false }))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_eq!(
        resp.status(),
        403,
        "a write-tier key may not change where signed events are delivered"
    );
}

/// Create a product owned by `tenant`, and a webhook endpoint on it.
///
/// Through the real routes, with the unbound admin key — the setup must not
/// depend on the boundary the test is about to probe.
async fn product_with_endpoint<S, B, E>(app: &S, tenant: &str) -> (String, String)
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = E,
    >,
    E: std::fmt::Debug,
    B: actix_web::body::MessageBody,
{
    let suffix = uuid::Uuid::new_v4().to_string();
    let slug = format!("ab-{}", &suffix[..8]);
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .insert_header(("X-Tenant-Id", tenant.to_string()))
        .set_json(json!({
            "name": slug, "slug": slug, "version": "1.0",
            // The slug is 11 characters; a licence-key code takes at most 8.
            "key_slug": format!("ab{}", &suffix[..6]),
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(st.is_success(), "create product: {st} {body}");
    let product_id = body["id"].as_str().expect("product id").to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/webhook-endpoints")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "product_id": product_id,
            "url": "https://example.com/sawabona-test-hook",
            "event_types": ["license.revoked"],
        }))
        .to_request();
    let resp = test::call_service(app, req).await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(st.is_success(), "create endpoint: {st} {body}");
    let endpoint_id = body["id"].as_str().expect("endpoint id").to_string();

    (product_id, endpoint_id)
}

#[tokio::test]
#[serial]
async fn an_admin_bound_to_one_tenant_cannot_patch_another_tenants_endpoint() {
    // The admin tier is not a tenant boundary: a key can be elevated AND still
    // confined. This was the second half of the missing guard — the first was
    // requiring admin at all.
    let tenant_a = format!("tenant-a-{}", uuid::Uuid::new_v4().simple());
    let tenant_b = format!("tenant-b-{}", uuid::Uuid::new_v4().simple());
    let state = state_with_bound_keys(&tenant_a).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let (product, endpoint) = product_with_endpoint(&app, &tenant_b).await;

    let req = test::TestRequest::patch()
        .uri(&format!("/api/v1/webhook-endpoints/{endpoint}"))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_BOUND_A)))
        .set_json(json!({ "is_active": false }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status(),
        403,
        "tenant A's admin key reached tenant B's endpoint"
    );

    // And the row is untouched: a refusal that mutates first is not a refusal.
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/webhook-endpoints?product_id={product}"))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert!(st.is_success(), "re-read: {st} {body}");
    let items = body
        .as_array()
        .or_else(|| body["items"].as_array())
        .expect("a list of endpoints");
    let row = items
        .iter()
        .find(|e| e["id"] == endpoint.as_str())
        .expect("the endpoint that was just created");
    assert_eq!(
        row["is_active"],
        json!(true),
        "the refused patch changed the row anyway"
    );
}

#[tokio::test]
#[serial]
async fn an_unbound_key_still_chooses_the_tenant_explicitly() {
    // The gateway multiplexes tenants — that is its job, and narrowing every
    // caller to one tenant would make selling impossible. The refusal must be
    // about a MISMATCH on a bound key, never about naming a tenant at all.
    let tenant_a = format!("tenant-a-{}", uuid::Uuid::new_v4().simple());
    let state = state_with_bound_keys(&tenant_a).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/billing-portal")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "provider": "stripe",
            "tenant": "any-tenant-it-likes",
            "return_url": "https://example.test/back"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert_ne!(resp.status(), 403, "an unbound key may act for any tenant");
}

// ── The self-service release, through the route ─────────────────────────
//
// The repository test proves the primitive; this proves the HANDLER. Between
// them sits everything the primitive cannot see: which transaction the count
// runs in, whether the record is written at all, and whether two requests
// arriving together are serialised by the licence lock.

/// A licence on `limit` transfers, with two active devices, and its plain key.
async fn licence_with_two_devices(
    pool: &sqlx::PgPool,
    limit: Option<i64>,
) -> (uuid::Uuid, uuid::Uuid, String, String, String, String) {
    use sawabona_core::db::repositories::{
        DeviceRepository, LicenseRepository, PlanRepository, ProductRepository,
    };
    use sawabona_core::models::{Device, License, Plan, Product};

    let suffix = uuid::Uuid::new_v4().to_string();
    let tenant = format!("rel-{}", &suffix[..8]);
    let product = Product::with_tenant(
        tenant.clone(),
        format!("rel{}", &suffix[..5]),
        format!("rel{}", &suffix[..5]),
        "1.0".to_string(),
    );
    ProductRepository::create(pool, &product)
        .await
        .expect("product");

    let mut plan = Plan::new("Rel".to_string(), product.id, "team", 4900).with_device_limit(4);
    if let Some(limit) = limit {
        plan.metadata = serde_json::json!({ "max_transfers_per_month": limit });
    }
    PlanRepository::create(pool, &plan).await.expect("plan");

    let key = format!("saw_{}_test_{}", tenant, uuid::Uuid::new_v4().simple());
    let license = License::with_tenant(tenant.clone(), &key, product.id, plan.id, 4, 365);
    LicenseRepository::create(pool, &license)
        .await
        .expect("license");

    let mut fingerprints = Vec::new();
    for n in 0..2 {
        let fp = format!("{:064x}", uuid::Uuid::new_v4().as_u128() + n);
        let device = Device::with_tenant(
            tenant.clone(),
            license.id,
            format!("dev-{n}"),
            fp.clone(),
            "desktop".to_string(),
        );
        DeviceRepository::create(pool, &device)
            .await
            .expect("device");
        fingerprints.push(fp);
    }
    (
        license.id,
        plan.id,
        key,
        fingerprints[0].clone(),
        fingerprints[1].clone(),
        product.slug.clone(),
    )
}

/// Hold the licence row until both requests are queued behind it.
///
/// Two futures joined on one runtime do not reliably overlap inside a critical
/// section, so a test that merely fires them together passes whether the count
/// is inside the transaction or outside it. Holding the row from a third
/// transaction makes the overlap a fact rather than a hope: both requests reach
/// the engine, both block on the lock, and only then is it released. With the
/// count BEFORE the lock, both have already counted zero and both commit.
async fn holding_the_licence(
    pool: &sqlx::PgPool,
    license_id: uuid::Uuid,
) -> sqlx::Transaction<'static, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("holder begin");
    sqlx::query("SELECT id FROM licenses WHERE id = $1 FOR UPDATE")
        .bind(license_id)
        .fetch_optional(&mut *tx)
        .await
        .expect("hold the licence");
    tx
}

async fn successful_releases_for(pool: &sqlx::PgPool, license_id: uuid::Uuid) -> i64 {
    let (n,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM license_audit_log \
          WHERE license_id = $1 AND event = 'release' AND succeeded",
    )
    .bind(license_id)
    .fetch_one(pool)
    .await
    .expect("audit count");
    n
}

async fn active_devices_for(pool: &sqlx::PgPool, license_id: uuid::Uuid) -> i64 {
    let (n,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM devices WHERE license_id = $1 AND is_active")
            .bind(license_id)
            .fetch_one(pool)
            .await
            .expect("device count");
    n
}

/// One transfer allowed, two devices, two requests genuinely overlapping.
///
/// Every assertion is scoped to THIS licence: a count over the whole audit
/// table passes on a shared database whatever the handler does.
///
/// It has teeth, and the teeth were checked. Moved back to counting before the
/// transaction is opened — the shape the bug actually had — both releases
/// succeed and this fails with 2 where 1 was allowed. An earlier version of
/// this test, without the held lock, passed either way.
#[tokio::test]
#[serial]
async fn two_overlapping_self_releases_spend_only_the_allowance() {
    let tenant_a = format!("tenant-a-{}", uuid::Uuid::new_v4().simple());
    let state = state_with_bound_keys(&tenant_a).await;
    let pool = state.db.as_ref().clone();
    let (license_id, _plan_id, key, fp_a, fp_b, _slug) =
        licence_with_two_devices(&pool, Some(1)).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let holder = holding_the_licence(&pool, license_id).await;

    let req_a = test::TestRequest::post()
        .uri("/api/v1/licenses/self/devices/release")
        .set_json(json!({ "license_key": key, "device_fingerprint": fp_a }))
        .to_request();
    let req_b = test::TestRequest::post()
        .uri("/api/v1/licenses/self/devices/release")
        .set_json(json!({ "license_key": key, "device_fingerprint": fp_b }))
        .to_request();

    let (ra, rb, _) = tokio::join!(
        test::call_service(&app, req_a),
        test::call_service(&app, req_b),
        async {
            // Long enough for both to have reached the engine and blocked.
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            holder.rollback().await.expect("release the hold");
        },
    );
    let (a, b) = (ra.status(), rb.status());

    let allowed = [a, b].iter().filter(|s| s.is_success()).count();
    assert_eq!(allowed, 1, "one transfer was allowed; got {a} and {b}");
    assert_eq!(
        successful_releases_for(&pool, license_id).await,
        1,
        "exactly one release may be recorded for this licence"
    );
    assert_eq!(
        active_devices_for(&pool, license_id).await,
        1,
        "one of the two devices must still be active"
    );
}

/// A policy change and a release cannot interleave.
///
/// The allowance lives in the plan's metadata, and the release reads it under
/// `FOR UPDATE`. Without that lock a raise or a drop applied mid-release would
/// have the enforcement straddle two policies; with it, the release applies one
/// of them, whole. Either outcome is correct — what must not happen is a third.
#[tokio::test]
#[serial]
async fn a_policy_change_and_a_release_do_not_interleave() {
    let tenant_a = format!("tenant-a-{}", uuid::Uuid::new_v4().simple());
    let state = state_with_bound_keys(&tenant_a).await;
    let pool = state.db.as_ref().clone();
    // Nothing spent yet, and one transfer allowed.
    let (license_id, plan_id, key, fp_a, _fp_b, slug) =
        licence_with_two_devices(&pool, Some(1)).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    // A plan's metadata may only be patched against a published schema — the
    // engine refuses to store a shape nobody declared.
    let req = test::TestRequest::put()
        .uri(&format!("/api/v1/products/{slug}/plan-schema"))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "schema_version": 1,
            "schema_json": {
                "type": "object",
                "properties": { "max_transfers_per_month": { "type": "integer" } }
            }
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "publish schema: {}",
        resp.status()
    );

    let holder = holding_the_licence(&pool, license_id).await;

    let release = test::TestRequest::post()
        .uri("/api/v1/licenses/self/devices/release")
        .set_json(json!({ "license_key": key, "device_fingerprint": fp_a }))
        .to_request();
    // Drop the allowance to zero while the release is queued behind the lock.
    let patch = test::TestRequest::patch()
        .uri(&format!("/api/v1/plans/{plan_id}"))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({ "metadata": { "max_transfers_per_month": 0 } }))
        .to_request();

    let (rel, pat, _) = tokio::join!(
        test::call_service(&app, release),
        test::call_service(&app, patch),
        async {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            holder.rollback().await.expect("release the hold");
        },
    );
    assert!(
        pat.status().is_success(),
        "the policy change failed: {}",
        pat.status()
    );

    // One whole policy governed it: allowed under the old one and recorded, or
    // refused under the new one and not recorded. Never allowed and unrecorded.
    let recorded = successful_releases_for(&pool, license_id).await;
    if rel.status().is_success() {
        assert_eq!(recorded, 1, "the release was allowed and left no record");
        assert_eq!(active_devices_for(&pool, license_id).await, 1);
    } else {
        assert_eq!(recorded, 0, "the release was refused and recorded anyway");
        assert_eq!(active_devices_for(&pool, license_id).await, 2);
    }
}

#[tokio::test]
#[serial]
async fn an_uncapped_self_release_is_recorded_through_the_route() {
    // No allowance stated means no cap — it does not mean no record. The whole
    // enforcement block used to be skipped here, and the record with it.
    let tenant_a = format!("tenant-a-{}", uuid::Uuid::new_v4().simple());
    let state = state_with_bound_keys(&tenant_a).await;
    let pool = state.db.as_ref().clone();
    let (license_id, _plan_id, key, fp_a, _fp_b, _slug) =
        licence_with_two_devices(&pool, None).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::post()
        .uri("/api/v1/licenses/self/devices/release")
        .set_json(json!({ "license_key": key, "device_fingerprint": fp_a }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "uncapped release refused: {}",
        resp.status()
    );

    let (device_inactive,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM devices WHERE fingerprint = $1 AND NOT is_active")
            .bind(&fp_a)
            .fetch_one(&pool)
            .await
            .expect("device state");
    assert_eq!(device_inactive, 1, "the device did not transition");

    assert_eq!(
        successful_releases_for(&pool, license_id).await,
        1,
        "an uncapped release left no trail"
    );
}

// ── CORS preflight: what a browser is allowed to ask for ────────────────────
//
// A browser asks before it sends. A method or header missing from the CORS
// lists is a request the browser refuses on its own, so it never reaches a
// handler and never appears in a log — the route is broken from the outside
// only, which is the hardest kind to notice from in here.

const CORS_ORIGIN: &str = "https://console.example.test";

/// A state whose CORS list names exactly one origin.
async fn state_with_cors_origin() -> AppState {
    admin_test_state_with(|cfg| {
        cfg.cors.allowed_origins = vec![CORS_ORIGIN.to_string()];
    })
    .await
}

/// `PATCH` survives a preflight — three routes serve it.
#[tokio::test]
#[serial]
async fn a_preflight_for_patch_is_allowed() {
    let state = state_with_cors_origin().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::default()
        .method(actix_web::http::Method::OPTIONS)
        .uri("/api/v1/products/11111111-1111-1111-1111-111111111111")
        .insert_header(("Origin", CORS_ORIGIN))
        .insert_header(("Access-Control-Request-Method", "PATCH"))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert!(
        resp.status().is_success(),
        "a PATCH preflight must be allowed — the route exists: {}",
        resp.status()
    );
    let allowed = resp
        .headers()
        .get("access-control-allow-methods")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    assert!(
        allowed.contains("PATCH"),
        "the allowed methods must name PATCH: {allowed:?}"
    );
}

/// `X-Act-As-Tenant` survives a preflight — it is how a caller narrows itself.
#[tokio::test]
#[serial]
async fn a_preflight_carrying_the_act_as_header_is_allowed() {
    let state = state_with_cors_origin().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::default()
        .method(actix_web::http::Method::OPTIONS)
        .uri("/api/v1/checkout")
        .insert_header(("Origin", CORS_ORIGIN))
        .insert_header(("Access-Control-Request-Method", "POST"))
        .insert_header((
            "Access-Control-Request-Headers",
            "authorization,content-type,x-act-as-tenant",
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert!(
        resp.status().is_success(),
        "without this header a cross-origin console can only act unscoped, \
         which is the opposite of what it is for: {}",
        resp.status()
    );
    let allowed = resp
        .headers()
        .get("access-control-allow-headers")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(
        allowed.contains("x-act-as-tenant"),
        "the allowed headers must name it: {allowed:?}"
    );
}

/// An origin nobody listed is still refused.
///
/// The pair above widens what a LISTED origin may ask for. It must not widen
/// who may ask.
#[tokio::test]
#[serial]
async fn a_preflight_from_an_unlisted_origin_is_refused() {
    let state = state_with_cors_origin().await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::default()
        .method(actix_web::http::Method::OPTIONS)
        .uri("/api/v1/products/11111111-1111-1111-1111-111111111111")
        .insert_header(("Origin", "https://not-listed.example.test"))
        .insert_header(("Access-Control-Request-Method", "PATCH"))
        .to_request();
    let resp = test::call_service(&app, req).await;

    assert!(
        !resp.status().is_success(),
        "an origin nobody allowed must not be answered: {}",
        resp.status()
    );
    assert!(
        resp.headers().get("access-control-allow-origin").is_none(),
        "and must not be told it is allowed"
    );
}

// ---------------------------------------------------------------------------
// A key confined to one product (security review of 2026-09-07, n° 4).
//
// Every gateway held an admin key. A product key acts for any tenant on ITS
// product, administers that product's delivery endpoints, and nothing else.
// ---------------------------------------------------------------------------

const PRODUCT_KEY: &str = "confined-to-product-a";

#[tokio::test]
#[serial]
async fn a_product_key_reaches_its_product_and_no_other() {
    // Two products, made with the admin key.
    let admin_state = admin_test_state_with(|_| {}).await;
    let pool = admin_state.db.as_ref().clone();
    let admin_app = test::init_service(create_router(web::Data::new(admin_state))).await;
    let tenant = format!("tenant-{}", uuid::Uuid::new_v4().simple());
    let (product_a, endpoint_a) = product_with_endpoint(&admin_app, &tenant).await;
    let (product_b, endpoint_b) = product_with_endpoint(&admin_app, &tenant).await;

    let slug_of = |product: String| {
        let req = test::TestRequest::get()
            .uri(&format!("/api/v1/products/{product}"))
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .to_request();
        req
    };
    let slug_a = {
        let body: serde_json::Value =
            test::read_body_json(test::call_service(&admin_app, slug_of(product_a.clone())).await)
                .await;
        body["slug"].as_str().expect("slug").to_string()
    };
    let slug_b = {
        let body: serde_json::Value =
            test::read_body_json(test::call_service(&admin_app, slug_of(product_b.clone())).await)
                .await;
        body["slug"].as_str().expect("slug").to_string()
    };
    // A plan on each, for the plan reads.
    let plan_on = |product: &str| {
        sawabona_core::models::Plan::new(
            "Team".to_string(),
            uuid::Uuid::parse_str(product).expect("product uuid"),
            "team",
            4900,
        )
    };
    let (plan_a, plan_b) = (plan_on(&product_a), plan_on(&product_b));
    for plan in [&plan_a, &plan_b] {
        sawabona_core::db::PlanRepository::create(&pool, plan)
            .await
            .expect("plan");
    }
    let slug_a_for_key = slug_a.clone();

    // A key confined to product A.
    let state = admin_test_state_with(move |cfg| {
        cfg.api_keys
            .product_keys
            .push(format!("{PRODUCT_KEY}:{slug_a_for_key}"));
        cfg.api_keys.normalize();
    })
    .await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let get = |uri: String| {
        test::TestRequest::get()
            .uri(&uri)
            .insert_header(("Authorization", format!("ApiKey {}", PRODUCT_KEY)))
            .to_request()
    };

    // Every catalogue read: its own product answers, the other vendor's is
    // refused. These were tenant-checked only, and a product key has no tenant.
    let reads = |product: &str, slug: &str, plan: &sawabona_core::models::Plan| {
        vec![
            format!("/api/v1/products/{product}"),
            format!("/api/v1/products/by-slug/{slug}"),
            format!("/api/v1/products/{product}/plans"),
            format!("/api/v1/products/{slug}/plans"),
            format!("/api/v1/products/{slug}/plans/{}", plan.slug),
            format!("/api/v1/plans/{}", plan.id),
            format!("/api/v1/plans/{}/revisions", plan.id),
        ]
    };
    for uri in reads(&product_a, &slug_a, &plan_a) {
        let resp = test::call_service(&app, get(uri.clone())).await;
        let st = resp.status();
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(st, 200, "its own product, {uri}: {body}");
    }
    for uri in reads(&product_b, &slug_b, &plan_b) {
        let resp = test::call_service(&app, get(uri.clone())).await;
        assert_eq!(resp.status(), 403, "another product, {uri}");
    }
    // A slug that does not exist answers like another vendor's: 403, not 404.
    let resp = test::call_service(
        &app,
        get("/api/v1/products/by-slug/no-such-product-here".to_string()),
    )
    .await;
    assert_eq!(resp.status(), 403, "existence is not told apart");
    // The listing holds its product and no other, across the whole catalogue.
    let resp = test::call_service(&app, get("/api/v1/products?limit=200".to_string())).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let listed: Vec<&str> = body["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|p| p["slug"].as_str())
        .collect();
    assert_eq!(
        listed,
        vec![slug_a.as_str()],
        "a product key listed other products: {body}"
    );
    // The admin key still reads the other vendor's product.
    let resp = test::call_service(&admin_app, slug_of(product_b.clone())).await;
    assert_eq!(resp.status(), 200, "an unconfined admin key is unchanged");

    // Its own product's delivery endpoints: an admin route, open to it.
    let resp = test::call_service(
        &app,
        get(format!("/api/v1/webhook-endpoints?product_id={product_a}")),
    )
    .await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        st, 200,
        "a product key lists its own product's endpoints: {body}"
    );

    // Another product's: refused, before anything is read.
    let resp = test::call_service(
        &app,
        get(format!("/api/v1/webhook-endpoints?product_id={product_b}")),
    )
    .await;
    assert_eq!(
        resp.status(),
        403,
        "a product key reached another product's endpoints"
    );

    // Patching the other product's endpoint: refused, and untouched.
    let req = test::TestRequest::patch()
        .uri(&format!("/api/v1/webhook-endpoints/{endpoint_b}"))
        .insert_header(("Authorization", format!("ApiKey {}", PRODUCT_KEY)))
        .set_json(json!({ "is_active": false }))
        .to_request();
    assert_eq!(test::call_service(&app, req).await.status(), 403);
    let req = test::TestRequest::patch()
        .uri(&format!("/api/v1/webhook-endpoints/{endpoint_a}"))
        .insert_header(("Authorization", format!("ApiKey {}", PRODUCT_KEY)))
        .set_json(json!({ "is_active": true }))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        200,
        "its own endpoint"
    );

    // Provider configuration is admin-only, whatever product the key holds.
    let resp = test::call_service(&app, get("/api/v1/admin/payments/providers".to_string())).await;
    assert_eq!(
        resp.status(),
        403,
        "a product key reached provider administration"
    );

    // A licence for the other product: refused.
    let req = test::TestRequest::post()
        .uri("/api/v1/licenses")
        .insert_header(("Authorization", format!("ApiKey {}", PRODUCT_KEY)))
        .insert_header(("X-Act-As-Tenant", tenant.clone()))
        .set_json(json!({
            "product_id": product_b,
            "plan_id": uuid::Uuid::new_v4(),
            "max_activations": 1,
            "duration_days": 30
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(
        st, 403,
        "a product key minted a licence for another product: {body}"
    );
    // Refused for the RIGHT reason: the plan id above is invented, so a guard
    // that ran after validation would answer 404 or 400 and this would pass
    // for the wrong reason. Authorisation comes first.
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("confined"),
        "expected the product-scope refusal, got {body}"
    );

    // And the listing shows its product only.
    let resp = test::call_service(&app, get("/api/v1/licenses".to_string())).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    let rows = body["licenses"]
        .as_array()
        .or_else(|| body["items"].as_array())
        .cloned()
        .unwrap_or_default();
    assert!(
        rows.iter().all(|l| l["product_id"] == product_a.as_str()),
        "a product key listed another product's licences: {body}"
    );
}

#[tokio::test]
async fn a_product_key_that_is_also_admin_does_not_start() {
    let mut cfg = Config::default();
    cfg.api_keys.admin_keys.push("k1".to_string());
    cfg.api_keys.product_keys.push("k1:litatoli".to_string());
    cfg.api_keys.normalize();
    let entries = cfg.api_keys.product_key_entries().expect("well-formed");
    let clash = entries
        .iter()
        .any(|(k, _)| cfg.api_keys.admin_keys.contains(k));
    assert!(
        clash,
        "the guard in Config::from_env keys on exactly this predicate"
    );
    assert!(
        cfg.api_keys.keys.contains(&"k1".to_string()),
        "normalize admits the key"
    );
    assert_eq!(
        cfg.api_keys.products_for("k1"),
        vec!["litatoli".to_string()]
    );
}

// ── Mapping a store product to a plan ───────────────────────────────────
//
// `PUT /api/v1/admin/stores/{store}/products` decides which plan every future
// purchase of a store identifier grants. It carried no authorization check at
// all: the `/admin/` prefix is not a guard, so every write-tier key in the
// deployment could repoint `com.acme.premium.monthly` at a richer plan, or at
// another tenant's product entirely — no licence touched, no payment recorded,
// nothing in an audit trail anybody watches.

const READONLY_KEY: &str = "readonly-test-key-no-writes";
// A second confined key: `PRODUCT_KEY` above is bound to a different fixture.
const STORE_PRODUCT_KEY: &str = "product-test-key-confined-to-the-mapped-product";

/// One state holding a key of every tier, with the product key confined to
/// `product_slug` — the product the mapping names, which is the worst case for
/// a product-scoped key.
async fn state_with_every_key_tier(product_slug: &str) -> AppState {
    let slug = product_slug.to_string();
    admin_test_state_with(move |cfg| {
        cfg.api_keys.keys.push(READONLY_KEY.to_string());
        cfg.api_keys.readonly_keys.push(READONLY_KEY.to_string());
        cfg.api_keys.keys.push(BOUND_A.to_string());
        cfg.api_keys
            .key_tenants
            .insert(BOUND_A.to_string(), "tenant-a-elsewhere".to_string());
        cfg.api_keys.keys.push(STORE_PRODUCT_KEY.to_string());
        cfg.api_keys
            .product_keys
            .push(format!("{STORE_PRODUCT_KEY}:{slug}"));
        cfg.api_keys.normalize();
    })
    .await
}

/// A keyless product and its plan, created straight through the repositories.
async fn seed_keyless_product(state: &AppState) -> (String, String) {
    use sawabona_core::db::repositories::{PlanRepository, ProductRepository};
    use sawabona_core::models::{Plan, Product};

    let slug = format!("store-auth-{}", uuid::Uuid::new_v4().simple());
    let mut product = Product::new(slug.clone(), slug.clone(), "1.0.0".to_string());
    // A store purchase delivers a right and no key; the handler refuses to map
    // a key-minting product, so the fixture has to be the keyless kind.
    product.issues_key = false;
    product.key_slug = String::new();
    ProductRepository::create(state.db(), &product)
        .await
        .expect("product");

    let plan = Plan::new("Premium".to_string(), product.id, "premium", 999);
    PlanRepository::create(state.db(), &plan)
        .await
        .expect("plan");

    (slug, "premium".to_string())
}

#[tokio::test]
#[serial]
async fn only_an_admin_key_may_map_a_store_product() {
    let probe = admin_test_state_with(|_| {}).await;
    let (product_slug, plan_slug) = seed_keyless_product(&probe).await;

    let state = state_with_every_key_tier(&product_slug).await;
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let store_product_id = format!("com.acme.{}.monthly", uuid::Uuid::new_v4().simple());
    let body = json!({
        "store_product_id": store_product_id,
        "product": product_slug,
        "plan": plan_slug,
        "billing_interval": "month",
    });

    // Every tier that is not admin, including the product key confined to the
    // very product being mapped: its confinement is to products, and this
    // route's danger is choosing WHICH product a store identifier points at.
    for key in [STD_KEY, BOUND_A, READONLY_KEY, STORE_PRODUCT_KEY] {
        let req = test::TestRequest::put()
            .uri("/api/v1/admin/stores/app-store/products")
            .insert_header(("Authorization", format!("ApiKey {key}")))
            .set_json(&body)
            .to_request();
        // `try_call_service`, because the two refusals arrive differently: the
        // read-only key is stopped by the middleware, which returns an `Err`,
        // and the rest reach the handler and return a response. Both are 403 to
        // the caller, and the test says so about both.
        let status = match test::try_call_service(&app, req).await {
            Ok(resp) => resp.status().as_u16(),
            Err(e) => e.as_response_error().status_code().as_u16(),
        };
        assert_eq!(
            status, 403,
            "key {key:?} was allowed to map a store product"
        );
    }

    // And nothing was written on the way past.
    let after_refusals = sawabona_core::db::repositories::StoreRepository::current_mapping(
        &db,
        "app-store",
        &store_product_id,
    )
    .await
    .expect("mapping lookup");
    assert!(
        after_refusals.is_none(),
        "a refused request still created the mapping"
    );

    let req = test::TestRequest::put()
        .uri("/api/v1/admin/stores/app-store/products")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .set_json(&body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "an admin key could not map a store product"
    );

    let mapping = sawabona_core::db::repositories::StoreRepository::current_mapping(
        &db,
        "app-store",
        &store_product_id,
    )
    .await
    .expect("mapping lookup")
    .expect("the admin key's mapping is missing");
    assert_eq!(mapping.store_product_id, store_product_id);
}

#[actix_web::test]
#[serial]
async fn restricted_admin_cannot_replace_global_store_mapping() {
    let state = state_with_bound_keys("tenant-a").await;
    let db = state.db().clone();
    let (victim, victim_plan) = seed_keyless_product(&state).await;
    let (destination, destination_plan) = seed_keyless_product(&state).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let id = format!("com.review.{}", uuid::Uuid::new_v4().simple());
    let map = |key: &str, product: &str, plan: &str, scoped: bool| {
        let mut req = test::TestRequest::put()
            .uri("/api/v1/admin/stores/app-store/products")
            .insert_header(("Authorization", format!("ApiKey {key}")))
            .set_json(json!({"store_product_id":id,"product":product,"plan":plan}));
        if scoped {
            req = req.insert_header(("X-Act-As-Tenant", "tenant-a"));
        }
        req.to_request()
    };
    assert_eq!(
        test::call_service(&app, map(ADMIN_KEY, &victim, &victim_plan, false))
            .await
            .status(),
        200
    );
    let before =
        sawabona_core::db::repositories::StoreRepository::current_mapping(&db, "app-store", &id)
            .await
            .unwrap()
            .unwrap();
    for (key, scoped) in [(ADMIN_BOUND_A, false), (ADMIN_KEY, true)] {
        assert_eq!(
            test::call_service(&app, map(key, &destination, &destination_plan, scoped))
                .await
                .status(),
            403
        );
        let after = sawabona_core::db::repositories::StoreRepository::current_mapping(
            &db,
            "app-store",
            &id,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(after.product_id, before.product_id);
        assert_eq!(after.plan_id, before.plan_id);
    }
    assert_eq!(
        test::call_service(&app, map(ADMIN_KEY, &destination, &destination_plan, false))
            .await
            .status(),
        200
    );
}

/// The refusal comes before anything is loaded, so it cannot be used to learn
/// which products and plans exist.
#[tokio::test]
#[serial]
async fn a_refused_mapping_does_not_reveal_whether_the_product_exists() {
    let state = admin_test_state_with(|_| {}).await;
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let req = test::TestRequest::put()
        .uri("/api/v1/admin/stores/app-store/products")
        .insert_header(("Authorization", format!("ApiKey {STD_KEY}")))
        .set_json(json!({
            "store_product_id": "com.acme.does.not.matter",
            "product": "no-such-product-at-all",
            "plan": "no-such-plan",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        403,
        "a non-existent product answered something other than the refusal, \
         which tells a write key that the product is missing"
    );
}

// ---------------------------------------------------------------------------
// One tenant's payment account, read back redacted
// ---------------------------------------------------------------------------

/// The ISV console reads one provider back to fill its edit form. The answer
/// says what is set and never what the secret is; another tenant is refused.
#[tokio::test]
#[serial]
async fn a_tenants_provider_reads_back_redacted_and_only_for_that_tenant() {
    let state = admin_test_state_with(|_| {}).await;
    let pool = state.db.as_ref().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let sfx = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let tenant = format!("isv-pay-{sfx}");
    let stranger = format!("isv-other-{sfx}");
    const SECRET: &str = "ciphertext-that-must-never-leave";
    let url = format!("https://example.com/hooks/{sfx}");
    sawabona_core::db::repositories::upsert_tenant_provider_config(
        &pool,
        sawabona_core::services::payments::PaymentProvider::Mollie,
        &tenant,
        true,
        SECRET,
        None,
        Some(&url),
    )
    .await
    .expect("seed the tenant's mollie row");

    let get = |key: &str, act_as: &str, path: String| {
        test::TestRequest::get()
            .uri(&path)
            .insert_header(("Authorization", format!("ApiKey {key}")))
            .insert_header(("X-Act-As-Tenant", act_as.to_string()))
            .to_request()
    };
    let own = format!("/api/v1/admin/payments/tenants/{tenant}/mollie");

    let resp = test::call_service(&app, get(ADMIN_KEY, &tenant, own.clone())).await;
    let st = resp.status();
    let raw = test::read_body(resp).await;
    let text = String::from_utf8_lossy(&raw).to_string();
    assert_eq!(st, 200, "{text}");
    assert!(
        !text.contains(SECRET),
        "the stored secret was returned: {text}"
    );
    let body: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["provider"], "mollie");
    assert_eq!(body["enabled"], true);
    assert_eq!(body["has_secret_key"], true);
    assert_eq!(body["webhook_configured"], false);
    assert_eq!(body["notification_url"], url.as_str());

    // Another tenant's session: refused before anything is read.
    let resp = test::call_service(&app, get(ADMIN_KEY, &stranger, own.clone())).await;
    assert_eq!(resp.status(), 403, "a session for another tenant read it");
    // A key with no admin tier and no product: refused.
    let resp = test::call_service(&app, get(STD_KEY, &tenant, own.clone())).await;
    assert_eq!(resp.status(), 403);
    // Not configured: 404, never the engine owner's own row.
    let resp = test::call_service(
        &app,
        get(
            ADMIN_KEY,
            &tenant,
            format!("/api/v1/admin/payments/tenants/{tenant}/stripe"),
        ),
    )
    .await;
    assert_eq!(resp.status(), 404);
    let resp = test::call_service(
        &app,
        get(
            ADMIN_KEY,
            &tenant,
            format!("/api/v1/admin/payments/tenants/{tenant}/no-such-provider"),
        ),
    )
    .await;
    assert_eq!(resp.status(), 400);
}

// ---------------------------------------------------------------------------
// A tenant's signing key and payment accounts belong to no product
// ---------------------------------------------------------------------------

const TENANT_PRODUCT_KEY: &str = "product-key-for-the-tenant-route-tests";
const OWNER_BOUND_ADMIN: &str = "admin-bound-to-the-products-owner";

/// A product, its slug, and a state holding a key confined to it plus an admin
/// key bound to the product's owner.
async fn product_and_scoped_keys(owner: &str) -> (AppState, String, String) {
    let admin_state = admin_test_state_with(|_| {}).await;
    let admin_app = test::init_service(create_router(web::Data::new(admin_state))).await;
    let (product_id, _endpoint) = product_with_endpoint(&admin_app, owner).await;
    let req = test::TestRequest::get()
        .uri(&format!("/api/v1/products/{product_id}"))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .to_request();
    let body: serde_json::Value =
        test::read_body_json(test::call_service(&admin_app, req).await).await;
    let slug = body["slug"].as_str().expect("slug").to_string();

    let (slug_for_key, owner_for_key) = (slug.clone(), owner.to_string());
    let state = admin_test_state_with(move |cfg| {
        cfg.api_keys
            .product_keys
            .push(format!("{TENANT_PRODUCT_KEY}:{slug_for_key}"));
        cfg.api_keys.keys.push(OWNER_BOUND_ADMIN.to_string());
        cfg.api_keys.admin_keys.push(OWNER_BOUND_ADMIN.to_string());
        cfg.api_keys
            .key_tenants
            .insert(OWNER_BOUND_ADMIN.to_string(), owner_for_key);
        cfg.api_keys.normalize();
    })
    .await;
    (state, product_id, slug)
}

/// The key confined to product A names vendor B in `X-Act-As-Tenant` and tries
/// every tenant route B has. Each one is refused before anything is read or
/// written, and B's settings are what they were.
#[tokio::test]
#[serial]
async fn a_product_key_cannot_touch_another_tenants_signing_key_or_payment_accounts() {
    let sfx = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let vendor_a = format!("vendor-a-{sfx}");
    let vendor_b = format!("vendor-b-{sfx}");
    let (state, _product, _slug) = product_and_scoped_keys(&vendor_a).await;
    let pool = state.db.as_ref().clone();
    sawabona_core::db::repositories::upsert_tenant_provider_config(
        &pool,
        sawabona_core::services::payments::PaymentProvider::Mollie,
        &vendor_b,
        true,
        "vendor-b-secret-ciphertext",
        None,
        None,
    )
    .await
    .expect("seed vendor B's mollie account");
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let call =
        |method: &str, path: String, key: &str, act_as: &str, body: Option<serde_json::Value>| {
            let mut req = match method {
                "GET" => test::TestRequest::get(),
                "PUT" => test::TestRequest::put(),
                "DELETE" => test::TestRequest::delete(),
                _ => unreachable!(),
            }
            .uri(&path)
            .insert_header(("Authorization", format!("ApiKey {key}")))
            .insert_header(("X-Act-As-Tenant", act_as.to_string()));
            if let Some(b) = body {
                req = req.set_json(b);
            }
            req.to_request()
        };
    let signing = format!("/api/v1/admin/signing-key/tenants/{vendor_b}");
    let attempts: Vec<(&str, String, Option<serde_json::Value>)> = vec![
        ("PUT", signing.clone(), Some(json!({ "kid": "stolen-kid" }))),
        ("DELETE", signing.clone(), None),
        ("GET", signing.clone(), None),
        (
            "PUT",
            format!("/api/v1/admin/payments/tenants/{vendor_b}/stripe"),
            Some(json!({ "api_key": "sk_test_attacker" })),
        ),
        (
            "DELETE",
            format!("/api/v1/admin/payments/tenants/{vendor_b}/mollie"),
            None,
        ),
        (
            "GET",
            format!("/api/v1/admin/payments/tenants/{vendor_b}/mollie"),
            None,
        ),
        (
            "GET",
            format!("/api/v1/admin/payments/tenants/{vendor_b}"),
            None,
        ),
        (
            "PUT",
            format!("/api/v1/admin/branding/tenants/{vendor_b}"),
            Some(json!({ "display_name": "Not Vendor B" })),
        ),
    ];
    for (method, path, body) in attempts {
        let resp = test::call_service(
            &app,
            call(method, path.clone(), TENANT_PRODUCT_KEY, &vendor_b, body),
        )
        .await;
        assert_eq!(
            resp.status(),
            403,
            "a product key reached {method} {path} by naming the tenant"
        );
    }

    // Nothing moved: B still signs under the engine's key, and its account is
    // still there.
    let resp = test::call_service(
        &app,
        call("GET", signing.clone(), ADMIN_KEY, &vendor_b, None),
    )
    .await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["signed_by"], "engine", "{body}");
    let resp = test::call_service(
        &app,
        call(
            "GET",
            format!("/api/v1/admin/payments/tenants/{vendor_b}/mollie"),
            ADMIN_KEY,
            &vendor_b,
            None,
        ),
    )
    .await;
    assert_eq!(resp.status(), 200, "vendor B's account was removed");

    // The ISV console's path keeps working: an ADMIN key narrowing itself to
    // the tenant it configures.
    let resp = test::call_service(
        &app,
        call(
            "PUT",
            signing.clone(),
            ADMIN_KEY,
            &vendor_b,
            Some(json!({ "kid": "vendor-b-1" })),
        ),
    )
    .await;
    let st = resp.status();
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(st, 200, "an admin acting for the tenant: {body}");
    assert_eq!(body["signed_by"], "tenant");
    // And an admin narrowed to ANOTHER tenant is refused.
    let resp = test::call_service(
        &app,
        call("DELETE", signing.clone(), ADMIN_KEY, &vendor_a, None),
    )
    .await;
    assert_eq!(
        resp.status(),
        403,
        "an admin narrowed to vendor A cleared vendor B's key"
    );
    let resp = test::call_service(&app, call("DELETE", signing, ADMIN_KEY, &vendor_b, None)).await;
    assert_eq!(resp.status(), 200);
}

/// Moving a product to another owner: only an admin key restricted to no
/// tenant. A product key may still edit its product — just not give it away.
#[tokio::test]
#[serial]
async fn only_an_unrestricted_admin_moves_a_product_between_tenants() {
    let sfx = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let owner = format!("owner-{sfx}");
    let (state, product_id, _slug) = product_and_scoped_keys(&owner).await;
    let pool = state.db.as_ref().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let patch = |key: &str, body: serde_json::Value| {
        test::TestRequest::patch()
            .uri(&format!("/api/v1/products/{product_id}"))
            .insert_header(("Authorization", format!("ApiKey {key}")))
            .set_json(body)
            .to_request()
    };
    let owner_of = |pool: sqlx::PgPool, id: String| async move {
        sawabona_core::db::repositories::ProductRepository::get_by_id(
            &pool,
            uuid::Uuid::parse_str(&id).unwrap(),
        )
        .await
        .unwrap()
        .unwrap()
        .tenant_id
    };

    // The product's own key, no act-as header: may rename, may not give away.
    let resp = test::call_service(
        &app,
        patch(
            TENANT_PRODUCT_KEY,
            json!({ "name": format!("renamed-{sfx}") }),
        ),
    )
    .await;
    assert_eq!(resp.status(), 200, "a product key edits its own product");
    let resp = test::call_service(
        &app,
        patch(
            TENANT_PRODUCT_KEY,
            json!({ "tenant_id": format!("thief-{sfx}") }),
        ),
    )
    .await;
    assert_eq!(resp.status(), 403, "a product key reassigned its product");
    assert_eq!(owner_of(pool.clone(), product_id.clone()).await, owner);

    // An admin bound to the owner: elevated, but restricted to one tenant.
    let resp = test::call_service(
        &app,
        patch(
            OWNER_BOUND_ADMIN,
            json!({ "tenant_id": format!("elsewhere-{sfx}") }),
        ),
    )
    .await;
    assert_eq!(
        resp.status(),
        403,
        "a tenant-bound admin gave its product away"
    );
    assert_eq!(owner_of(pool.clone(), product_id.clone()).await, owner);

    // The operator, unrestricted: the correction this field exists for.
    let new_owner = format!("corrected-{sfx}");
    let resp = test::call_service(&app, patch(ADMIN_KEY, json!({ "tenant_id": new_owner }))).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(owner_of(pool, product_id).await, new_owner);
}

/// Putting a package on sale opens the package index to a product's licences,
/// so only an admin key restricted to no tenant writes the list, and only it
/// reads the registry the index is served from. A switched-off product opens
/// nothing.
#[tokio::test]
#[serial]
async fn only_an_unrestricted_admin_puts_a_package_on_sale() {
    let sfx = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let owner = format!("owner-{sfx}");
    let (state, product_id, slug) = product_and_scoped_keys(&owner).await;
    let pool = state.db.as_ref().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let patch = |key: &str, body: serde_json::Value| {
        test::TestRequest::patch()
            .uri(&format!("/api/v1/products/{product_id}"))
            .insert_header(("Authorization", format!("ApiKey {key}")))
            .set_json(body)
            .to_request()
    };
    let registry = |key: &str| {
        test::TestRequest::get()
            .uri("/api/v1/packages")
            .insert_header(("Authorization", format!("ApiKey {key}")))
            .to_request()
    };
    let packages_of = |pool: sqlx::PgPool, id: String| async move {
        sawabona_core::db::repositories::ProductRepository::get_by_id(
            &pool,
            uuid::Uuid::parse_str(&id).unwrap(),
        )
        .await
        .unwrap()
        .unwrap()
        .packages
    };
    let package = format!("std-{sfx}-pro");

    for key in [TENANT_PRODUCT_KEY, OWNER_BOUND_ADMIN] {
        let resp = test::call_service(&app, patch(key, json!({ "packages": [package] }))).await;
        assert_eq!(resp.status(), 403, "{key} put a package on sale");
        let resp = test::call_service(&app, registry(key)).await;
        assert_eq!(resp.status(), 403, "{key} read the package registry");
    }
    assert!(packages_of(pool.clone(), product_id.clone())
        .await
        .is_empty());

    let resp = test::call_service(
        &app,
        patch(ADMIN_KEY, json!({ "packages": ["-not-a-name"] })),
    )
    .await;
    assert_eq!(resp.status(), 400, "a name pip would refuse was stored");

    // Stored canonical, once, sorted: what the gateway compares against.
    let spelled = format!("Std_{sfx}.PRO");
    let other = format!("a-{sfx}");
    let resp = test::call_service(
        &app,
        patch(ADMIN_KEY, json!({ "packages": [spelled, package, other] })),
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        packages_of(pool.clone(), product_id.clone()).await,
        vec![other.clone(), package.clone()]
    );

    let body: serde_json::Value =
        test::read_body_json(test::call_service(&app, registry(ADMIN_KEY)).await).await;
    assert_eq!(body["packages"][&package], json!([slug]));

    // Switched off, the product opens nothing.
    let resp = test::call_service(&app, patch(ADMIN_KEY, json!({ "is_active": false }))).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value =
        test::read_body_json(test::call_service(&app, registry(ADMIN_KEY)).await).await;
    assert!(
        body["packages"].get(&package).is_none(),
        "an inactive product opened {package}"
    );

    // And `[]` takes every package off sale.
    let resp = test::call_service(&app, patch(ADMIN_KEY, json!({ "packages": [] }))).await;
    assert_eq!(resp.status(), 200);
    assert!(packages_of(pool, product_id).await.is_empty());
}

/// Whether a product is on is the billing kill-switch's flag. The product's own
/// key may still edit the product, but not switch it on or off; the owner's
/// admin may, except to undo what billing did; the operator may do both.
#[tokio::test]
#[serial]
async fn only_an_admin_switches_a_product_on_or_off_and_only_the_operator_undoes_billing() {
    let sfx = &uuid::Uuid::new_v4().simple().to_string()[..10];
    let owner = format!("owner-{sfx}");
    let (state, product_id, _slug) = product_and_scoped_keys(&owner).await;
    let pool = state.db.as_ref().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let id = uuid::Uuid::parse_str(&product_id).unwrap();
    let patch = |key: &str, body: serde_json::Value| {
        test::TestRequest::patch()
            .uri(&format!("/api/v1/products/{product_id}"))
            .insert_header(("Authorization", format!("ApiKey {key}")))
            .set_json(body)
            .to_request()
    };
    let state_of = |pool: sqlx::PgPool| async move {
        sqlx::query_as::<_, (bool, bool)>(
            "SELECT is_active, deactivated_by_billing FROM products WHERE id = $1",
        )
        .bind(id)
        .fetch_one(&pool)
        .await
        .unwrap()
    };

    // The billing kill-switch turns the owner's products off.
    sawabona_core::db::repositories::deactivate_tenant_products_for_billing(&pool, &owner)
        .await
        .unwrap();
    assert_eq!(state_of(pool.clone()).await, (false, true));

    // The product key: refused either way, and nothing changes.
    for active in [true, false] {
        let resp = test::call_service(
            &app,
            patch(TENANT_PRODUCT_KEY, json!({ "is_active": active })),
        )
        .await;
        assert_eq!(resp.status(), 403, "a product key set is_active={active}");
    }
    assert_eq!(state_of(pool.clone()).await, (false, true));
    // Nor smuggled in beside a field it may edit.
    let resp = test::call_service(
        &app,
        patch(
            TENANT_PRODUCT_KEY,
            json!({ "name": format!("x-{sfx}"), "is_active": true }),
        ),
    )
    .await;
    assert_eq!(resp.status(), 403);
    assert_eq!(state_of(pool.clone()).await, (false, true));
    // Its other fields stay its own, and editing them leaves the switch alone.
    let resp = test::call_service(
        &app,
        patch(
            TENANT_PRODUCT_KEY,
            json!({ "name": format!("renamed-{sfx}") }),
        ),
    )
    .await;
    assert_eq!(resp.status(), 200, "a product key edits its own product");
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["is_active"], false, "{body}");
    assert_eq!(state_of(pool.clone()).await, (false, true));

    // The owner's own admin: it is the publisher the switch acts against.
    let resp =
        test::call_service(&app, patch(OWNER_BOUND_ADMIN, json!({ "is_active": true }))).await;
    assert_eq!(
        resp.status(),
        403,
        "the owner undid the billing kill-switch"
    );
    assert_eq!(state_of(pool.clone()).await, (false, true));

    // The operator may; a hand-made decision replaces the billing one.
    let resp = test::call_service(&app, patch(ADMIN_KEY, json!({ "is_active": true }))).await;
    assert_eq!(resp.status(), 200);
    let body: serde_json::Value = test::read_body_json(resp).await;
    assert_eq!(body["is_active"], true, "{body}");
    assert_eq!(state_of(pool.clone()).await, (true, false));

    // A product nobody's billing touched: the owner's admin retires and
    // restores it.
    let resp = test::call_service(
        &app,
        patch(OWNER_BOUND_ADMIN, json!({ "is_active": false })),
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(state_of(pool.clone()).await, (false, false));
    let resp =
        test::call_service(&app, patch(OWNER_BOUND_ADMIN, json!({ "is_active": true }))).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(state_of(pool.clone()).await, (true, false));

    // The same switch, then retired by hand: the next payment leaves it off.
    sawabona_core::db::repositories::deactivate_tenant_products_for_billing(&pool, &owner)
        .await
        .unwrap();
    let resp = test::call_service(&app, patch(ADMIN_KEY, json!({ "is_active": false }))).await;
    assert_eq!(resp.status(), 200);
    sawabona_core::db::repositories::reactivate_tenant_products_for_billing(&pool, &owner)
        .await
        .unwrap();
    assert_eq!(
        state_of(pool).await,
        (false, false),
        "a payment brought back a product an operator retired"
    );
}
