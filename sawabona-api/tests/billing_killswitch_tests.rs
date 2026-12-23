//! The billing kill-switch, against a real database.
//!
//! The scenario these tests exist for: an ISV stops paying for the platform and
//! their products must stop being protected *immediately*. That is one flag
//! upstream — `products.is_active` — which license validation already refuses
//! on. What is exercised here is that flipping it (a) actually stops the
//! licenses of that ISV's products, (b) touches nobody else's, and (c) can be
//! undone when they pay again without resurrecting a product an operator
//! deliberately retired.
//!
//! Runs against the PostgreSQL configured by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here.

use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{
    deactivate_tenant_products_for_billing, licenses_for_subscription,
    reactivate_tenant_products_for_billing, record_license_subscription,
    suspend_license_for_billing, LicenseRepository, PlanRepository, ProductRepository,
};
use sawabona_core::models::{License, Plan, Product};
use sawabona_core::services::LicenseService;
use sqlx::{Pool, Postgres};
use uuid::Uuid;

mod common;

/// A migrated pool.
///
/// Each `#[tokio::test]` gets its own runtime, so a pool cannot be shared
/// between them (it dies with the runtime that built it). Migrations are
/// idempotent but not safe to RACE — concurrent `CREATE INDEX IF NOT EXISTS`
/// collide in the catalog — so they run under a Postgres advisory lock.
async fn pool() -> Pool<Postgres> {
    const MIGRATION_LOCK: i64 = 0x5A_11_10_C0;

    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());

    // The shared test database keeps every product every run created, so the

    // per-tenant cap fills up over time; it is not what these tests check.

    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    let pool = create_pool(&config.database)
        .await
        .expect("Failed to connect to the test database");

    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&pool)
        .await
        .expect("take migration lock");
    let migrated = sawabona_core::db::migrations::run_migrations(&pool).await;
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&pool)
        .await
        .expect("release migration lock");
    migrated.expect("migrations");
    pool
}

/// A product owned by `tenant`, plus one plan and one active license under it.
/// Returns (product_id, license).
async fn seed_product_with_license(
    pool: &Pool<Postgres>,
    tenant: &str,
    slug: &str,
) -> (Uuid, License) {
    let product = Product::with_tenant(
        tenant.to_string(),
        format!("Product {slug}"),
        slug.to_string(),
        "1.0.0".to_string(),
    );
    ProductRepository::create(pool, &product)
        .await
        .expect("create product");

    let mut plan = Plan::new(format!("Plan {slug}"), product.id, "starter", 0);
    plan.max_devices = Some(3);
    PlanRepository::create(pool, &plan)
        .await
        .expect("create plan");

    let license = License::with_tenant(
        tenant.to_string(),
        &format!("saw_{slug}_test_{}", Uuid::new_v4().simple()),
        product.id,
        plan.id,
        3,
        365,
    );
    LicenseRepository::create(pool, &license)
        .await
        .expect("create license");
    (product.id, license)
}

/// Re-read a license from the database.
///
/// `validate_simple` judges the License VALUE it is handed, so a struct held
/// from before a suspension still says `Active`. Production always loads the
/// row first (the validate handler fetches by key); the tests must do the same
/// or they would assert against a stale copy.
async fn reload(pool: &Pool<Postgres>, id: Uuid) -> License {
    LicenseRepository::get_by_id(pool, id)
        .await
        .expect("reload license")
        .expect("license still exists")
}

/// Unique per run so concurrent runs (and reruns) never collide.
fn tag() -> String {
    format!("{}", Uuid::new_v4().simple())[..12].to_string()
}

#[tokio::test]
async fn deactivating_an_isvs_products_stops_their_customers_licenses() {
    let pool = pool().await;
    let t = tag();
    let isv = format!("isv-{t}");
    let other_isv = format!("other-{t}");

    let (isv_product, isv_license) =
        seed_product_with_license(&pool, &isv, &format!("p-isv-{t}")).await;
    let (_other_product, other_license) =
        seed_product_with_license(&pool, &other_isv, &format!("p-other-{t}")).await;

    let service = LicenseService::new(pool.clone());

    // Before: both licenses validate.
    assert!(
        service.validate_simple(&isv_license, None).await.is_valid,
        "the ISV's customer license must be valid while the ISV pays",
    );

    // The ISV stops paying.
    let n = deactivate_tenant_products_for_billing(&pool, &isv)
        .await
        .expect("kill-switch");
    assert_eq!(n, 1, "exactly the ISV's product should be deactivated");

    // After: their customer's license no longer validates …
    let verdict = service.validate_simple(&isv_license, None).await;
    assert!(
        !verdict.is_valid,
        "an unpaid ISV's product must stop being protected; got: {}",
        verdict.message,
    );
    // … and nobody else is affected.
    assert!(
        service.validate_simple(&other_license, None).await.is_valid,
        "another ISV's licenses must be untouched by this ISV's cut-off",
    );

    // Paying again restores exactly what the switch turned off.
    let restored = reactivate_tenant_products_for_billing(&pool, &isv)
        .await
        .expect("reactivate");
    assert_eq!(restored, 1);
    assert!(
        service.validate_simple(&isv_license, None).await.is_valid,
        "the license must work again once the ISV pays",
    );

    let _ = sqlx::query("DELETE FROM products WHERE id = $1")
        .bind(isv_product)
        .execute(&pool)
        .await;
}

#[tokio::test]
async fn reactivation_leaves_a_deliberately_retired_product_retired() {
    let pool = pool().await;
    let t = tag();
    let isv = format!("isv-{t}");

    let (billing_product, _) = seed_product_with_license(&pool, &isv, &format!("p-live-{t}")).await;
    let (retired_product, retired_license) =
        seed_product_with_license(&pool, &isv, &format!("p-retired-{t}")).await;

    // An operator retires one product by hand — nothing to do with billing.
    sqlx::query("UPDATE products SET is_active = FALSE WHERE id = $1")
        .bind(retired_product)
        .execute(&pool)
        .await
        .expect("manual retire");

    // The ISV then lapses: only the still-live product is cut off by billing.
    let n = deactivate_tenant_products_for_billing(&pool, &isv)
        .await
        .expect("kill-switch");
    assert_eq!(n, 1, "an already-inactive product must not be touched");

    // They pay again.
    let restored = reactivate_tenant_products_for_billing(&pool, &isv)
        .await
        .expect("reactivate");
    assert_eq!(restored, 1, "only the billing-deactivated product returns");

    let service = LicenseService::new(pool.clone());
    assert!(
        !service
            .validate_simple(&retired_license, None)
            .await
            .is_valid,
        "a product retired by an operator must stay retired through a billing cycle",
    );

    for id in [billing_product, retired_product] {
        let _ = sqlx::query("DELETE FROM products WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await;
    }
}

#[tokio::test]
async fn a_cancelled_subscription_only_reaches_the_license_it_paid_for() {
    let pool = pool().await;
    let t = tag();
    let tenant = format!("cust-{t}");

    let (product_a, paid_license) =
        seed_product_with_license(&pool, &tenant, &format!("a-{t}")).await;
    let (product_b, other_license) =
        seed_product_with_license(&pool, &tenant, &format!("b-{t}")).await;

    let subscription = format!("sub_{t}");
    record_license_subscription(&pool, paid_license.id, "Stripe", "@owner", &subscription)
        .await
        .expect("link");

    let found = licenses_for_subscription(&pool, "Stripe", "@owner", &subscription)
        .await
        .expect("lookup");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].license_id, paid_license.id);

    assert!(suspend_license_for_billing(&pool, paid_license.id)
        .await
        .expect("suspend"));
    // Replay (a provider redelivery) must be a no-op, not a second effect.
    assert!(
        !suspend_license_for_billing(&pool, paid_license.id)
            .await
            .expect("suspend replay"),
        "suspending twice must report no change",
    );

    let service = LicenseService::new(pool.clone());
    let suspended = reload(&pool, paid_license.id).await;
    assert!(
        !service.validate_simple(&suspended, None).await.is_valid,
        "the cancelled subscription's license must stop validating",
    );
    assert!(
        service.validate_simple(&other_license, None).await.is_valid,
        "cancelling one subscription must not touch a product the customer still pays for",
    );

    for id in [product_a, product_b] {
        let _ = sqlx::query("DELETE FROM products WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await;
    }
}

#[tokio::test]
async fn a_revoked_license_is_not_softened_by_a_cancellation() {
    let pool = pool().await;
    let t = tag();
    let tenant = format!("rev-{t}");
    let (product, license) = seed_product_with_license(&pool, &tenant, &format!("r-{t}")).await;

    sqlx::query("UPDATE licenses SET status = 'revoked' WHERE id = $1")
        .bind(license.id)
        .execute(&pool)
        .await
        .expect("revoke");

    assert!(
        !suspend_license_for_billing(&pool, license.id)
            .await
            .expect("suspend"),
        "a revoked license must not be moved into the milder 'suspended' state",
    );
    let status: String = sqlx::query_scalar("SELECT status FROM licenses WHERE id = $1")
        .bind(license.id)
        .fetch_one(&pool)
        .await
        .expect("status");
    assert_eq!(status, "revoked");

    let _ = sqlx::query("DELETE FROM products WHERE id = $1")
        .bind(product)
        .execute(&pool)
        .await;
}

#[tokio::test]
async fn suspension_is_scoped_to_the_recorded_provider() {
    // Subscription ids are only unique within a provider; a lookup that ignored
    // the provider could cut off an unrelated customer on another PSP.
    let pool = pool().await;
    let t = tag();
    let tenant = format!("prov-{t}");
    let (product, license) = seed_product_with_license(&pool, &tenant, &format!("pv-{t}")).await;

    let subscription = format!("sub_{t}");
    record_license_subscription(&pool, license.id, "Stripe", "@owner", &subscription)
        .await
        .expect("link");

    let found = licenses_for_subscription(&pool, "Paddle", "@owner", &subscription)
        .await
        .expect("lookup");
    assert!(
        found.is_empty(),
        "the same id under another provider must not resolve to this license",
    );

    let _ = sqlx::query("DELETE FROM products WHERE id = $1")
        .bind(product)
        .execute(&pool)
        .await;
}

// ---------------------------------------------------------------------------
// Through the routes an SDK and the package gate actually call
// ---------------------------------------------------------------------------
//
// The tests above prove the flag and the service. The flag was checked by
// `LicenseService::validate_simple`, which no HTTP route calls: `/validate`,
// the package entitlement, the offline token and the key lookup all answered
// for a product that had been switched off. These drive the router.

mod through_the_routes {
    use actix_web::{test, web};
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine as _;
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
    use sawabona_core::db::repositories::{
        deactivate_tenant_products_for_billing, reactivate_tenant_products_for_billing,
    };
    use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};

    const ADMIN_KEY: &str = "killswitch-admin-key";

    async fn state() -> AppState {
        let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
        // The shared test database keeps every product every run created, so the
        // per-tenant cap fills up over time; it is not what these tests check.
        config.catalog.max_products_per_tenant = Some(usize::MAX);
        if let Ok(url) =
            std::env::var("DATABASE_URL").or_else(|_| std::env::var("SAWABONA_DATABASE__URL"))
        {
            config.database.url = url;
        }
        super::common::assert_disposable(&config.database.url);
        config.api_keys.keys = vec![ADMIN_KEY.to_string()];
        config.api_keys.admin_keys = vec![ADMIN_KEY.to_string()];
        config.catalog.signing_key_b64 = Some(B64.encode([11u8; 32]));
        let db = create_pool(&config.database).await.expect("test DB");
        let tenant_service = Arc::new(TenantService::new(config.tenancy.default_tenant.clone()));
        let jwt_secret = Arc::new(config.jwt.secret.clone());
        let api_keys = Arc::new(config.api_keys.keys.clone());
        let admin_keys = Arc::new(config.api_keys.admin_keys.clone());
        AppState {
            config: Arc::new(config),
            db: Arc::new(db),
            ip_whitelist: Arc::new(IpWhitelist::new(false)),
            totp_manager: Arc::new(
                TotpManager::new(
                    "JBSWY3DPEBLW64TMMQ======".to_string(),
                    "sawabona".to_string(),
                    "Sawabona".to_string(),
                )
                .expect("TOTP init"),
            ),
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

    /// The proof a client computes for a challenge, as the SDKs do.
    fn proof_for(
        key: &str,
        device: &str,
        challenge_id: &str,
        seed: u64,
        ops: &[serde_json::Value],
    ) -> String {
        let code_hash = sawabona_core::crypto::sha256_hex(b"geometric_proof_core");
        let info = format!("{}:{}:{}", device, code_hash, challenge_id);
        let bootstrap =
            sawabona_core::crypto::derive_key(key.as_bytes(), info.as_bytes(), 32).unwrap();
        let target_set = sawabona_core::proof::derive_target_set(&bootstrap, challenge_id);
        let collection = sawabona_core::targets::resolve_collection(target_set).unwrap();
        let figure =
            sawabona_core::proof::derive_figure_index(&bootstrap, challenge_id, collection.count());
        let descriptor =
            sawabona_core::proof::figure_descriptor(collection.as_ref(), figure).unwrap();
        let proof_key =
            sawabona_core::proof::derive_proof_key(&bootstrap, challenge_id, &descriptor);
        let mut data = Vec::new();
        data.extend_from_slice(&seed.to_le_bytes());
        data.extend_from_slice(challenge_id.as_bytes());
        for op in ops {
            let op_json = serde_json::to_string(op).unwrap();
            data.extend_from_slice(&sawabona_core::crypto::hmac_sha256(
                &proof_key,
                op_json.as_bytes(),
            ));
        }
        B64.encode(sawabona_core::crypto::hmac_sha256(&proof_key, &data))
    }

    /// A vendor's product, plan and licence, made through the routes.
    /// Returns (product slug, licence id, licence key).
    async fn vendor_with_licence<S, B>(app: &S, vendor: &str) -> (String, String, String)
    where
        S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        >,
        B: actix_web::body::MessageBody,
    {
        let sfx = uuid::Uuid::new_v4().simple().to_string();
        let slug = format!("ks-{}", &sfx[..10]);
        let post = |uri: &str, body: serde_json::Value| {
            test::TestRequest::post()
                .uri(uri)
                .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
                .insert_header(("X-Tenant-Id", vendor.to_string()))
                .set_json(body)
                .to_request()
        };
        let resp = test::call_service(
            app,
            post(
                "/api/v1/products",
                json!({ "name": slug, "slug": slug, "version": "1.0",
                        "key_slug": format!("ks{}", &sfx[..6]) }),
            ),
        )
        .await;
        assert!(resp.status().is_success(), "product: {}", resp.status());
        let product: serde_json::Value = test::read_body_json(resp).await;
        let resp = test::call_service(
            app,
            post(
                "/api/v1/plans",
                json!({ "name": "Pro", "product_id": product["id"], "tier": "pro",
                        "price_monthly": 999, "max_devices": 3 }),
            ),
        )
        .await;
        assert!(resp.status().is_success(), "plan: {}", resp.status());
        let plan: serde_json::Value = test::read_body_json(resp).await;
        let resp = test::call_service(
            app,
            post(
                "/api/v1/licenses",
                json!({ "product_id": product["id"], "plan_id": plan["id"],
                        "max_activations": 3, "duration_days": 365 }),
            ),
        )
        .await;
        assert!(resp.status().is_success(), "licence: {}", resp.status());
        let lic: serde_json::Value = test::read_body_json(resp).await;
        (
            slug,
            lic["id"].as_str().unwrap().to_string(),
            lic["key"].as_str().unwrap().to_string(),
        )
    }

    /// One challenge, answered, posted to `uri` with `extra` merged in.
    async fn prove_to<S, B>(
        app: &S,
        uri: &str,
        key: &str,
        slug: &str,
        extra: serde_json::Value,
    ) -> (u16, serde_json::Value)
    where
        S: actix_web::dev::Service<
            actix_http::Request,
            Response = actix_web::dev::ServiceResponse<B>,
            Error = actix_web::Error,
        >,
        B: actix_web::body::MessageBody,
    {
        let device = "killswitch-device-0001";
        let req = test::TestRequest::post()
            .uri("/api/v1/geometric-proof/challenge")
            .set_json(json!({ "license_key": key, "product_slug": slug, "device_hash": device }))
            .to_request();
        let resp = test::call_service(app, req).await;
        assert!(resp.status().is_success(), "challenge: {}", resp.status());
        let ch: serde_json::Value = test::read_body_json(resp).await;
        let cid = ch["challenge_id"].as_str().unwrap().to_string();
        let proof = proof_for(
            key,
            device,
            &cid,
            ch["seed"].as_u64().unwrap(),
            ch["ops"].as_array().unwrap(),
        );
        let mut body = json!({
            "license_key": key,
            "proof": { "challenge_id": cid, "proof": proof },
            "device_fingerprint": device,
        });
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let req = test::TestRequest::post()
            .uri(uri)
            .set_json(body)
            .to_request();
        let resp = test::call_service(app, req).await;
        let status = resp.status().as_u16();
        let raw = test::read_body(resp).await;
        (
            status,
            serde_json::from_slice(&raw).unwrap_or(serde_json::Value::Null),
        )
    }

    #[actix_web::test]
    #[serial]
    async fn a_switched_off_product_stops_validation_packages_and_lookup_and_nobody_elses() {
        let state = state().await;
        let pool = state.db.as_ref().clone();
        let app = test::init_service(create_router(web::Data::new(state))).await;
        let tag = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let (vendor_a, vendor_b) = (format!("ks-a-{tag}"), format!("ks-b-{tag}"));
        let (slug_a, id_a, key_a) = vendor_with_licence(&app, &vendor_a).await;
        let (slug_b, _id_b, key_b) = vendor_with_licence(&app, &vendor_b).await;

        // Before: both validate.
        let (st, body) = prove_to(
            &app,
            "/api/v1/licenses/validate",
            &key_a,
            &slug_a,
            json!({}),
        )
        .await;
        assert_eq!(st, 200, "vendor A before the switch: {body}");

        // Vendor A stops paying.
        assert_eq!(
            deactivate_tenant_products_for_billing(&pool, &vendor_a)
                .await
                .unwrap(),
            1
        );

        // The SDK's validation is refused, with the code.
        let (st, body) = prove_to(
            &app,
            "/api/v1/licenses/validate",
            &key_a,
            &slug_a,
            json!({}),
        )
        .await;
        assert_eq!(st, 400, "a switched-off product validated: {body}");
        assert_eq!(body["reason"], "product_deactivated", "{body}");

        // So is the package entitlement.
        let (st, body) = prove_to(
            &app,
            "/api/v1/licenses/package-entitlement",
            &key_a,
            &slug_a,
            json!({ "package": "some-package" }),
        )
        .await;
        assert_eq!(
            st, 400,
            "a switched-off product got a package grant: {body}"
        );
        assert_eq!(body["reason"], "product_deactivated", "{body}");

        // And the offline token, which would keep it working with no server.
        let req = test::TestRequest::post()
            .uri(&format!("/api/v1/licenses/{id_a}/offline-token"))
            .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
            .to_request();
        let resp = test::call_service(&app, req).await;
        let st = resp.status().as_u16();
        let body: serde_json::Value = test::read_body_json(resp).await;
        assert_eq!(
            st, 400,
            "a switched-off product got an offline token: {body}"
        );
        assert_eq!(body["reason"], "product_deactivated");

        // The package gate reads `is_active` off the key lookup.
        let lookup = |key: &str| {
            test::TestRequest::post()
                .uri("/api/v1/licenses/key/lookup")
                .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
                .set_json(json!({ "license_key": key }))
                .to_request()
        };
        let body: serde_json::Value =
            test::read_body_json(test::call_service(&app, lookup(&key_a)).await).await;
        assert_eq!(body["is_active"], false, "{body}");
        assert_eq!(body["product_active"], false, "{body}");
        assert_eq!(
            body["status"], "active",
            "the licence itself is untouched: {body}"
        );

        // Vendor B is untouched on every one of them.
        let (st, body) = prove_to(
            &app,
            "/api/v1/licenses/validate",
            &key_b,
            &slug_b,
            json!({}),
        )
        .await;
        assert_eq!(st, 200, "another vendor's licence stopped: {body}");
        let (st, body) = prove_to(
            &app,
            "/api/v1/licenses/package-entitlement",
            &key_b,
            &slug_b,
            json!({ "package": "some-package" }),
        )
        .await;
        assert_eq!(st, 200, "another vendor's package grant stopped: {body}");
        let body: serde_json::Value =
            test::read_body_json(test::call_service(&app, lookup(&key_b)).await).await;
        assert_eq!(body["is_active"], true, "{body}");
        assert_eq!(body["product_active"], true, "{body}");

        // Paying again brings A back.
        reactivate_tenant_products_for_billing(&pool, &vendor_a)
            .await
            .unwrap();
        let (st, body) = prove_to(
            &app,
            "/api/v1/licenses/validate",
            &key_a,
            &slug_a,
            json!({}),
        )
        .await;
        assert_eq!(st, 200, "vendor A after paying again: {body}");
    }
}
