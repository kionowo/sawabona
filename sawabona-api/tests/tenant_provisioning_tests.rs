//! Regression test for Comment 9: default-tenant provisioning must not run on
//! the per-request hot path.
//!
//! Before the fix, `TenantMiddlewareService::call()` invoked
//! `ensure_default_tenant()` on EVERY request. It now only resolves + stamps
//! the tenant; provisioning is a one-time startup call
//! (`sawabona_api::init` → `ensure_default_tenant`). This test drives many
//! real requests through the full middleware chain and asserts the provisioning
//! counter never advances per request.

use actix_web::{test, web};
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

mod common;

const ADMIN_KEY: &str = "provisioning-admin-key";

/// Build an AppState, returning it alongside a handle to the SAME
/// `TenantService` so the test can read the provisioning counter that the
/// middleware would (or would not) advance.
async fn state_with_tenant_service() -> (AppState, Arc<TenantService>) {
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
        .expect("TOTP init"),
    );
    let security_monitor = Arc::new(Mutex::new(SecurityMonitor::new(5, 300)));
    let tenant_service = Arc::new(TenantService::new(config.tenancy.default_tenant.clone()));
    let jwt_secret = Arc::new(config.jwt.secret.clone());
    let api_keys = Arc::new(config.api_keys.keys.clone());
    let admin_keys = Arc::new(config.api_keys.admin_keys.clone());

    let state = AppState {
        config: Arc::new(config),
        db: Arc::new(db),
        ip_whitelist,
        totp_manager,
        security_monitor,
        tenant_service: tenant_service.clone(),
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
    (state, tenant_service)
}

#[actix_web::test]
#[serial]
async fn test_ensure_default_tenant_not_called_per_request() {
    let (state, tenant_service) = state_with_tenant_service().await;

    // Fresh service: nothing provisioned yet.
    assert_eq!(
        tenant_service.provision_call_count(),
        0,
        "counter starts at zero"
    );

    // Simulate the ONE startup provisioning call `sawabona_api::init` makes.
    tenant_service
        .ensure_default_tenant()
        .await
        .expect("startup provisioning");
    assert_eq!(
        tenant_service.provision_call_count(),
        1,
        "startup provisions exactly once"
    );

    let app = test::init_service(create_router(web::Data::new(state))).await;

    // Fire a batch of requests THROUGH the tenant middleware (health needs no
    // auth; the authenticated reads exercise the auth + tenant chain too).
    for _ in 0..5 {
        let resp =
            test::call_service(&app, test::TestRequest::get().uri("/health").to_request()).await;
        assert!(
            resp.status().is_success() || resp.status().as_u16() == 503,
            "health: {}",
            resp.status()
        );

        let req = test::TestRequest::get()
            .uri("/api/v1/tenant")
            .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
            .insert_header(("X-Tenant-Id", "some-tenant"))
            .to_request();
        let _ = test::call_service(&app, req).await;

        let req = test::TestRequest::get()
            .uri("/api/v1/licenses?limit=1")
            .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
            .to_request();
        let _ = test::call_service(&app, req).await;
    }

    // The provisioning counter must NOT have advanced: the request middleware
    // resolves + stamps only, it never provisions.
    assert_eq!(
        tenant_service.provision_call_count(),
        1,
        "ensure_default_tenant must run once at startup and never per request"
    );
}
