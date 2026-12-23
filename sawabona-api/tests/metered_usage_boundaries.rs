//! Dynamic regressions for operator scope, environment isolation and UTF-8 devices.
mod common;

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
#[actix_web::test]
#[serial]
async fn routes_bind_usage_to_product_environment_subscription_and_recorded_account() {
    const PRODUCT_KEY: &str = "meter-product-key";
    const LIVE_KEY: &str = "meter-live-key";
    const TEST_KEY: &str = "meter-test-key";
    std::env::set_var("SAWABONA_ENCRYPTION_KEY", B64.encode([37u8; 32]));
    let mut state = test_state().await;
    let tenant = format!("meter-buyer-{}", Uuid::new_v4().simple());
    let account = format!("meter-collector-{}", Uuid::new_v4().simple());
    let a = seed_scope(&state, &tenant, &account, "live", None).await;
    let b = seed_scope(&state, &tenant, &account, "live", None).await;
    let test = seed_scope(&state, &tenant, &account, "test", None).await;
    let config_blob = B64.encode(
        serde_json::to_vec(
            &sawabona_core::crypto::encryption::encrypt_at_rest(b"recorded-collector-secret", None)
                .unwrap(),
        )
        .unwrap(),
    );
    sawabona_core::db::repositories::upsert_tenant_provider_config(
        state.db(),
        PaymentProvider::Stripe,
        &account,
        true,
        &config_blob,
        None,
        None,
    )
    .await
    .unwrap();
    let probe = Probe {
        ledger: Arc::new(Mutex::new(Ledger::default())),
        retry: true,
    };
    sawabona_core::services::payments::registry::get_provider_registry_mut()
        .register(Arc::new(ProbeFactory(probe.clone())));
    let mut config = (*state.config).clone();
    config
        .api_keys
        .keys
        .extend([PRODUCT_KEY, LIVE_KEY, TEST_KEY].map(str::to_string));
    config
        .api_keys
        .product_keys
        .push(format!("{PRODUCT_KEY}:{}", a.product_slug));
    config.api_keys.test_keys.push(TEST_KEY.into());
    for key in [PRODUCT_KEY, LIVE_KEY, TEST_KEY] {
        config
            .api_keys
            .key_tenants
            .insert(key.into(), tenant.clone());
    }
    config.rate_limit.enabled = false;
    state.api_keys = Arc::new(config.api_keys.keys.clone());
    state.config = Arc::new(config);
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    for path in [
        "/api/v1/subscription/usage",
        "/api/v1/subscription/usage/settle",
    ] {
        for (key, scope) in [(PRODUCT_KEY, &b), (TEST_KEY, &a), (LIVE_KEY, &test)] {
            let req=test::TestRequest::post().uri(path).insert_header(("Authorization",format!("ApiKey {key}")))
                .set_json(json!({"tenant":tenant,"provider":"stripe","subscription_ref":scope.subscription_ref,
                    "product":scope.product_slug,"meter":"entries","period":"2026-10","quantity":99,"block_size":1})).to_request();
            assert_eq!(
                test::call_service(&app, req).await.status(),
                403,
                "{path} crossed a scope"
            );
        }
    }
    let req = test::TestRequest::post()
        .uri("/api/v1/subscription/usage")
        .insert_header(("Authorization", format!("ApiKey {LIVE_KEY}")))
        .set_json(json!({"tenant":tenant,"meter":"entries","period":"2026-10","quantity":100}))
        .to_request();
    assert_eq!(
        test::call_service(&app, req).await.status(),
        409,
        "latest subscription must not be silently chosen"
    );
    let zero: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM metered_usage_reports WHERE tenant_id=$1")
            .bind(&tenant)
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(zero, 0, "scope refusals must not reserve usage");
    for (key, scope, quantity) in [
        (PRODUCT_KEY, &a, 7),
        (LIVE_KEY, &b, 9),
        (TEST_KEY, &test, 5),
    ] {
        let req=test::TestRequest::post().uri("/api/v1/subscription/usage")
            .insert_header(("Authorization",format!("ApiKey {key}")))
            .set_json(json!({"tenant":tenant,"subscription_ref":scope.subscription_ref,"product":scope.product_slug,
                "meter":"entries","period":"2026-10","quantity":quantity})).to_request();
        let res = test::call_service(&app, req).await;
        let status = res.status();
        let body: Value = test::read_body_json(res).await;
        assert_eq!(status, 202, "{body}");
    }
    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM metered_usage_reports WHERE tenant_id=$1")
            .bind(&tenant)
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(rows, 3);
    assert_eq!(probe.ledger.lock().unwrap().units, 21);
    assert!(probe
        .ledger
        .lock()
        .unwrap()
        .accounts
        .iter()
        .all(|account| account == "recorded-collector-secret"));
    sqlx::query("UPDATE stripe_config SET enabled=FALSE WHERE tenant_id=$1")
        .bind(&account)
        .execute(&db)
        .await
        .unwrap();
    let request = test::TestRequest::post()
        .uri("/api/v1/subscription/usage")
        .insert_header(("Authorization", format!("ApiKey {LIVE_KEY}")))
        .set_json(
            json!({"tenant":tenant,"subscription_ref":a.subscription_ref,"product":a.product_slug,
            "meter":"entries","period":"2026-10","quantity":100}),
        )
        .to_request();
    assert_eq!(
        test::call_service(&app, request).await.status(),
        503,
        "a disabled collector must not charge"
    );
    assert_eq!(probe.ledger.lock().unwrap().units, 21);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn overlapping_totals_and_simultaneous_settlements_reserve_disjoint_ranges() {
    let state = test_state().await;
    let scope = seed_scope(
        &state,
        &format!("race-{}", Uuid::new_v4().simple()),
        "@owner",
        "live",
        None,
    )
    .await;
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let a = async {
        barrier.wait().await;
        usage::reserve(
            state.db(),
            &scope,
            "entries",
            "2026-10",
            Some(100),
            Some(10),
            false,
        )
        .await
    };
    let b = async {
        barrier.wait().await;
        usage::reserve(
            state.db(),
            &scope,
            "entries",
            "2026-10",
            Some(150),
            Some(10),
            false,
        )
        .await
    };
    let (a, b) = tokio::join!(a, b);
    a.unwrap();
    b.unwrap();
    let key = scope.key("entries", "2026-10");
    let probe = Probe {
        ledger: Arc::new(Mutex::new(Ledger::default())),
        retry: false,
    };
    let (a, b) = tokio::join!(
        usage::drain(state.db(), &key, &probe),
        usage::drain(state.db(), &key, &probe)
    );
    a.unwrap();
    b.unwrap();
    usage::drain(state.db(), &key, &probe).await.unwrap();
    assert_eq!(probe.ledger.lock().unwrap().units, 150);
    let intervals:Vec<(i64,i64)>=sqlx::query_as("SELECT from_total,to_total FROM metered_usage_operations WHERE scope_key=$1 AND kind='report' ORDER BY sequence")
        .bind(&key).fetch_all(state.db()).await.unwrap();
    let mut through = 0;
    for (from, to) in intervals {
        assert_eq!(from, through);
        through = to;
    }
    assert_eq!(through, 150);
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let a = async {
        barrier.wait().await;
        usage::reserve(state.db(), &scope, "entries", "2026-10", None, None, true).await
    };
    let b = async {
        barrier.wait().await;
        usage::reserve(state.db(), &scope, "entries", "2026-10", None, None, true).await
    };
    let (a, b) = tokio::join!(a, b);
    a.unwrap();
    b.unwrap();
    let (a, b) = tokio::join!(
        usage::drain(state.db(), &key, &probe),
        usage::drain(state.db(), &key, &probe)
    );
    a.unwrap();
    b.unwrap();
    usage::drain(state.db(), &key, &probe).await.unwrap();
    assert_eq!(probe.ledger.lock().unwrap().blocks, 15);
    let immutable =
        sqlx::query("UPDATE metered_usage_operations SET payload='{}'::jsonb WHERE scope_key=$1")
            .bind(&key)
            .execute(state.db())
            .await;
    assert!(
        immutable.is_err(),
        "persisted operations must not be rewritten"
    );
}

#[tokio::test]
#[serial]
async fn provider_success_database_failure_replays_the_original_operation() {
    let state = test_state().await;
    let scope = seed_scope(
        &state,
        &format!("recovery-{}", Uuid::new_v4().simple()),
        "@owner",
        "live",
        None,
    )
    .await;
    let key = scope.key("entries", "2026-10");
    let id = usage::reserve(
        state.db(),
        &scope,
        "entries",
        "2026-10",
        Some(100),
        Some(1),
        false,
    )
    .await
    .unwrap()
    .unwrap();
    let constraint = format!("review_finalize_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("ALTER TABLE metered_usage_operations ADD CONSTRAINT {constraint} CHECK(NOT(scope_key='{key}' AND status='applied'))"))
        .execute(state.db()).await.unwrap();
    let probe = Probe {
        ledger: Arc::new(Mutex::new(Ledger::default())),
        retry: true,
    };
    let outcome = usage::drain(state.db(), &key, &probe).await;
    sqlx::query(&format!(
        "ALTER TABLE metered_usage_operations DROP CONSTRAINT {constraint}"
    ))
    .execute(state.db())
    .await
    .unwrap();
    assert!(outcome.is_err());
    assert_eq!(probe.ledger.lock().unwrap().units, 100);
    assert_eq!(
        usage::summary(state.db(), &key)
            .await
            .unwrap()
            .reported_total,
        0
    );
    sqlx::query(
        "UPDATE metered_usage_operations SET lease_until=NOW()-INTERVAL '1 second' WHERE id=$1",
    )
    .bind(id)
    .execute(state.db())
    .await
    .unwrap();
    usage::drain(state.db(), &key, &probe).await.unwrap();
    let ledger = probe.ledger.lock().unwrap();
    assert_eq!(ledger.units, 100);
    assert_eq!(ledger.calls.len(), 2);
    assert_eq!(
        ledger.calls[0], ledger.calls[1],
        "recovery changed the outbound payload"
    );
}

#[tokio::test]
#[serial]
async fn empty_settlement_does_not_fix_block_size_before_first_report() {
    let state = test_state().await;
    let scope = seed_scope(
        &state,
        &format!("empty-settle-{}", Uuid::new_v4().simple()),
        "@owner",
        "live",
        None,
    )
    .await;
    let key = scope.key("entries", "2026-10");
    assert!(
        usage::reserve(state.db(), &scope, "entries", "2026-10", None, None, true)
            .await
            .unwrap()
            .is_none()
    );
    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM metered_usage_reports WHERE scope_key=$1")
            .bind(&key)
            .fetch_one(state.db())
            .await
            .unwrap();
    assert_eq!(
        rows, 0,
        "empty settlement created a unit-sized accounting row"
    );
    let probe = Probe {
        ledger: Arc::new(Mutex::new(Ledger::default())),
        retry: true,
    };
    assert!(usage::reserve(
        state.db(),
        &scope,
        "entries",
        "2026-10",
        Some(21),
        Some(10),
        false
    )
    .await
    .unwrap()
    .is_some());
    usage::drain(state.db(), &key, &probe).await.unwrap();
    assert!(
        usage::reserve(state.db(), &scope, "entries", "2026-10", None, None, true)
            .await
            .unwrap()
            .is_some()
    );
    usage::drain(state.db(), &key, &probe).await.unwrap();
    let summary = usage::summary(state.db(), &key).await.unwrap();
    assert_eq!(summary.block_size, 10);
    assert_eq!(summary.reported_total, 21);
    assert_eq!(summary.settled_total, 21);
    assert!(!summary.pending);
    let ledger = probe.ledger.lock().unwrap();
    assert_eq!(ledger.units, 21);
    assert_eq!(
        ledger.blocks, 3,
        "21 units in blocks of 10 must charge exactly 3 blocks"
    );
}

#[tokio::test]
#[serial]
async fn uncertain_nonidempotent_settlement_is_not_charged_twice() {
    let state = test_state().await;
    let scope = seed_scope(
        &state,
        &format!("ambiguous-{}", Uuid::new_v4().simple()),
        "@owner",
        "live",
        None,
    )
    .await;
    let key = scope.key("entries", "2026-10");
    let probe = Probe {
        ledger: Arc::new(Mutex::new(Ledger::default())),
        retry: false,
    };
    usage::reserve(
        state.db(),
        &scope,
        "entries",
        "2026-10",
        Some(40),
        Some(10),
        false,
    )
    .await
    .unwrap();
    usage::drain(state.db(), &key, &probe).await.unwrap();
    let id = usage::reserve(state.db(), &scope, "entries", "2026-10", None, None, true)
        .await
        .unwrap()
        .unwrap();
    let constraint = format!("review_settle_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("ALTER TABLE metered_usage_operations ADD CONSTRAINT {constraint} CHECK(NOT(id='{id}'::uuid AND status='applied'))"))
        .execute(state.db()).await.unwrap();
    let outcome = usage::drain(state.db(), &key, &probe).await;
    sqlx::query(&format!(
        "ALTER TABLE metered_usage_operations DROP CONSTRAINT {constraint}"
    ))
    .execute(state.db())
    .await
    .unwrap();
    assert!(outcome.is_err());
    sqlx::query(
        "UPDATE metered_usage_operations SET lease_until=NOW()-INTERVAL '1 second' WHERE id=$1",
    )
    .bind(id)
    .execute(state.db())
    .await
    .unwrap();
    assert!(usage::drain(state.db(), &key, &probe).await.is_err());
    assert_eq!(probe.ledger.lock().unwrap().blocks, 4);
    let status: String =
        sqlx::query_scalar("SELECT status FROM metered_usage_operations WHERE id=$1")
            .bind(id)
            .fetch_one(state.db())
            .await
            .unwrap();
    assert_eq!(status, "ambiguous");
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let calls_before = probe.ledger.lock().unwrap().calls.len();
    let request = test::TestRequest::post()
        .uri(&format!("/api/v1/admin/usage-operations/{id}/resolve"))
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .set_json(
            json!({"applied":true,"evidence_ref":"verified-provider-transaction-for-four-blocks"}),
        )
        .to_request();
    let response = test::call_service(&app, request).await;
    let status = response.status();
    let body: Value = test::read_body_json(response).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        usage::summary(state.db(), &key)
            .await
            .unwrap()
            .settled_total,
        40
    );
    assert_eq!(
        probe.ledger.lock().unwrap().calls.len(),
        calls_before,
        "reconciliation must not charge again"
    );
    let resolution: Value =
        sqlx::query_scalar("SELECT resolution FROM metered_usage_operations WHERE id=$1")
            .bind(id)
            .fetch_one(state.db())
            .await
            .unwrap();
    assert_eq!(
        resolution["evidence_ref"],
        "verified-provider-transaction-for-four-blocks"
    );
    assert!(resolution["operator_key_hash"].as_str().is_some());
}

#[tokio::test]
#[serial]
async fn legacy_totals_are_preserved_without_guessing_the_subscription() {
    let state = test_state().await;
    let scope = seed_scope(
        &state,
        &format!("legacy-{}", Uuid::new_v4().simple()),
        "@owner",
        "live",
        None,
    )
    .await;
    sqlx::query("INSERT INTO metered_usage_reports(tenant_id,provider,meter,period,reported_total,reserved_total,block_size)
        VALUES($1,'Stripe','entries','2026-10',50,50,1)").bind(&scope.tenant_id).execute(state.db()).await.unwrap();
    assert!(usage::reserve(
        state.db(),
        &scope,
        "entries",
        "2026-10",
        Some(80),
        Some(1),
        false
    )
    .await
    .is_err());
    let row:(i64,String,Option<String>)=sqlx::query_as("SELECT reported_total,subscription_ref,scope_key FROM metered_usage_reports WHERE tenant_id=$1")
        .bind(&scope.tenant_id).fetch_one(state.db()).await.unwrap();
    assert_eq!(row, (50, "".into(), None));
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
    static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();
    MIGRATED
        .get_or_init(|| async {
            sawabona_core::db::migrations::run_migrations(&db)
                .await
                .unwrap();
        })
        .await;
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&mut *conn)
        .await
        .expect("release migration lock");
    drop(conn);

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

use sawabona_api::services::metered_usage as usage;
use sawabona_core::db::repositories::{LicenseRepository, PlanRepository, ProductRepository};
use sawabona_core::models::{License, Plan, Product};
use sawabona_core::services::payments::factory::ProviderFactory;
use sawabona_core::services::payments::{
    ProviderCapabilities, ProviderConfig, UsageReport, UsageSettlement,
};
use sawabona_core::services::{
    HealthStatus, PaymentProvider, PaymentProviderTrait, SubscriptionData, WebhookEvent,
};
use serial_test::serial;
use std::collections::BTreeMap;
use uuid::Uuid;

#[derive(Default)]
struct Ledger {
    calls: Vec<Value>,
    effects: BTreeMap<String, Value>,
    units: u64,
    blocks: u64,
    accounts: Vec<String>,
}
#[derive(Clone)]
struct Probe {
    ledger: Arc<Mutex<Ledger>>,
    retry: bool,
}
#[async_trait::async_trait]
impl PaymentProviderTrait for Probe {
    fn usage_retry_window_secs(&self) -> Option<u64> {
        self.retry.then_some(23 * 60 * 60)
    }
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            meters_usage: true,
            changes_plan_in_place: true,
            ..Default::default()
        }
    }
    async fn customer_for_subscription(&self, subscription: &str) -> sawabona_core::Result<String> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.calls.push(json!({"customer": subscription}));
        Ok("probe-customer".into())
    }
    async fn create_billing_portal_session(
        &self,
        _: &str,
        subscription: &str,
        _: &str,
        _: Option<&str>,
    ) -> sawabona_core::Result<String> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger.calls.push(json!({"portal": subscription}));
        Ok("https://example.invalid/portal".into())
    }
    async fn change_subscription_price(
        &self,
        subscription: &str,
        price: &str,
        _: sawabona_core::services::Proration,
    ) -> sawabona_core::Result<SubscriptionData> {
        let mut ledger = self.ledger.lock().unwrap();
        ledger
            .calls
            .push(json!({"change": subscription, "price": price}));
        Ok(SubscriptionData {
            provider_subscription_id: subscription.into(),
            customer_id: "probe-customer".into(),
            status: sawabona_core::services::SubscriptionStatus::Active,
            current_period_start: chrono::Utc::now(),
            current_period_end: chrono::Utc::now() + chrono::Duration::days(30),
            cancel_at_period_end: false,
            metadata: json!({}),
        })
    }
    async fn report_usage(&self, report: &UsageReport) -> sawabona_core::Result<()> {
        tokio::task::yield_now().await;
        let value = serde_json::to_value(report).unwrap();
        let mut ledger = self.ledger.lock().unwrap();
        ledger.calls.push(value.clone());
        if !self.retry || !ledger.effects.contains_key(&report.idempotency_key) {
            ledger.units += report.quantity - report.already_reported;
            ledger.effects.insert(report.idempotency_key.clone(), value);
        }
        Ok(())
    }
    async fn settle_usage(&self, settlement: &UsageSettlement) -> sawabona_core::Result<()> {
        tokio::task::yield_now().await;
        let value = serde_json::to_value(settlement).unwrap();
        let mut ledger = self.ledger.lock().unwrap();
        ledger.calls.push(value.clone());
        if !self.retry || !ledger.effects.contains_key(&settlement.reference) {
            ledger.blocks += settlement.blocks;
            ledger.effects.insert(settlement.reference.clone(), value);
        }
        Ok(())
    }
    async fn create_subscription(
        &self,
        _: &str,
        _: &str,
        _: Option<Value>,
    ) -> sawabona_core::Result<SubscriptionData> {
        unimplemented!()
    }
    async fn cancel_subscription(&self, _: &str) -> sawabona_core::Result<SubscriptionData> {
        unimplemented!()
    }
    async fn update_subscription(
        &self,
        _: &str,
        _: Option<Value>,
    ) -> sawabona_core::Result<SubscriptionData> {
        unimplemented!()
    }
    async fn verify_webhook(&self, _: &[u8], _: &str) -> sawabona_core::Result<bool> {
        unimplemented!()
    }
    async fn process_webhook(&self, _: Value) -> sawabona_core::Result<WebhookEvent> {
        unimplemented!()
    }
    async fn get_health(&self) -> sawabona_core::Result<HealthStatus> {
        unimplemented!()
    }
    async fn sync_webhook(&self, _: &str) -> sawabona_core::Result<WebhookEvent> {
        unimplemented!()
    }
    async fn verify_payment(&self, _: &str) -> sawabona_core::Result<SubscriptionData> {
        unimplemented!()
    }
}
struct ProbeFactory(Probe);
impl ProviderFactory for ProbeFactory {
    fn provider_type(&self) -> PaymentProvider {
        PaymentProvider::Stripe
    }
    fn create(&self, config: ProviderConfig) -> Box<dyn PaymentProviderTrait> {
        self.0
            .ledger
            .lock()
            .unwrap()
            .accounts
            .push(config.api_key.clone());
        Box::new(self.0.clone())
    }
}
async fn seed_scope(
    state: &AppState,
    tenant: &str,
    account: &str,
    environment: &str,
    product: Option<(Product, Plan)>,
) -> usage::Scope {
    let (product, plan) = match product {
        Some(pair) => pair,
        None => {
            let slug = format!("meter-{}", Uuid::new_v4().simple());
            let product = Product::new(slug.clone(), slug, "1.0".into());
            ProductRepository::create(state.db(), &product)
                .await
                .unwrap();
            let plan = Plan::new("Pro".into(), product.id, "pro", 100);
            PlanRepository::create(state.db(), &plan).await.unwrap();
            (product, plan)
        }
    };
    let key = format!("synthetic-meter-key-{}", Uuid::new_v4());
    let mut license = License::with_tenant(tenant.into(), &key, product.id, plan.id, 1, 365);
    license.environment = environment.into();
    LicenseRepository::create(state.db(), &license)
        .await
        .unwrap();
    let subscription = format!("sub-{}", Uuid::new_v4().simple());
    sqlx::query("INSERT INTO license_subscriptions(license_id,provider,provider_account,subscription_ref) VALUES($1,'Stripe',$2,$3)")
        .bind(license.id).bind(account).bind(&subscription).execute(state.db()).await.unwrap();
    usage::Scope {
        tenant_id: tenant.into(),
        provider: "Stripe".into(),
        subscription_ref: subscription,
        provider_account: account.into(),
        environment: environment.into(),
        product_id: product.id,
        product_slug: product.slug,
        plan_slug: plan.slug,
    }
}

// ── Billing portal and plan change: which subscription, on which account ────

fn sealed(secret: &[u8]) -> String {
    B64.encode(
        serde_json::to_vec(
            &sawabona_core::crypto::encryption::encrypt_at_rest(secret, None).unwrap(),
        )
        .unwrap(),
    )
}

/// An `upgrade` plan on the subscription's product, on sale at both cadences
/// through `account`.
async fn upgrade_on_sale(state: &AppState, product_id: Uuid, account: &str) -> String {
    let plan = Plan::new("Upgrade".into(), product_id, "upgrade", 200);
    PlanRepository::create(state.db(), &plan).await.unwrap();
    let prefix = format!("price-{}", plan.id.simple());
    for interval in ["month", "year"] {
        sawabona_core::db::repositories::insert_stripe_product_mapping_full(
            state.db(),
            account,
            product_id,
            product_id,
            plan.id,
            &format!("{prefix}-{interval}"),
            Some(interval),
            false,
            None,
        )
        .await
        .unwrap();
    }
    prefix
}

/// Every call the provider saw on `subscription`, as `(kind, price)`.
fn calls_on(probe: &Probe, subscription: &str) -> Vec<(String, Option<String>)> {
    let ledger = probe.ledger.lock().unwrap();
    ledger
        .calls
        .iter()
        .filter_map(|call| {
            ["portal", "change"].iter().find_map(|kind| {
                (call.get(*kind) == Some(&json!(subscription))).then(|| {
                    (
                        kind.to_string(),
                        call.get("price")
                            .and_then(Value::as_str)
                            .map(str::to_string),
                    )
                })
            })
        })
        .collect()
}

/// The four review findings on the billing routes, end to end against a fake
/// provider: a confined key reaches only its product and environment, the
/// documented cadences reach a price, a keyless product's subscription is
/// found, and every call goes to the account recorded at sale — never to the
/// owner's when the vendor's credentials are gone.
#[actix_web::test]
#[serial]
async fn billing_routes_respect_scope_cadence_keyless_rights_and_the_recorded_account() {
    const PRODUCT_KEY: &str = "billing-product-key";
    const LIVE_KEY: &str = "billing-live-key";
    const TEST_KEY: &str = "billing-test-key";
    std::env::set_var("SAWABONA_ENCRYPTION_KEY", B64.encode([37u8; 32]));
    let mut state = test_state().await;
    let tenant = format!("billing-buyer-{}", Uuid::new_v4().simple());
    let account = format!("billing-vendor-{}", Uuid::new_v4().simple());
    let a = seed_scope(&state, &tenant, &account, "live", None).await;
    let test_scope = seed_scope(&state, &tenant, &account, "test", None).await;
    let b = seed_scope(&state, &tenant, &account, "live", None).await;
    // B is the newest: an unconfined key lands on it, a confined one must not.
    sqlx::query("UPDATE license_subscriptions SET created_at=NOW()+INTERVAL '1 minute' WHERE subscription_ref=$1")
        .bind(&b.subscription_ref).execute(state.db()).await.unwrap();
    sqlx::query("UPDATE license_subscriptions SET created_at=NOW()-INTERVAL '1 minute' WHERE subscription_ref=$1")
        .bind(&test_scope.subscription_ref).execute(state.db()).await.unwrap();
    let prices: BTreeMap<String, String> = {
        let mut prices = BTreeMap::new();
        for scope in [&a, &test_scope, &b] {
            prices.insert(
                scope.subscription_ref.clone(),
                upgrade_on_sale(&state, scope.product_id, &account).await,
            );
        }
        prices
    };
    sawabona_core::db::repositories::upsert_tenant_provider_config(
        state.db(),
        PaymentProvider::Stripe,
        &account,
        true,
        &sealed(b"billing-vendor-secret"),
        None,
        None,
    )
    .await
    .unwrap();
    // The owner is configured too, so a fallback would succeed — and be wrong.
    sqlx::query("INSERT INTO stripe_config(id,enabled,secret_key_encrypted,created_at,updated_at) VALUES($1,TRUE,$2,NOW(),NOW()) ON CONFLICT ((tenant_id IS NULL)) WHERE tenant_id IS NULL DO UPDATE SET enabled=TRUE,secret_key_encrypted=$2")
        .bind(Uuid::new_v4()).bind(sealed(b"billing-owner-secret")).execute(state.db()).await.unwrap();

    // A keyless product: its subscription sits beside a usage right.
    let keyless_tenant = format!("billing-keyless-{}", Uuid::new_v4().simple());
    let keyless = Product::new(
        "Keyless".into(),
        format!("billing-keyless-{}", Uuid::new_v4().simple()),
        "1.0".into(),
    )
    .without_key();
    ProductRepository::create(state.db(), &keyless)
        .await
        .unwrap();
    let keyless_plan = Plan::new("Pro".into(), keyless.id, "pro", 100);
    PlanRepository::create(state.db(), &keyless_plan)
        .await
        .unwrap();
    let keyless_prices = upgrade_on_sale(&state, keyless.id, &account).await;
    let keyless_subscription = format!("sub-keyless-{}", Uuid::new_v4().simple());
    let mut tx = state.db().begin().await.unwrap();
    let right = sawabona_core::db::repositories::UsageRightRepository::grant_or_extend_in_tx(
        &mut tx,
        &keyless_tenant,
        keyless.id,
        keyless_plan.id,
        chrono::Utc::now() + chrono::Duration::days(30),
        "live",
        &account,
    )
    .await
    .unwrap();
    sawabona_core::db::repositories::UsageRightRepository::link_subscription_in_tx(
        &mut tx,
        right,
        "Stripe",
        &keyless_subscription,
        &account,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();

    let probe = Probe {
        ledger: Arc::new(Mutex::new(Ledger::default())),
        retry: true,
    };
    sawabona_core::services::initialize_payments();
    sawabona_core::services::payments::registry::get_provider_registry_mut()
        .register(Arc::new(ProbeFactory(probe.clone())));
    let mut config = (*state.config).clone();
    config.rate_limit.enabled = false;
    for key in [PRODUCT_KEY, LIVE_KEY, TEST_KEY] {
        config.api_keys.keys.push(key.into());
        config
            .api_keys
            .key_tenants
            .insert(key.into(), tenant.clone());
    }
    config
        .api_keys
        .product_keys
        .push(format!("{PRODUCT_KEY}:{}", a.product_slug));
    config.api_keys.test_keys.push(TEST_KEY.into());
    state.api_keys = Arc::new(config.api_keys.keys.clone());
    state.config = Arc::new(config);
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let call = |key: &'static str, path: &'static str, body: Value| {
        test::TestRequest::post()
            .uri(path)
            .insert_header(("Authorization", format!("ApiKey {key}")))
            .set_json(body)
            .to_request()
    };
    let portal = |who: &str| json!({"tenant": who, "return_url": "https://example.invalid/back"});
    let change = |who: &str, interval: Option<&str>| {
        let mut body = json!({"tenant": who, "plan_slug": "upgrade"});
        if let Some(interval) = interval {
            body["billing_interval"] = json!(interval);
        }
        body
    };

    // 1. A confined key reaches its own product and environment, nothing else.
    for (key, scope) in [(PRODUCT_KEY, &a), (TEST_KEY, &test_scope), (LIVE_KEY, &b)] {
        let res =
            test::call_service(&app, call(key, "/api/v1/billing-portal", portal(&tenant))).await;
        assert_eq!(res.status(), 200, "{key} portal");
        let res = test::call_service(
            &app,
            call(
                key,
                "/api/v1/subscription/plan",
                change(&tenant, Some("monthly")),
            ),
        )
        .await;
        assert_eq!(res.status(), 200, "{key} plan change");
        let prefix = &prices[&scope.subscription_ref];
        assert_eq!(
            calls_on(&probe, &scope.subscription_ref),
            vec![
                ("portal".into(), None),
                ("change".into(), Some(format!("{prefix}-month")))
            ],
            "{key} must act on its own subscription"
        );
    }
    assert!(
        calls_on(&probe, &b.subscription_ref).len() == 2
            && calls_on(&probe, &a.subscription_ref).len() == 2
            && calls_on(&probe, &test_scope.subscription_ref).len() == 2,
        "no key reached another product's or environment's subscription"
    );

    // 2. Every documented cadence, and the default, reaches a price.
    for (interval, catalogue) in [
        (None, "month"),
        (Some("annual"), "year"),
        (Some("year"), "year"),
    ] {
        let res = test::call_service(
            &app,
            call(
                LIVE_KEY,
                "/api/v1/subscription/plan",
                change(&tenant, interval),
            ),
        )
        .await;
        let status = res.status();
        let body: Value = test::read_body_json(res).await;
        assert_eq!(status, 200, "{interval:?}: {body}");
        let last = calls_on(&probe, &b.subscription_ref).pop().unwrap();
        let prefix = &prices[&b.subscription_ref];
        assert_eq!(
            last.1,
            Some(format!("{prefix}-{catalogue}")),
            "{interval:?}"
        );
    }
    let res = test::call_service(
        &app,
        call(
            LIVE_KEY,
            "/api/v1/subscription/plan",
            change(&tenant, Some("fortnightly")),
        ),
    )
    .await;
    assert_eq!(
        res.status(),
        400,
        "an unknown cadence is the caller's error, not a 500"
    );
    let body: Value = test::read_body_json(res).await;
    assert_eq!(body["reason"], "unknown_interval");

    // 3. A keyless product's subscription is found by both routes.
    let res = test::call_service(
        &app,
        call(ADMIN_KEY, "/api/v1/billing-portal", portal(&keyless_tenant)),
    )
    .await;
    assert_eq!(res.status(), 200, "keyless portal");
    let res = test::call_service(
        &app,
        call(
            ADMIN_KEY,
            "/api/v1/subscription/plan",
            change(&keyless_tenant, None),
        ),
    )
    .await;
    assert_eq!(res.status(), 200, "keyless plan change");
    assert_eq!(
        calls_on(&probe, &keyless_subscription),
        vec![
            ("portal".into(), None),
            ("change".into(), Some(format!("{keyless_prices}-month")))
        ]
    );

    // 4. Every call so far went to the recorded account…
    assert!(
        probe
            .ledger
            .lock()
            .unwrap()
            .accounts
            .iter()
            .all(|secret| secret == "billing-vendor-secret"),
        "the billing routes must use the account recorded at sale"
    );
    // …and once its credentials are gone, nothing falls back to the owner.
    sqlx::query("UPDATE stripe_config SET enabled=FALSE WHERE tenant_id=$1")
        .bind(&account)
        .execute(&db)
        .await
        .unwrap();
    let before = probe.ledger.lock().unwrap().calls.len();
    let res = test::call_service(
        &app,
        call(LIVE_KEY, "/api/v1/billing-portal", portal(&tenant)),
    )
    .await;
    assert_eq!(res.status(), 503, "portal must not open on another account");
    let res = test::call_service(
        &app,
        call(LIVE_KEY, "/api/v1/subscription/plan", change(&tenant, None)),
    )
    .await;
    assert_eq!(
        res.status(),
        503,
        "plan change must not run on another account"
    );
    assert_eq!(probe.ledger.lock().unwrap().calls.len(), before);
    assert!(!probe
        .ledger
        .lock()
        .unwrap()
        .accounts
        .iter()
        .any(|secret| secret == "billing-owner-secret"));
}
