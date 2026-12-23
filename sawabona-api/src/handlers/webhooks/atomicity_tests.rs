//! Dynamic regressions for operator scope, environment isolation and UTF-8 devices.

use actix_web::web;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::json;
use std::sync::{Arc, Mutex};

use crate::services::TenantService;
use crate::state::AppState;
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
    if let Ok(url) = std::env::var("DATABASE_URL")
        .or_else(|_| sawabona_core::secret_env::var("SAWABONA_DATABASE__URL"))
    {
        config.database.url = url;
    }
    assert!(config
        .database
        .url
        .rsplit('/')
        .next()
        .unwrap()
        .contains("test"));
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

use super::{fulfill_purchase, PurchasedItem};
use sawabona_core::db::repositories::{
    claim_webhook_event, transition_webhook_event, PlanRepository, ProductRepository, WebhookClaim,
};
use sawabona_core::models::{Plan, Product, WebhookEventLog};
use sawabona_core::services::PaymentProvider;
use uuid::Uuid;

#[actix_web::test]
async fn payment_commit_and_announcement_are_atomic_and_replay_safe() {
    std::env::set_var("SAWABONA_ENCRYPTION_KEY", B64.encode([37u8; 32]));
    let state = web::Data::new(test_state().await);
    let slug = format!("atomic-{}", Uuid::new_v4().simple());
    let mut product = Product::new(slug.clone(), slug, "1.0".into());
    product.key_slug = format!("a{}", &Uuid::new_v4().simple().to_string()[..5]);
    ProductRepository::create(state.db(), &product)
        .await
        .unwrap();
    let plan = Plan::new("Pro".into(), product.id, "pro", 100);
    PlanRepository::create(state.db(), &plan).await.unwrap();
    let event = WebhookEventLog {
        id: Uuid::new_v4(),
        provider: "Stripe".into(),
        provider_account: "@owner".into(),
        event_id: format!("evt-{}", Uuid::new_v4()),
        event_type: "checkout.session.completed".into(),
        subscription_id: None,
        customer_id: None,
        payload: json!({"schema":"minimal-v1"}),
        processed: false,
        status: "new".into(),
        business_key: None,
        attempts: 0,
        last_error: None,
        claimed_at: None,
        created_at: chrono::Utc::now(),
    };
    let business = format!("purchase:{}", event.event_id);
    let claim = claim_webhook_event(
        state.db(),
        &event,
        Some(&business),
        chrono::Duration::minutes(5),
    )
    .await
    .unwrap();
    let id = match claim {
        WebhookClaim::Claimed { id, .. } => id,
        _ => panic!("claim"),
    };
    let items = [PurchasedItem {
        product_id: product.id,
        plan_id: plan.id,
        billing_interval: None,
        duration_days: Some(30),
    }];
    let tenant = format!("buyer-{}", Uuid::new_v4().simple());
    let constraint = format!("review_purchase_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("ALTER TABLE webhook_event_obligations ADD CONSTRAINT {constraint} CHECK(product_id<>'{}'::uuid)",product.id))
        .execute(state.db()).await.unwrap();
    let failed = fulfill_purchase(
        &state,
        &items,
        id,
        Some(tenant.clone()),
        Some("buyer".into()),
        PaymentProvider::Stripe,
        Some(true),
        None,
        Some(&business),
        None,
        None,
        None,
        None,
        "@owner",
        None,
    )
    .await;
    sqlx::query(&format!(
        "ALTER TABLE webhook_event_obligations DROP CONSTRAINT {constraint}"
    ))
    .execute(state.db())
    .await
    .unwrap();
    assert!(
        failed.is_err(),
        "an enqueue failure must roll back the purchase"
    );
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM licenses WHERE product_id=$1")
        .bind(product.id)
        .fetch_one(state.db())
        .await
        .unwrap();
    assert_eq!(count, 0);
    let status: String = sqlx::query_scalar("SELECT status FROM webhook_event_logs WHERE id=$1")
        .bind(id)
        .fetch_one(state.db())
        .await
        .unwrap();
    assert_ne!(status, "succeeded");
    transition_webhook_event(state.db(), id, "failed", Some("injected enqueue failure"))
        .await
        .unwrap();
    assert!(matches!(
        claim_webhook_event(
            state.db(),
            &event,
            Some(&business),
            chrono::Duration::minutes(5)
        )
        .await
        .unwrap(),
        WebhookClaim::Claimed { .. }
    ));
    let fulfilled = fulfill_purchase(
        &state,
        &items,
        id,
        Some(tenant.clone()),
        Some("buyer".into()),
        PaymentProvider::Stripe,
        Some(true),
        None,
        Some(&business),
        None,
        None,
        None,
        None,
        "@owner",
        None,
    )
    .await
    .unwrap();
    assert_eq!(fulfilled.licenses.len(), 1);
    assert!(matches!(
        claim_webhook_event(
            state.db(),
            &event,
            Some(&business),
            chrono::Duration::minutes(5)
        )
        .await
        .unwrap(),
        WebhookClaim::AlreadySucceeded
    ));
    // Even a stale worker that already held the claim must not mint twice.
    let duplicate = fulfill_purchase(
        &state,
        &items,
        id,
        Some(tenant),
        Some("buyer".into()),
        PaymentProvider::Stripe,
        Some(true),
        None,
        Some(&business),
        None,
        None,
        None,
        None,
        "@owner",
        None,
    )
    .await
    .unwrap();
    assert!(duplicate.licenses.is_empty());
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM licenses WHERE product_id=$1")
        .bind(product.id)
        .fetch_one(state.db())
        .await
        .unwrap();
    assert_eq!(count, 1);
    let obligation: Uuid =
        sqlx::query_scalar("SELECT id FROM webhook_event_obligations WHERE product_id=$1")
            .bind(product.id)
            .fetch_one(state.db())
            .await
            .unwrap();
    // A subscriber configured after the purchase can recover the durable obligation.
    let endpoint = Uuid::new_v4();
    sqlx::query("INSERT INTO webhook_endpoints(id,product_id,url,secret_encrypted,event_types,is_active,created_at,updated_at) VALUES($1,$2,'https://callback.example.invalid','test-only-secret',ARRAY['license.created'],TRUE,NOW(),NOW())")
        .bind(endpoint).bind(product.id).execute(state.db()).await.unwrap();
    sqlx::query("UPDATE webhook_event_obligations SET next_attempt_at=NOW() WHERE id=$1")
        .bind(obligation)
        .execute(state.db())
        .await
        .unwrap();
    // The queue is shared with every other test and run, and a batch takes the
    // oldest due obligations first: drain until this one has been expanded.
    for _ in 0..100 {
        let pending: bool = sqlx::query_scalar(
            "SELECT expanded_at IS NULL FROM webhook_event_obligations WHERE id=$1",
        )
        .bind(obligation)
        .fetch_one(state.db())
        .await
        .unwrap();
        if !pending {
            break;
        }
        sawabona_core::webhooks::expand_pending_obligations(state.db(), 1000)
            .await
            .unwrap();
    }
    // Once more after it is expanded: a replay must not deliver it twice.
    sawabona_core::webhooks::expand_pending_obligations(state.db(), 1000)
        .await
        .unwrap();
    let delivered: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM webhook_deliveries WHERE event_id=$1 AND endpoint_id=$2",
    )
    .bind(obligation)
    .bind(endpoint)
    .fetch_one(state.db())
    .await
    .unwrap();
    assert_eq!(delivered, 1);
}
