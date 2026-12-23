//! A full Stripe refund ends the subscription that funded the sale.
//!
//! Stripe refunds a payment and leaves its subscription running, so a
//! customer refunded in full was billed again a period later. These drive the
//! real reversal path ([`apply_payment_reversal`]) with Stripe's own
//! `charge.refunded` shape, against the database, with a stand-in for the
//! Stripe account that records what it was asked to cancel and how.
//!
//! Runs against the PostgreSQL named by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here.

use std::sync::{Arc, Mutex};

use actix_web::web;
use serde_json::{json, Value};
use uuid::Uuid;

use sawabona_api::handlers::webhooks::apply_payment_reversal;
use sawabona_api::services::TenantService;
use sawabona_api::state::AppState;
use sawabona_core::challenge::{
    ChallengeConfig, ChallengeEngine, ChallengeParameters, InMemoryChallengeStorage,
    OperationConfig,
};
use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{
    record_license_purchase, record_license_subscription, LicenseRepository, PlanRepository,
    ProductRepository,
};
use sawabona_core::error::Result;
use sawabona_core::models::{License, LicenseStatus, Plan, Product};
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use sawabona_core::services::payments::PendingUsage;
use sawabona_core::services::{
    HealthStatus, PaymentProvider, PaymentProviderTrait, SubscriptionData, SubscriptionStatus,
    WebhookEvent,
};

mod common;

/// The provider account the payment was taken on.
const ACCOUNT: &str = "@owner";

async fn state() -> web::Data<AppState> {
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
    let db = create_pool(&config.database).await.expect("test database");
    let tenant_service = Arc::new(TenantService::new(config.tenancy.default_tenant.clone()));
    let jwt_secret = Arc::new(config.jwt.secret.clone());
    web::Data::new(AppState {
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
        api_keys: Arc::new(vec![]),
        admin_keys: Arc::new(vec![]),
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
    })
}

/// The Stripe account, reduced to what a refund asks of it: cancel a
/// subscription, and say how pending usage is treated.
#[derive(Default)]
struct StripeAccount {
    cancelled: Mutex<Vec<(String, PendingUsage)>>,
}

#[async_trait::async_trait]
impl PaymentProviderTrait for StripeAccount {
    async fn create_subscription(
        &self,
        _: &str,
        _: &str,
        _: Option<Value>,
    ) -> Result<SubscriptionData> {
        unimplemented!("not asked by a refund")
    }
    async fn cancel_subscription(&self, _: &str) -> Result<SubscriptionData> {
        panic!("a refund must say what happens to pending usage")
    }
    async fn cancel_subscription_with(
        &self,
        subscription_id: &str,
        pending_usage: PendingUsage,
    ) -> Result<SubscriptionData> {
        self.cancelled
            .lock()
            .unwrap()
            .push((subscription_id.to_string(), pending_usage));
        Ok(SubscriptionData {
            provider_subscription_id: subscription_id.to_string(),
            customer_id: "cus_test".to_string(),
            status: SubscriptionStatus::Canceled,
            current_period_start: chrono::Utc::now(),
            current_period_end: chrono::Utc::now(),
            cancel_at_period_end: false,
            metadata: Value::Null,
        })
    }
    async fn update_subscription(&self, _: &str, _: Option<Value>) -> Result<SubscriptionData> {
        unimplemented!("not asked by a refund")
    }
    async fn verify_webhook(&self, _: &[u8], _: &str) -> Result<bool> {
        unimplemented!("the signature is verified before the reversal path")
    }
    async fn process_webhook(&self, _: Value) -> Result<WebhookEvent> {
        unimplemented!("not asked by a refund")
    }
    async fn get_health(&self) -> Result<HealthStatus> {
        unimplemented!("not asked by a refund")
    }
    async fn sync_webhook(&self, _: &str) -> Result<WebhookEvent> {
        unimplemented!("not asked by a refund")
    }
    async fn verify_payment(&self, _: &str) -> Result<SubscriptionData> {
        unimplemented!("not asked by a refund")
    }
}

fn short() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_string()
}

struct Sold {
    license_id: Uuid,
    product: Uuid,
    plan: Uuid,
    tenant: String,
    subscription: String,
}

/// A licence bought with `payment_intent` and funded by a subscription.
async fn subscribed(state: &web::Data<AppState>, payment_intent: &str) -> Sold {
    let pool = state.db();
    let tenant = format!("stripe-buyer-{}", short());
    let mut product = Product::new(
        format!("st-{}", short()),
        format!("st-{}", short()),
        "1.0.0".to_string(),
    );
    product.key_slug = short()[..6].to_string();
    ProductRepository::create(pool, &product)
        .await
        .expect("product");
    let plan = Plan::new("Pro".to_string(), product.id, "pro", 4999);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let licence = License::with_tenant(
        tenant.clone(),
        &format!("saw_k_{}", short()),
        product.id,
        plan.id,
        1,
        30,
    );
    LicenseRepository::create(pool, &licence)
        .await
        .expect("licence");
    record_license_purchase(pool, licence.id, "Stripe", ACCOUNT, payment_intent)
        .await
        .expect("link payment");
    let subscription = format!("sub_{}", short());
    record_license_subscription(pool, licence.id, "Stripe", ACCOUNT, &subscription)
        .await
        .expect("link subscription");
    Sold {
        license_id: licence.id,
        product: product.id,
        plan: plan.id,
        tenant,
        subscription,
    }
}

/// `charge.refunded` as Stripe sends it: `amount_refunded` is the running total.
fn charge_refunded(payment_intent: &str, amount: i64, refunded: i64) -> WebhookEvent {
    let data = json!({
        "id": format!("evt_{}", short()),
        "type": "charge.refunded",
        "data": {"object": {
            "id": format!("ch_{}", short()),
            "object": "charge",
            "payment_intent": payment_intent,
            "amount": amount,
            "amount_refunded": refunded,
            "currency": "usd",
            "refunded": amount == refunded
        }}
    });
    WebhookEvent {
        event_id: data["id"].as_str().unwrap().to_string(),
        event_type: "charge.refunded".to_string(),
        provider: PaymentProvider::Stripe,
        subscription_id: None,
        customer_id: None,
        timestamp: chrono::Utc::now(),
        data,
    }
}

async fn status_of(state: &web::Data<AppState>, id: Uuid) -> LicenseStatus {
    LicenseRepository::get_by_id(state.db(), id)
        .await
        .expect("read")
        .expect("exists")
        .status
}

#[actix_web::test]
async fn a_full_refund_cancels_the_subscription_once_without_invoicing() {
    let state = state().await;
    let pi = format!("pi_{}", short());
    let sold = subscribed(&state, &pi).await;
    let account = StripeAccount::default();

    let handled = apply_payment_reversal(
        &state,
        PaymentProvider::Stripe,
        ACCOUNT,
        &account,
        &charge_refunded(&pi, 4999, 4999),
    )
    .await
    .expect("the reversal is applied");
    assert!(handled);
    assert_eq!(
        status_of(&state, sold.license_id).await,
        LicenseStatus::Revoked
    );
    assert_eq!(
        *account.cancelled.lock().unwrap(),
        vec![(sold.subscription.clone(), PendingUsage::Waive)],
        "cancelled once, and the refunded customer is not invoiced again"
    );
}

#[actix_web::test]
async fn a_partial_refund_keeps_the_subscription() {
    let state = state().await;
    let pi = format!("pi_{}", short());
    let sold = subscribed(&state, &pi).await;
    let account = StripeAccount::default();

    apply_payment_reversal(
        &state,
        PaymentProvider::Stripe,
        ACCOUNT,
        &account,
        &charge_refunded(&pi, 4999, 1000),
    )
    .await
    .expect("the reversal is applied");
    assert_eq!(
        status_of(&state, sold.license_id).await,
        LicenseStatus::Active
    );
    assert!(account.cancelled.lock().unwrap().is_empty());
}

#[actix_web::test]
async fn a_subscription_still_funding_another_licence_is_kept() {
    let state = state().await;
    let pi = format!("pi_{}", short());
    let sold = subscribed(&state, &pi).await;
    // A second seat on the same subscription, bought with another payment.
    let other = License::with_tenant(
        sold.tenant.clone(),
        &format!("saw_k_{}", short()),
        sold.product,
        sold.plan,
        1,
        30,
    );
    LicenseRepository::create(state.db(), &other)
        .await
        .expect("second licence");
    record_license_subscription(state.db(), other.id, "Stripe", ACCOUNT, &sold.subscription)
        .await
        .expect("link");
    let account = StripeAccount::default();

    apply_payment_reversal(
        &state,
        PaymentProvider::Stripe,
        ACCOUNT,
        &account,
        &charge_refunded(&pi, 4999, 4999),
    )
    .await
    .expect("the reversal is applied");
    assert_eq!(
        status_of(&state, sold.license_id).await,
        LicenseStatus::Revoked
    );
    assert_eq!(status_of(&state, other.id).await, LicenseStatus::Active);
    assert!(
        account.cancelled.lock().unwrap().is_empty(),
        "the other seat still pays through it"
    );
}
