//! A Paddle refund revokes the licence once Paddle has approved it — and once.
//!
//! Paddle creates a refund as `pending_approval` (`adjustment.created`) and
//! approves it a moment later (`adjustment.updated`). The engine listened to the
//! first alone, rightly ignored a refund that had moved nothing yet, and never
//! heard the approval: the first Live refund (2026-12-08, txn_01m9b9…) left its
//! licence valid until an operator revoked it by hand.
//!
//! These tests drive the real reversal path ([`apply_payment_reversal`]) with
//! Paddle's payload shapes, against the database, with a stand-in for the
//! Paddle account that answers what the transaction was for — 58.80 EUR, tax
//! included, the figure of that first sale.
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
    record_license_purchase, LicenseRepository, PlanRepository, ProductRepository,
};
use sawabona_core::error::Result;
use sawabona_core::models::{License, LicenseStatus, Plan, Product};
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use sawabona_core::services::payments::PaymentReceipt;
use sawabona_core::services::{
    HealthStatus, PaymentProvider, PaymentProviderTrait, SubscriptionData, SubscriptionStatus,
    WebhookEvent,
};

mod common;

/// The provider account the payment was taken on.
const ACCOUNT: &str = "@owner";
/// What the transaction charged, tax included, in cents.
const PAID: i64 = 5880;

async fn state() -> web::Data<AppState> {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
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

/// The subscription the refunded transaction belongs to.
const SUB: &str = "sub_01refunded";

/// The Paddle account, reduced to the two questions a refund asks it: what did
/// the transaction charge, and — once the sale is undone — cancel the
/// subscription. Cancellations are recorded; `refuses` answers them as a key
/// without the permission would.
#[derive(Default)]
struct PaidAccount {
    cancelled: Mutex<Vec<String>>,
    refuses: bool,
}

impl PaidAccount {
    fn refusing() -> Self {
        Self {
            refuses: true,
            ..Self::default()
        }
    }

    fn cancelled(&self) -> Vec<String> {
        self.cancelled.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl PaymentProviderTrait for PaidAccount {
    async fn create_subscription(
        &self,
        _: &str,
        _: &str,
        _: Option<Value>,
    ) -> Result<SubscriptionData> {
        unimplemented!("not asked by a refund")
    }
    async fn cancel_subscription(&self, subscription_id: &str) -> Result<SubscriptionData> {
        if self.refuses {
            return Err(sawabona_core::error::Error::PaymentProviderError(format!(
                "Paddle refused to cancel subscription {subscription_id}: HTTP 403 Forbidden \
                 forbidden — the API key needs the subscription.write permission"
            )));
        }
        self.cancelled
            .lock()
            .unwrap()
            .push(subscription_id.to_string());
        Ok(SubscriptionData {
            provider_subscription_id: subscription_id.to_string(),
            customer_id: "ctm_01".to_string(),
            status: SubscriptionStatus::Canceled,
            current_period_start: chrono::Utc::now(),
            current_period_end: chrono::Utc::now(),
            cancel_at_period_end: false,
            metadata: json!({}),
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
    async fn payment_receipt(&self, _: &str) -> Result<Option<PaymentReceipt>> {
        Ok(Some(PaymentReceipt {
            receipt_url: None,
            receipt_number: None,
            amount: PAID,
            currency: "EUR".to_string(),
            paid_at: None,
            method: Some("card".to_string()),
        }))
    }
}

fn short() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_string()
}

/// A licence bought by transaction `txn`, recorded the way delivery records it.
async fn buy(state: &web::Data<AppState>, txn: &str) -> Uuid {
    let pool = state.db();
    let mut product = Product::new(
        format!("pd-{}", short()),
        format!("pd-{}", short()),
        "1.0.0".to_string(),
    );
    product.key_slug = short()[..6].to_string();
    ProductRepository::create(pool, &product)
        .await
        .expect("product");
    let plan = Plan::new("Alchemy".to_string(), product.id, "alchemy", 4900);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let licence = License::with_tenant(
        format!("paddle-buyer-{}", short()),
        &format!("saw_k_{}", short()),
        product.id,
        plan.id,
        1,
        34,
    );
    LicenseRepository::create(pool, &licence)
        .await
        .expect("licence");
    record_license_purchase(pool, licence.id, "Paddle", ACCOUNT, txn)
        .await
        .expect("link licence");
    licence.id
}

/// An adjustment event as Paddle sends it, naming the subscription as Paddle
/// does (the first Live refund carried `subscription_id`).
fn adjustment(event_type: &str, txn: &str, status: &str, total: i64) -> WebhookEvent {
    let event_id = format!("evt_{}", short());
    WebhookEvent {
        event_id: event_id.clone(),
        event_type: event_type.to_string(),
        provider: PaymentProvider::Paddle,
        subscription_id: None,
        customer_id: None,
        timestamp: chrono::Utc::now(),
        data: json!({
            "event_id": event_id,
            "event_type": event_type,
            "data": {
                "id": "adj_01m9bxssfa77bv9wpnxrkk9fpg",
                "action": "refund",
                "type": "partial",
                "status": status,
                "transaction_id": txn,
                "subscription_id": SUB,
                "currency_code": "EUR",
                "totals": {"total": total.to_string(), "currency_code": "EUR"}
            }
        }),
    }
}

async fn licence(state: &web::Data<AppState>, id: Uuid) -> License {
    LicenseRepository::get_by_id(state.db(), id)
        .await
        .expect("read licence")
        .expect("licence exists")
}

#[actix_web::test]
async fn a_refund_awaiting_approval_revokes_nothing_and_its_approval_revokes() {
    let state = state().await;
    let txn = format!("txn_{}", short());
    let bought = buy(&state, &txn).await;
    let paid = PaidAccount::default();

    // Created, pending: no money has moved.
    let handled = apply_payment_reversal(
        &state,
        PaymentProvider::Paddle,
        ACCOUNT,
        &paid,
        &adjustment("adjustment.created", &txn, "pending_approval", PAID),
    )
    .await
    .expect("a pending refund is acknowledged");
    assert!(handled, "adjustment.created is a reversal event");
    assert_eq!(licence(&state, bought).await.status, LicenseStatus::Active);
    assert!(
        paid.cancelled().is_empty(),
        "nothing is cancelled before the money moves"
    );

    // Approved, on the event the destination was not asked for until now.
    let handled = apply_payment_reversal(
        &state,
        PaymentProvider::Paddle,
        ACCOUNT,
        &paid,
        &adjustment("adjustment.updated", &txn, "approved", PAID),
    )
    .await
    .expect("the approval is applied");
    assert!(handled, "adjustment.updated is a reversal event");
    assert_eq!(licence(&state, bought).await.status, LicenseStatus::Revoked);
    assert_eq!(paid.cancelled(), vec![SUB.to_string()]);
}

#[actix_web::test]
async fn a_refund_heard_approved_twice_revokes_once() {
    // Paddle can state the approval on `adjustment.created` and again on
    // `adjustment.updated`. The second must change nothing — not even the
    // row, whose rewrite would announce a second revocation.
    let state = state().await;
    let txn = format!("txn_{}", short());
    let bought = buy(&state, &txn).await;
    let paid = PaidAccount::default();

    for et in ["adjustment.created", "adjustment.updated"] {
        apply_payment_reversal(
            &state,
            PaymentProvider::Paddle,
            ACCOUNT,
            &paid,
            &adjustment(et, &txn, "approved", PAID),
        )
        .await
        .expect("applied");
    }
    let first = licence(&state, bought).await;
    assert_eq!(first.status, LicenseStatus::Revoked);

    apply_payment_reversal(
        &state,
        PaymentProvider::Paddle,
        ACCOUNT,
        &paid,
        &adjustment("adjustment.updated", &txn, "approved", PAID),
    )
    .await
    .expect("a repeat is acknowledged");
    let again = licence(&state, bought).await;
    assert_eq!(again.status, LicenseStatus::Revoked);
    assert_eq!(
        again.updated_at, first.updated_at,
        "a revoked licence was revoked again"
    );
    // Asked again each time, and only ever this subscription: the provider
    // answers a second cancellation as done.
    assert!(paid.cancelled().iter().all(|s| s == SUB));
}

#[actix_web::test]
async fn an_approved_partial_refund_leaves_the_licence_and_the_subscription() {
    let state = state().await;
    let txn = format!("txn_{}", short());
    let bought = buy(&state, &txn).await;
    let paid = PaidAccount::default();

    apply_payment_reversal(
        &state,
        PaymentProvider::Paddle,
        ACCOUNT,
        &paid,
        &adjustment("adjustment.updated", &txn, "approved", 1000),
    )
    .await
    .expect("applied");
    assert_eq!(licence(&state, bought).await.status, LicenseStatus::Active);
    assert!(
        paid.cancelled().is_empty(),
        "a partial refund cancelled the subscription"
    );
}

#[actix_web::test]
async fn a_cancellation_refused_is_asked_again_and_the_licence_stays_revoked() {
    // A key without `subscription.write` refuses. The refund still revokes;
    // the event is refused so Paddle sends it again, and the next delivery —
    // once the key can — cancels.
    let state = state().await;
    let txn = format!("txn_{}", short());
    let bought = buy(&state, &txn).await;

    let refused = apply_payment_reversal(
        &state,
        PaymentProvider::Paddle,
        ACCOUNT,
        &PaidAccount::refusing(),
        &adjustment("adjustment.updated", &txn, "approved", PAID),
    )
    .await;
    let reason = refused.expect_err("a subscription left billing must not be acknowledged");
    assert!(
        reason.contains(SUB) && reason.contains("subscription.write"),
        "{reason}"
    );
    assert_eq!(licence(&state, bought).await.status, LicenseStatus::Revoked);

    let paid = PaidAccount::default();
    apply_payment_reversal(
        &state,
        PaymentProvider::Paddle,
        ACCOUNT,
        &paid,
        &adjustment("adjustment.updated", &txn, "approved", PAID),
    )
    .await
    .expect("the retry cancels");
    assert_eq!(paid.cancelled(), vec![SUB.to_string()]);
}

#[actix_web::test]
async fn a_refund_of_a_payment_that_delivered_nothing_still_cancels() {
    // Refunded before anything was delivered: nothing to revoke, and the
    // subscription must not bill a renewal that would deliver.
    let state = state().await;
    let txn = format!("txn_{}", short());
    let paid = PaidAccount::default();

    apply_payment_reversal(
        &state,
        PaymentProvider::Paddle,
        ACCOUNT,
        &paid,
        &adjustment("adjustment.updated", &txn, "approved", PAID),
    )
    .await
    .expect("applied");
    assert_eq!(paid.cancelled(), vec![SUB.to_string()]);
}
