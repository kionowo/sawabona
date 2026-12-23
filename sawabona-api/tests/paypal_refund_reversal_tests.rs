//! A PayPal refund, as PayPal sends it, reaches the licence and the usage right
//! the payment bought.
//!
//! PayPal writes money as a decimal string beside its currency. The reversal
//! path read it as a JSON number, found nothing, and treated "no amount" as a
//! partial refund — so a customer refunded in full kept a working licence. A v2
//! capture refund was also looked up by the refund's own id instead of the
//! capture's, which found nothing at all.
//!
//! These tests drive the real reversal path ([`apply_payment_reversal`]) with
//! PayPal's own payload shapes, against the database, with a stand-in for the
//! PayPal account that answers what the original payment was for.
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
    UsageRightRepository,
};
use sawabona_core::error::Result;
use sawabona_core::models::{License, LicenseStatus, Plan, Product};
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use sawabona_core::services::payments::PaymentReceipt;
use sawabona_core::services::{
    HealthStatus, PaymentProvider, PaymentProviderTrait, SubscriptionData, WebhookEvent,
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

/// The PayPal account, reduced to the one question a refund asks it: what was
/// the original payment for?
struct PaidAccount {
    amount_minor: i64,
    currency: &'static str,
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
    async fn cancel_subscription(&self, _: &str) -> Result<SubscriptionData> {
        unimplemented!("not asked by a refund")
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
            amount: self.amount_minor,
            currency: self.currency.to_string(),
            paid_at: None,
            method: Some("paypal".to_string()),
        }))
    }
}

fn short() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_string()
}

/// What one PayPal payment bought: a licence on one product and a usage right
/// on another, both recorded under `purchase_ref` on [`ACCOUNT`].
struct Bought {
    license_id: Uuid,
    right_id: Uuid,
}

async fn buy(state: &web::Data<AppState>, purchase_ref: &str) -> Bought {
    let pool = state.db();
    let tenant = format!("paypal-buyer-{}", short());

    let mut keyed = Product::new(
        format!("pp-{}", short()),
        format!("pp-{}", short()),
        "1.0.0".to_string(),
    );
    keyed.key_slug = short()[..6].to_string();
    ProductRepository::create(pool, &keyed)
        .await
        .expect("product");
    let plan = Plan::new("Pro".to_string(), keyed.id, "pro", 4999);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let licence = License::with_tenant(
        tenant.clone(),
        &format!("saw_k_{}", short()),
        keyed.id,
        plan.id,
        1,
        365,
    );
    LicenseRepository::create(pool, &licence)
        .await
        .expect("licence");
    record_license_purchase(pool, licence.id, "PayPal", ACCOUNT, purchase_ref)
        .await
        .expect("link licence");

    let mut hosted = Product::new(
        format!("pr-{}", short()),
        format!("pr-{}", short()),
        "1.0.0".to_string(),
    );
    hosted.issues_key = false;
    hosted.key_slug = String::new();
    ProductRepository::create(pool, &hosted)
        .await
        .expect("product");
    let hosted_plan = Plan::new("Pro".to_string(), hosted.id, "pro", 4999);
    PlanRepository::create(pool, &hosted_plan)
        .await
        .expect("plan");
    let mut tx = pool.begin().await.expect("tx");
    let right_id = UsageRightRepository::grant_or_extend_in_tx(
        &mut tx,
        &tenant,
        hosted.id,
        hosted_plan.id,
        chrono::Utc::now() + chrono::Duration::days(30),
        &licence.environment,
        ACCOUNT,
    )
    .await
    .expect("grant");
    UsageRightRepository::link_purchase_in_tx(&mut tx, right_id, "PayPal", purchase_ref, ACCOUNT)
        .await
        .expect("link right");
    tx.commit().await.expect("commit");

    Bought {
        license_id: licence.id,
        right_id,
    }
}

fn event(event_type: &str, resource: Value) -> WebhookEvent {
    WebhookEvent {
        event_id: format!("WH-{}", short()),
        event_type: event_type.to_string(),
        provider: PaymentProvider::PayPal,
        subscription_id: None,
        customer_id: None,
        timestamp: chrono::Utc::now(),
        data: json!({"id": "WH", "event_type": event_type,
                     "resource_type": "refund", "resource": resource}),
    }
}

/// `PAYMENT.CAPTURE.REFUNDED`: the resource is the refund; its capture is
/// named only by the link whose `rel` is `up`.
fn capture_refund(capture: &str, this: &str, total: &str, currency: &str) -> WebhookEvent {
    event(
        "PAYMENT.CAPTURE.REFUNDED",
        json!({
            "id": format!("RF{}", short()),
            "status": "COMPLETED",
            "amount": {"value": this, "currency_code": currency},
            "seller_payable_breakdown": {
                "total_refunded_amount": {"value": total, "currency_code": currency}
            },
            "links": [
                {"href": "https://api.paypal.com/v2/payments/refunds/RF", "rel": "self"},
                {"href": format!("https://api.paypal.com/v2/payments/captures/{capture}"),
                 "rel": "up"}
            ]
        }),
    )
}

/// `PAYMENT.SALE.REFUNDED`: a negative `amount.total` and the sale's id.
fn sale_refund(sale: &str, this: &str, currency: &str) -> WebhookEvent {
    event(
        "PAYMENT.SALE.REFUNDED",
        json!({
            "id": format!("RF{}", short()),
            "state": "completed",
            "sale_id": sale,
            "amount": {"total": this, "currency": currency}
        }),
    )
}

async fn licence_status(state: &web::Data<AppState>, id: Uuid) -> LicenseStatus {
    LicenseRepository::get_by_id(state.db(), id)
        .await
        .expect("read licence")
        .expect("licence exists")
        .status
}

async fn right_is_active(state: &web::Data<AppState>, id: Uuid) -> bool {
    UsageRightRepository::find_by_id(state.db(), id)
        .await
        .expect("read right")
        .expect("right exists")
        .is_active()
}

#[actix_web::test]
async fn a_full_capture_refund_revokes_the_licence_and_the_right() {
    let state = state().await;
    let capture = format!("CAP{}", short().to_uppercase());
    let bought = buy(&state, &capture).await;
    let paid = PaidAccount {
        amount_minor: 4999,
        currency: "USD",
    };

    let handled = apply_payment_reversal(
        &state,
        PaymentProvider::PayPal,
        ACCOUNT,
        &paid,
        &capture_refund(&capture, "49.99", "49.99", "USD"),
    )
    .await
    .expect("the reversal is applied");
    assert!(handled, "PAYMENT.CAPTURE.REFUNDED is a reversal");

    assert_eq!(
        licence_status(&state, bought.license_id).await,
        LicenseStatus::Revoked
    );
    assert!(!right_is_active(&state, bought.right_id).await);
}

#[actix_web::test]
async fn a_full_sale_refund_stated_negative_revokes_both() {
    let state = state().await;
    let sale = format!("SALE{}", short().to_uppercase());
    let bought = buy(&state, &sale).await;
    let paid = PaidAccount {
        amount_minor: 4999,
        currency: "USD",
    };

    apply_payment_reversal(
        &state,
        PaymentProvider::PayPal,
        ACCOUNT,
        &paid,
        &sale_refund(&sale, "-49.99", "USD"),
    )
    .await
    .expect("the reversal is applied");

    assert_eq!(
        licence_status(&state, bought.license_id).await,
        LicenseStatus::Revoked
    );
    assert!(!right_is_active(&state, bought.right_id).await);
}

#[actix_web::test]
async fn a_partial_refund_leaves_both_alone() {
    let state = state().await;
    let capture = format!("CAP{}", short().to_uppercase());
    let bought = buy(&state, &capture).await;
    let paid = PaidAccount {
        amount_minor: 4999,
        currency: "USD",
    };

    apply_payment_reversal(
        &state,
        PaymentProvider::PayPal,
        ACCOUNT,
        &paid,
        &capture_refund(&capture, "10.00", "10.00", "USD"),
    )
    .await
    .expect("a partial refund is acknowledged");

    assert_eq!(
        licence_status(&state, bought.license_id).await,
        LicenseStatus::Active
    );
    assert!(right_is_active(&state, bought.right_id).await);
}

#[actix_web::test]
async fn partial_refunds_that_add_up_to_the_payment_revoke() {
    // The second refund is 39.99; the running total says the whole 49.99 is
    // back. Reading this refund alone would call it partial.
    let state = state().await;
    let capture = format!("CAP{}", short().to_uppercase());
    let bought = buy(&state, &capture).await;
    let paid = PaidAccount {
        amount_minor: 4999,
        currency: "USD",
    };

    apply_payment_reversal(
        &state,
        PaymentProvider::PayPal,
        ACCOUNT,
        &paid,
        &capture_refund(&capture, "39.99", "49.99", "USD"),
    )
    .await
    .expect("the reversal is applied");

    assert_eq!(
        licence_status(&state, bought.license_id).await,
        LicenseStatus::Revoked
    );
    assert!(!right_is_active(&state, bought.right_id).await);
}

#[actix_web::test]
async fn a_zero_decimal_currency_is_sized_in_its_own_units() {
    // ¥5000 paid. A ¥1000 refund is partial and must not revoke — multiplied
    // by 100 it would read as ¥100000 and revoke. A ¥5000 refund is full.
    let state = state().await;
    let paid = PaidAccount {
        amount_minor: 5000,
        currency: "JPY",
    };

    let capture = format!("CAP{}", short().to_uppercase());
    let partial = buy(&state, &capture).await;
    apply_payment_reversal(
        &state,
        PaymentProvider::PayPal,
        ACCOUNT,
        &paid,
        &capture_refund(&capture, "1000", "1000", "JPY"),
    )
    .await
    .expect("acknowledged");
    assert_eq!(
        licence_status(&state, partial.license_id).await,
        LicenseStatus::Active
    );
    assert!(right_is_active(&state, partial.right_id).await);

    let sale = format!("SALE{}", short().to_uppercase());
    let full = buy(&state, &sale).await;
    apply_payment_reversal(
        &state,
        PaymentProvider::PayPal,
        ACCOUNT,
        &paid,
        &sale_refund(&sale, "-5000", "JPY"),
    )
    .await
    .expect("the reversal is applied");
    assert_eq!(
        licence_status(&state, full.license_id).await,
        LicenseStatus::Revoked
    );
    assert!(!right_is_active(&state, full.right_id).await);
}

/// A PayPal account that cannot be reached right now.
struct DownAccount;

#[async_trait::async_trait]
impl PaymentProviderTrait for DownAccount {
    async fn create_subscription(
        &self,
        _: &str,
        _: &str,
        _: Option<Value>,
    ) -> Result<SubscriptionData> {
        unimplemented!("not asked by a refund")
    }
    async fn cancel_subscription(&self, _: &str) -> Result<SubscriptionData> {
        unimplemented!("not asked by a refund")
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
    async fn payment_receipt(&self, payment_ref: &str) -> Result<Option<PaymentReceipt>> {
        Err(sawabona_core::error::Error::PaymentProviderError(format!(
            "PayPal could not be asked about payment {payment_ref} (HTTP 503 Service Unavailable)"
        )))
    }
}

#[actix_web::test]
async fn a_refund_paypal_cannot_size_now_is_refused_and_changes_nothing() {
    // The v1 sale refund states no paid amount, so the payment must be read
    // back. PayPal is down: the reversal is refused (the route answers 503 and
    // PayPal redelivers) and nothing is revoked or acknowledged in between.
    let state = state().await;
    let sale = format!("SALE{}", short().to_uppercase());
    let bought = buy(&state, &sale).await;

    let refused = apply_payment_reversal(
        &state,
        PaymentProvider::PayPal,
        ACCOUNT,
        &DownAccount,
        &sale_refund(&sale, "-49.99", "USD"),
    )
    .await;
    assert!(
        refused.is_err(),
        "an unsized refund must be refused: {refused:?}"
    );

    assert_eq!(
        licence_status(&state, bought.license_id).await,
        LicenseStatus::Active
    );
    assert!(right_is_active(&state, bought.right_id).await);
}
