//! A PayPal subscription SUSPENDED after failed payments, brought back by its
//! owner — and by nobody else.
//!
//! The rule these hold: nothing is charged or reactivated without the
//! customer's explicit confirmation, and the licence returns only once PayPal
//! confirms the payment. So:
//!
//! * the read states the suspension and what reactivating would charge;
//! * the ask is refused when the subscription is not suspended, or when the
//!   balance is not the one the customer confirmed — and charges nothing then;
//! * the ask writes nothing to the licence;
//! * `BILLING.SUBSCRIPTION.ACTIVATED` alone restores nothing (no money yet);
//! * `PAYMENT.SALE.COMPLETED` lifts the billing suspension, extends the licence
//!   and announces `license.renewed` with `reactivated: true`;
//! * a revoked licence is never lifted.
//!
//! Driven through the real routes — `/api/v1/subscription*` and PayPal's
//! webhook intake — with a wiremock server standing in for PayPal's API, which
//! also verifies the notifications. Runs against the PostgreSQL named by
//! `DATABASE_URL` / `SAWABONA_DATABASE__URL` (migrated beforehand), and only
//! with the `paypal` feature.
#![cfg(feature = "paypal")]

mod common;

use actix_web::{test, web};
use serde_json::{json, Value};
use serial_test::serial;
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, ResponseTemplate};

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
    insert_provider_price_mapping, record_license_subscription, upsert_tenant_provider_config,
    LicenseRepository, PlanRepository, ProductRepository,
};
use sawabona_core::models::{License, Plan, Product};
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use sawabona_core::services::PaymentProvider;

/// An operator key, for the subscription routes.
const ADMIN_KEY: &str = "paypal-reactivation-admin-key";

fn short() -> String {
    Uuid::new_v4().simple().to_string()[..10].to_string()
}

async fn test_state() -> AppState {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) =
        std::env::var("DATABASE_URL").or_else(|_| std::env::var("SAWABONA_DATABASE__URL"))
    {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    config.api_keys.admin_keys.push(ADMIN_KEY.to_string());
    config.api_keys.normalize();
    let _ = sawabona_api::services::payment_bootstrap::register_configured_providers();

    let db = create_pool(&config.database)
        .await
        .expect("test DB connection failed");

    AppState {
        config: Arc::new(config.clone()),
        db: Arc::new(db.clone()),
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
        tenant_service: Arc::new(TenantService::new(config.tenancy.default_tenant.clone())),
        jwt_secret: Arc::new(config.jwt.secret.clone()),
        api_keys: Arc::new(config.api_keys.keys.clone()),
        admin_keys: Arc::new(config.api_keys.admin_keys.clone()),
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

fn encrypted(plaintext: &str) -> String {
    use sawabona_core::crypto::encryption::{encode_encrypted_secret, encrypt_at_rest};
    encode_encrypted_secret(&encrypt_at_rest(plaintext.as_bytes(), None).expect("encrypt"))
        .expect("encode")
}

/// PayPal, as far as the engine talks to it: a token, and a "SUCCESS" for every
/// notification it is asked to verify.
async fn paypal_server() -> MockServer {
    let server = MockServer::start().await;
    std::env::set_var("SAWABONA_PAYMENT__PAYPAL__BASE_URL", server.uri());
    std::env::set_var("SAWABONA_PAYMENT_PROVIDERS", "stripe,paypal");
    Mock::given(method("POST"))
        .and(path("/v1/oauth2/token"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"access_token": "A21", "expires_in": 32400})),
        )
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/notifications/verify-webhook-signature"))
        .respond_with(
            ResponseTemplate::new(200).set_body_json(json!({"verification_status": "SUCCESS"})),
        )
        .mount(&server)
        .await;
    server
}

/// One ISV selling a monthly plan through its own PayPal account, and one
/// buyer whose subscription funds a licence.
struct Sale {
    account: String,
    buyer: String,
    plan_ref: String,
    subscription: String,
    licence: Uuid,
}

async fn subscribed(state: &AppState) -> Sale {
    let pool = state.db.as_ref();
    let account = format!("isv-paypal-{}", short());
    let buyer = format!("buyer-{}", short());
    upsert_tenant_provider_config(
        pool,
        PaymentProvider::PayPal,
        &account,
        true,
        &encrypted("client-id:client-secret"),
        Some(&encrypted("WH-TEST")),
        None,
    )
    .await
    .expect("paypal account");

    let s = short();
    let mut product = Product::new(format!("PayPal {s}"), format!("paypal-{s}"), "1.0.0".into());
    product.key_slug = s[..6].to_string();
    ProductRepository::create(pool, &product)
        .await
        .expect("product");
    sqlx::query("UPDATE products SET tenant_id = $2 WHERE id = $1")
        .bind(product.id)
        .bind(&account)
        .execute(pool)
        .await
        .expect("ownership");
    let plan = Plan::new("Pro".to_string(), product.id, "pro", 2500);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let plan_ref = format!("P-{}", s.to_uppercase());
    insert_provider_price_mapping(
        pool,
        "paypal",
        &account,
        product.id,
        product.id,
        plan.id,
        &plan_ref,
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("mapping");

    let subscription = format!("I-{}", s.to_uppercase());
    let licence =
        subscribed_licence(state, &buyer, product.id, plan.id, &account, &subscription).await;
    Sale {
        account,
        buyer,
        plan_ref,
        subscription,
        licence,
    }
}

async fn subscribed_licence(
    state: &AppState,
    buyer: &str,
    product: Uuid,
    plan: Uuid,
    account: &str,
    subscription: &str,
) -> Uuid {
    let pool = state.db.as_ref();
    let licence = License::with_tenant(
        buyer.to_string(),
        &format!("saw_k_{}", short()),
        product,
        plan,
        1,
        30,
    );
    LicenseRepository::create(pool, &licence)
        .await
        .expect("licence");
    record_license_subscription(pool, licence.id, "PayPal", account, subscription)
        .await
        .expect("link");
    licence.id
}

/// POST a PayPal notification to the account's intake.
async fn deliver(state: &AppState, account: &str, event: Value) -> (u16, Value) {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/webhooks/paypal/t/{account}"))
        .insert_header(("paypal-auth-algo", "SHA256withRSA"))
        .insert_header(("paypal-cert-url", "https://api.paypal.com/cert"))
        .insert_header(("paypal-transmission-id", short()))
        .insert_header(("paypal-transmission-sig", "sig"))
        .insert_header(("paypal-transmission-time", "2026-12-17T10:00:00Z"))
        .set_json(event)
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    (status, body)
}

fn notification(event_type: &str, resource: Value) -> Value {
    json!({
        "id": format!("WH-{}", short()),
        "event_type": event_type,
        "create_time": chrono::Utc::now().to_rfc3339(),
        "resource": resource,
    })
}

/// The subscription resource as PayPal returns it.
fn resource(sale: &Sale, status: &str, balance: Option<&str>) -> Value {
    let mut billing = json!({
        "failed_payments_count": if status == "SUSPENDED" { 3 } else { 0 },
        "last_failed_payment": {"time": "2026-12-01T10:00:00Z",
                                "amount": {"value": "25.00", "currency_code": "EUR"}},
    });
    if let Some(value) = balance {
        billing["outstanding_balance"] = json!({"value": value, "currency_code": "EUR"});
    }
    if status == "ACTIVE" {
        billing["next_billing_time"] =
            json!((chrono::Utc::now() + chrono::Duration::days(30)).to_rfc3339());
    }
    json!({
        "id": sale.subscription,
        "plan_id": sale.plan_ref,
        "status": status,
        "start_time": "2026-09-18T10:00:00Z",
        "subscriber": {"payer_id": "PAYER123"},
        "billing_info": billing,
    })
}

/// PayPal's view of the subscription: `first` for the next `times` reads,
/// then `then` for good.
async fn mount_reads(server: &MockServer, sale: &Sale, first: Value, times: u64, then: Value) {
    let at = format!("/v1/billing/subscriptions/{}", sale.subscription);
    Mock::given(method("GET"))
        .and(path(at.clone()))
        .respond_with(ResponseTemplate::new(200).set_body_json(first))
        .up_to_n_times(times)
        .with_priority(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(at))
        .respond_with(ResponseTemplate::new(200).set_body_json(then))
        .with_priority(2)
        .mount(server)
        .await;
}

/// No POST that could charge or reactivate may reach PayPal.
async fn forbid_any_charge(server: &MockServer) {
    Mock::given(method("POST"))
        .and(path_regex(
            "^/v1/billing/subscriptions/.*/(capture|activate)$",
        ))
        .respond_with(ResponseTemplate::new(204))
        .expect(0)
        .mount(server)
        .await;
}

async fn billing(state: &AppState, method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = match method {
        "GET" => test::TestRequest::get(),
        _ => test::TestRequest::post(),
    }
    .uri(uri)
    .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")));
    let req = match body {
        Some(b) => req.set_json(b),
        None => req,
    }
    .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: Value = test::read_body_json(resp).await;
    (status, body)
}

/// The licence row as it stands: status, expiry, revision, plan.
async fn row(
    state: &AppState,
    licence: Uuid,
) -> (
    String,
    chrono::DateTime<chrono::Utc>,
    chrono::DateTime<chrono::Utc>,
    Uuid,
) {
    sqlx::query_as(
        "SELECT status::text, expires_at, updated_at, plan_id FROM licenses WHERE id = $1",
    )
    .bind(licence)
    .fetch_one(state.db.as_ref())
    .await
    .expect("licence")
}

async fn announced(state: &AppState, licence: Uuid, event_type: &str) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT payload FROM webhook_event_obligations \
          WHERE event_type = $1 AND payload->'data'->>'license_id' = $2 \
          ORDER BY created_at",
    )
    .bind(event_type)
    .bind(licence.to_string())
    .fetch_all(state.db.as_ref())
    .await
    .expect("read obligations")
}

/// The subscription is suspended by PayPal after its payments failed, through
/// the real notification.
async fn suspend(state: &AppState, sale: &Sale) {
    let (status, body) = deliver(
        state,
        &sale.account,
        notification(
            "BILLING.SUBSCRIPTION.SUSPENDED",
            json!({"id": sale.subscription, "status": "SUSPENDED", "plan_id": sale.plan_ref}),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(row(state, sale.licence).await.0, "suspended");
    assert_eq!(
        announced(state, sale.licence, "license.suspended")
            .await
            .len(),
        1
    );
}

fn read_uri(sale: &Sale) -> String {
    format!("/api/v1/subscription?tenant={}&provider=paypal", sale.buyer)
}

fn confirmed(sale: &Sale, amount_due: i64) -> Value {
    json!({"tenant": sale.buyer, "provider": "paypal",
           "amount_due": amount_due, "currency": "EUR"})
}

#[tokio::test]
#[serial]
async fn the_read_states_the_suspension_and_what_reactivating_charges() {
    let server = paypal_server().await;
    let state = test_state().await;
    let sale = subscribed(&state).await;
    suspend(&state, &sale).await;
    let suspended = resource(&sale, "SUSPENDED", Some("25.00"));
    mount_reads(&server, &sale, suspended.clone(), 100, suspended).await;
    forbid_any_charge(&server).await;

    let (status, body) = billing(&state, "GET", &read_uri(&sale), None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "suspended", "not `paused`: {body}");
    assert_eq!(body["renews"], false);
    assert_eq!(body["can_reactivate"], true);
    assert_eq!(body["amount_due"], 2500);
    assert_eq!(body["currency"], "EUR");
    assert_eq!(body["can_cancel"], false);
    assert_eq!(body["can_resume"], false);
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn reactivation_is_refused_when_the_subscription_is_not_suspended() {
    let server = paypal_server().await;
    let state = test_state().await;
    let sale = subscribed(&state).await;
    let active = resource(&sale, "ACTIVE", None);
    mount_reads(&server, &sale, active.clone(), 100, active).await;
    forbid_any_charge(&server).await;

    let (status, body) = billing(&state, "GET", &read_uri(&sale), None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "active");
    assert_eq!(body["can_reactivate"], false);
    assert!(body.get("amount_due").is_none(), "{body}");

    let (status, body) = billing(
        &state,
        "POST",
        "/api/v1/subscription/reactivate",
        Some(json!({"tenant": sale.buyer, "provider": "paypal", "amount_due": 0})),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "not_suspended");
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn reactivation_charges_only_the_amount_the_customer_confirmed() {
    let server = paypal_server().await;
    let state = test_state().await;
    let sale = subscribed(&state).await;
    suspend(&state, &sale).await;
    // A second failure landed after the page was shown: 37.50 is owed now.
    let moved = resource(&sale, "SUSPENDED", Some("37.50"));
    mount_reads(&server, &sale, moved.clone(), 100, moved).await;
    forbid_any_charge(&server).await;

    let (status, body) = billing(
        &state,
        "POST",
        "/api/v1/subscription/reactivate",
        Some(confirmed(&sale, 2500)),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], "amount_changed");
    assert_eq!(body["amount_due"], 3750, "the new figure, to show: {body}");

    // And no amount at all is not a confirmation.
    let (status, _) = billing(
        &state,
        "POST",
        "/api/v1/subscription/reactivate",
        Some(json!({"tenant": sale.buyer, "provider": "paypal"})),
    )
    .await;
    assert!((400..500).contains(&status), "{status}");
    assert_eq!(row(&state, sale.licence).await.0, "suspended");
    server.verify().await;
}

/// Mount PayPal's two writes for a reactivation, each expected once.
async fn mount_reactivation(server: &MockServer, sale: &Sale) {
    Mock::given(method("POST"))
        .and(path(format!(
            "/v1/billing/subscriptions/{}/capture",
            sale.subscription
        )))
        .and(wiremock::matchers::body_partial_json(json!({
            "capture_type": "OUTSTANDING_BALANCE",
            "amount": {"currency_code": "EUR", "value": "25.00"}
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "SALE-CAPTURED", "status": "COMPLETED", "time": "2026-12-17T10:00:00Z"
        })))
        .expect(1)
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(format!(
            "/v1/billing/subscriptions/{}/activate",
            sale.subscription
        )))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(server)
        .await;
}

#[tokio::test]
#[serial]
async fn reactivating_writes_nothing_to_the_licence_and_only_the_payment_restores_it() {
    let server = paypal_server().await;
    let state = test_state().await;
    let sale = subscribed(&state).await;
    suspend(&state, &sale).await;
    // Read by the route (state, balance) and by the adapter before it acts;
    // ACTIVE from then on.
    mount_reads(
        &server,
        &sale,
        resource(&sale, "SUSPENDED", Some("25.00")),
        3,
        resource(&sale, "ACTIVE", Some("0.00")),
    )
    .await;
    mount_reactivation(&server, &sale).await;

    let before = row(&state, sale.licence).await;
    let (status, body) = billing(
        &state,
        "POST",
        "/api/v1/subscription/reactivate",
        Some(confirmed(&sale, 2500)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "reactivating");
    assert_eq!(body["amount_due"], 2500);
    assert_eq!(body["currency"], "EUR");
    assert_eq!(
        row(&state, sale.licence).await,
        before,
        "the ask writes nothing to the licence"
    );
    assert!(announced(&state, sale.licence, "license.renewed")
        .await
        .is_empty());

    // PayPal announces the activation. No money has moved with it.
    let (status, body) = deliver(
        &state,
        &sale.account,
        notification(
            "BILLING.SUBSCRIPTION.ACTIVATED",
            resource(&sale, "ACTIVE", Some("0.00")),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(row(&state, sale.licence).await.0, "suspended", "{body}");
    assert!(announced(&state, sale.licence, "license.renewed")
        .await
        .is_empty());

    // Then the payment: PayPal confirms the sale on the subscription.
    let sale_event = notification(
        "PAYMENT.SALE.COMPLETED",
        json!({
            "id": "SALE-CAPTURED", "state": "completed",
            "billing_agreement_id": sale.subscription,
            "amount": {"total": "25.00", "currency": "EUR"},
        }),
    );
    let (status, body) = deliver(&state, &sale.account, sale_event.clone()).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["suspensions_lifted"], 1, "{body}");
    let (licence_status, expires_at, _, _) = row(&state, sale.licence).await;
    assert_eq!(licence_status, "active");
    assert!(
        expires_at > chrono::Utc::now() + chrono::Duration::days(30),
        "extended as a renewal is: {expires_at}"
    );
    let renewed = announced(&state, sale.licence, "license.renewed").await;
    assert_eq!(renewed.len(), 1, "{renewed:?}");
    assert_eq!(renewed[0]["data"]["reactivated"], json!(true));
    assert_eq!(renewed[0]["data"]["status"], "active");

    // PayPal delivers the same sale again: nothing more.
    let (status, body) = deliver(&state, &sale.account, sale_event).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        announced(&state, sale.licence, "license.renewed")
            .await
            .len(),
        1
    );
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_revoked_licence_is_never_lifted_by_a_payment() {
    let server = paypal_server().await;
    let state = test_state().await;
    let sale = subscribed(&state).await;
    // A second licence on the same subscription, which the vendor revoked.
    let (product, plan): (Uuid, Uuid) =
        sqlx::query_as("SELECT product_id, plan_id FROM licenses WHERE id = $1")
            .bind(sale.licence)
            .fetch_one(state.db.as_ref())
            .await
            .expect("licence");
    let revoked = subscribed_licence(
        &state,
        &sale.buyer,
        product,
        plan,
        &sale.account,
        &sale.subscription,
    )
    .await;
    sqlx::query("UPDATE licenses SET status = 'revoked' WHERE id = $1")
        .bind(revoked)
        .execute(state.db.as_ref())
        .await
        .expect("revoke");
    suspend(&state, &sale).await;
    assert_eq!(row(&state, revoked).await.0, "revoked");

    let active = resource(&sale, "ACTIVE", Some("0.00"));
    mount_reads(&server, &sale, active.clone(), 100, active).await;
    let (status, body) = deliver(
        &state,
        &sale.account,
        notification(
            "PAYMENT.SALE.COMPLETED",
            json!({
                "id": format!("SALE-{}", short()), "state": "completed",
                "billing_agreement_id": sale.subscription,
                "amount": {"total": "25.00", "currency": "EUR"},
            }),
        ),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(row(&state, sale.licence).await.0, "active");
    assert_eq!(row(&state, revoked).await.0, "revoked", "never revived");
    assert!(announced(&state, revoked, "license.renewed")
        .await
        .is_empty());
    server.verify().await;
}
