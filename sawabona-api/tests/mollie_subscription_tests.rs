//! A Mollie subscription, driven through the real webhook route.
//!
//! Mollie's recurring checkout is two steps: a `first` payment establishes a
//! mandate, and the subscription is created once that payment is paid. Both
//! halves meet in the engine's webhook — the licence is delivered, the
//! subscription created against the mandate, and every `recurring` payment the
//! subscription opens afterwards renews the licence through the ordinary
//! renewal path. These tests post Mollie's form-encoded `id=tr_…` to
//! `/api/v1/webhooks/mollie/t/{account}` and stand a wiremock server in for
//! Mollie's API, which the engine reads every payment back from.
//!
//! Runs against the PostgreSQL named by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here, and only
//! with the `mollie` feature (the adapter is compiled in behind it).
#![cfg(feature = "mollie")]

mod common;

use actix_web::{test, web};
use serde_json::json;
use serial_test::serial;
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use wiremock::matchers::{method, path};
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
    attach_provider_session, create_checkout_intent, insert_provider_price_mapping,
    licenses_for_subscription, upsert_tenant_provider_config, PlanRepository, ProductRepository,
};
use sawabona_core::models::{Plan, Product};
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use sawabona_core::services::PaymentProvider;

/// An operator key, for the revoke routes.
const ADMIN_KEY: &str = "mollie-subscription-admin-key";

/// Migrations run once per test binary.
static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

fn short() -> String {
    Uuid::new_v4().simple().to_string()[..10].to_string()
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
    config.api_keys.admin_keys.push(ADMIN_KEY.to_string());
    config.api_keys.normalize();
    let _ = sawabona_api::services::payment_bootstrap::register_configured_providers();

    let db = create_pool(&config.database)
        .await
        .expect("test DB connection failed");
    MIGRATED
        .get_or_init(|| async {
            sawabona_core::db::run_migrations(&db)
                .await
                .expect("migrations");
        })
        .await;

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

/// One ISV selling one monthly product through its own Mollie account, and a
/// buyer who has opened a recurring checkout for it.
struct Sale {
    account: String,
    product: Uuid,
    price: String,
    intent: Uuid,
    first_payment: String,
    customer: String,
    subscription: String,
    buyer: String,
}

async fn open_sale(state: &AppState, server: &MockServer) -> Sale {
    open_sale_with_default_payment(state, server, true).await
}

async fn open_sale_without_payment_fixture(state: &AppState, server: &MockServer) -> Sale {
    open_sale_with_default_payment(state, server, false).await
}

async fn open_sale_with_default_payment(
    state: &AppState,
    server: &MockServer,
    mount_paid_payment: bool,
) -> Sale {
    let pool = state.db.as_ref();
    let account = format!("isv-mollie-{}", short());
    let buyer = format!("buyer-{}", short());
    upsert_tenant_provider_config(
        pool,
        PaymentProvider::Mollie,
        &account,
        true,
        &encrypted("test_isv_mollie_key"),
        None,
        Some(&format!(
            "https://engine.test/api/v1/webhooks/mollie/t/{account}"
        )),
    )
    .await
    .expect("mollie account");

    let s = short();
    let mut product = Product::new(format!("Mollie {s}"), format!("mollie-{s}"), "1.0.0".into());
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
    let plan = Plan::new("Pro".to_string(), product.id, "pro", 1250);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let price = format!("pro-monthly-{s}");
    insert_provider_price_mapping(
        pool,
        "mollie",
        &account,
        product.id,
        product.id,
        plan.id,
        &price,
        Some("month"),
        false,
        None,
        Some(1250),
        Some("EUR"),
    )
    .await
    .expect("mapping");

    let first_payment = format!("tr_first{s}");
    let intent = create_checkout_intent(
        pool,
        "mollie",
        &account,
        &buyer,
        None,
        false,
        Some("month"),
        None,
        Some(1250),
        Some("EUR"),
        1,
        &[(product.id, plan.id)],
        48,
    )
    .await
    .expect("intent");
    attach_provider_session(pool, intent, &first_payment)
        .await
        .expect("attach");

    let sale = Sale {
        account,
        product: product.id,
        price,
        intent,
        first_payment,
        customer: format!("cst_{s}"),
        subscription: format!("sub_{s}"),
        buyer,
    };
    if mount_paid_payment {
        mount_first_payment(server, &sale).await;
    }
    sale
}

/// The first payment, paid, as Mollie returns it to our credentials.
async fn mount_first_payment(server: &MockServer, sale: &Sale) {
    Mock::given(method("GET"))
        .and(path(format!("/payments/{}", sale.first_payment)))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": sale.first_payment,
            "mode": "test",
            "status": "paid",
            "sequenceType": "first",
            "customerId": sale.customer,
            "description": "Mollie product",
            "amount": {"currency": "EUR", "value": "12.50"},
            "metadata": {
                "sawabona_intent_id": sale.intent.to_string(),
                "sawabona_plan_id": sale.price,
                "sawabona_tenant": sale.buyer,
                "seats": "1"
            }
        })))
        .mount(server)
        .await;
}

/// A first payment in any non-success status, as Mollie returns it.
async fn mount_first_payment_status(server: &MockServer, sale: &Sale, status: &str, priority: u8) {
    Mock::given(method("GET"))
        .and(path(format!("/payments/{}", sale.first_payment)))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": sale.first_payment,
            "mode": "test",
            "status": status,
            "sequenceType": "first",
            "customerId": sale.customer,
            "amount": {"currency": "EUR", "value": "12.50"},
            "metadata": {
                "sawabona_intent_id": sale.intent.to_string(),
                "sawabona_plan_id": sale.price,
                "sawabona_tenant": sale.buyer,
                "seats": "1"
            }
        })))
        .with_priority(priority)
        .up_to_n_times(2)
        .mount(server)
        .await;
}

/// The customer's subscriptions: none until one is created, then that one.
async fn mount_subscriptions(server: &MockServer, sale: &Sale) {
    let list = format!("/customers/{}/subscriptions", sale.customer);
    Mock::given(method("GET"))
        .and(path(list.clone()))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"count": 0, "_embedded": {"subscriptions": []}})),
        )
        .up_to_n_times(1)
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(path(list.clone()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "count": 1,
            "_embedded": {"subscriptions": [{
                "id": sale.subscription,
                "status": "active",
                "metadata": {"sawabona_first_payment": sale.first_payment}
            }]}
        })))
        .mount(server)
        .await;
    Mock::given(method("POST"))
        .and(path(list))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(json!({"id": sale.subscription, "status": "active"})),
        )
        // The whole point: however often the first payment is delivered,
        // the customer is subscribed once.
        .expect(1)
        .mount(server)
        .await;
    // What the subscription carries on to the payments it opens.
    Mock::given(method("GET"))
        .and(path(format!(
            "/customers/{}/subscriptions/{}",
            sale.customer, sale.subscription
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": sale.subscription,
            "status": "active",
            "metadata": {
                "sawabona_first_payment": sale.first_payment,
                "sawabona_plan_id": sale.price,
                "sawabona_tenant": sale.buyer,
                "seats": "1"
            }
        })))
        .mount(server)
        .await;
}

/// A payment the subscription opened, as Mollie returns it.
async fn mount_recurring(server: &MockServer, sale: &Sale, payment: &str, status: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/payments/{payment}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": payment,
            "mode": "test",
            "status": status,
            "sequenceType": "recurring",
            "customerId": sale.customer,
            "subscriptionId": sale.subscription,
            "description": "Mollie product",
            "amount": {"currency": "EUR", "value": "12.50"},
            "metadata": null
        })))
        .mount(server)
        .await;
}

/// POST Mollie's webhook — `id=tr_…`, form-encoded — to the account's intake.
async fn deliver(state: &AppState, account: &str, payment: &str) -> (u16, serde_json::Value) {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri(&format!("/api/v1/webhooks/mollie/t/{account}"))
        .insert_header(("content-type", "application/x-www-form-urlencoded"))
        .set_payload(format!("id={payment}"))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    (status, body)
}

async fn licences_of(
    state: &AppState,
    product: Uuid,
) -> Vec<(Uuid, chrono::DateTime<chrono::Utc>)> {
    sqlx::query_as::<_, (Uuid, chrono::DateTime<chrono::Utc>)>(
        "SELECT id, expires_at FROM licenses WHERE product_id = $1",
    )
    .bind(product)
    .fetch_all(state.db.as_ref())
    .await
    .expect("licences")
}

async fn mollie_server() -> MockServer {
    let server = MockServer::start().await;
    std::env::set_var("SAWABONA_PAYMENT__MOLLIE__BASE_URL", server.uri());
    std::env::set_var("SAWABONA_PAYMENT_PROVIDERS", "stripe,mollie");
    server
}

/// The first payment delivers the licence and subscribes the customer — once,
/// however often Mollie calls back about it.
#[tokio::test]
#[serial]
async fn a_paid_first_payment_delivers_the_licence_and_subscribes_once() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    mount_subscriptions(&server, &sale).await;

    let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "{body}");
    let licences = licences_of(&state, sale.product).await;
    assert_eq!(licences.len(), 1, "{body}");

    // Filed under the reference every renewal payment will name.
    let reference = format!("{}/{}", sale.customer, sale.subscription);
    let funded = licenses_for_subscription(state.db.as_ref(), "Mollie", &sale.account, &reference)
        .await
        .expect("subscription link");
    assert_eq!(
        funded.len(),
        1,
        "the licence must be filed under {reference}"
    );
    assert_eq!(funded[0].license_id, licences[0].0);

    // Mollie calls again on every status change of the payment.
    for _ in 0..2 {
        let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
        assert_eq!(status, 200, "{body}");
    }
    assert_eq!(licences_of(&state, sale.product).await.len(), 1);

    let posted = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.method.as_str() == "POST")
        .expect("a subscription was created");
    let sent: serde_json::Value = serde_json::from_slice(&posted.body).unwrap();
    assert_eq!(sent["interval"], "1 month");
    assert_eq!(sent["amount"]["value"], "12.50");
    assert_eq!(
        sent["webhookUrl"],
        format!(
            "https://engine.test/api/v1/webhooks/mollie/t/{}",
            sale.account
        )
    );
    server.verify().await;
}

/// A paid renewal extends the licence once; a failed one extends nothing.
#[tokio::test]
#[serial]
async fn only_a_paid_first_payment_delivers_or_creates_a_subscription() {
    let server = mollie_server().await;
    let state = test_state().await;

    for status in [
        "open",
        "pending",
        "authorized",
        "failed",
        "canceled",
        "expired",
    ] {
        let sale = open_sale_without_payment_fixture(&state, &server).await;
        mount_first_payment_status(&server, &sale, status, 1).await;
        let (http_status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
        assert_eq!(http_status, 200, "Mollie {status}: {body}");
        assert!(
            licences_of(&state, sale.product).await.is_empty(),
            "Mollie {status} must not deliver a licence: {body}"
        );
    }

    let requests = server.received_requests().await.unwrap();
    assert!(
        !requests
            .iter()
            .any(|r| { r.method.as_str() == "POST" && r.url.path().ends_with("/subscriptions") }),
        "an unpaid first payment must not create a subscription"
    );
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn an_open_payment_can_later_deliver_when_mollie_reports_it_paid() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale_without_payment_fixture(&state, &server).await;
    mount_first_payment_status(&server, &sale, "open", 1).await;
    // Verification and decoding each read the payment once. After those two
    // reads the open fixture is exhausted, exposing the paid response below.

    let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "open payment: {body}");
    assert!(licences_of(&state, sale.product).await.is_empty());

    mount_first_payment(&server, &sale).await;
    mount_subscriptions(&server, &sale).await;
    let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "paid payment after open: {body}");
    assert_eq!(licences_of(&state, sale.product).await.len(), 1, "{body}");
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_paid_renewal_extends_once_and_a_failed_one_not_at_all() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    mount_subscriptions(&server, &sale).await;
    let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "{body}");
    let (licence, _) = licences_of(&state, sale.product).await[0];

    // Near the end of the paid month, so an extension is visible.
    let nearly_over = chrono::Utc::now() + chrono::Duration::days(2);
    sqlx::query("UPDATE licenses SET expires_at = $2 WHERE id = $1")
        .bind(licence)
        .bind(nearly_over)
        .execute(state.db.as_ref())
        .await
        .expect("age the licence");

    let renewal = format!("tr_rec{}", short());
    mount_recurring(&server, &sale, &renewal, "paid").await;
    let (status, body) = deliver(&state, &sale.account, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["renewal"], json!(true), "{body}");
    let extended = licences_of(&state, sale.product).await[0].1;
    assert!(
        extended > chrono::Utc::now() + chrono::Duration::days(30),
        "a paid month extends the licence by the mapped cadence: {extended}"
    );

    // The same payment again: nothing moves.
    let (status, body) = deliver(&state, &sale.account, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(licences_of(&state, sale.product).await[0].1, extended);

    // A renewal whose charge failed extends nothing.
    let failed = format!("tr_rec{}", short());
    mount_recurring(&server, &sale, &failed, "failed").await;
    let (status, body) = deliver(&state, &sale.account, &failed).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(licences_of(&state, sale.product).await[0].1, extended);

    // Still one licence, still one subscription.
    assert_eq!(licences_of(&state, sale.product).await.len(), 1);
    server.verify().await;
}

// ── A paid renewal is announced: license.renewed ────────────────────────
//
// A renewal paid after the licence lapsed — a card Mollie retried and charged
// days late — extended the licence and told nobody. A gateway that had
// lowered the plan on `license.expired` left the organisation on its free plan
// although it had paid. Every paid renewal is now announced, once per
// (licence, new `expires_at`), with `reactivated` saying whether it lapsed.

/// Every `license.renewed` announced about `licence`, oldest first.
async fn renewals_announced(state: &AppState, licence: Uuid) -> Vec<serde_json::Value> {
    announced_of(state, licence, "license.renewed").await
}

async fn announced_of(state: &AppState, licence: Uuid, event_type: &str) -> Vec<serde_json::Value> {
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

/// Put the licence's paid term at `expires_at`, as time passing would.
async fn age_to(state: &AppState, licence: Uuid, expires_at: chrono::DateTime<chrono::Utc>) {
    sqlx::query("UPDATE licenses SET expires_at = $2 WHERE id = $1")
        .bind(licence)
        .bind(expires_at)
        .execute(state.db.as_ref())
        .await
        .expect("age the licence");
}

/// The licence as it stands: tenant, plan slug, status, expiry.
async fn standing(
    state: &AppState,
    licence: Uuid,
) -> (String, String, String, chrono::DateTime<chrono::Utc>) {
    sqlx::query_as(
        "SELECT l.tenant_id, p.slug, l.status, l.expires_at \
           FROM licenses l JOIN plans p ON p.id = l.plan_id WHERE l.id = $1",
    )
    .bind(licence)
    .fetch_one(state.db.as_ref())
    .await
    .expect("read licence")
}

#[tokio::test]
#[serial]
async fn a_paid_renewal_announces_license_renewed_once() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    mount_subscriptions(&server, &sale).await;
    let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "{body}");
    let (licence, _) = licences_of(&state, sale.product).await[0];
    assert!(
        renewals_announced(&state, licence).await.is_empty(),
        "a first purchase is license.created, not a renewal"
    );
    age_to(
        &state,
        licence,
        chrono::Utc::now() + chrono::Duration::days(2),
    )
    .await;

    let renewal = format!("tr_rec{}", short());
    mount_recurring(&server, &sale, &renewal, "paid").await;
    let (status, body) = deliver(&state, &sale.account, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["renewals_announced"], json!(1), "{body}");

    let (tenant, plan_slug, licence_status, expires_at) = standing(&state, licence).await;
    let renewed = renewals_announced(&state, licence).await;
    assert_eq!(renewed.len(), 1, "one paid renewal, one announcement");
    let event = &renewed[0];
    assert_eq!(event["type"], "license.renewed");
    assert_eq!(event["tenant_id"], tenant.as_str());
    let data = &event["data"];
    assert_eq!(data["license_id"], licence.to_string());
    assert_eq!(data["tenant_id"], tenant.as_str());
    assert_eq!(data["product_id"], sale.product.to_string());
    assert_eq!(data["plan_slug"], plan_slug.as_str());
    assert!(data.get("plan_tier").is_some(), "{data}");
    assert_eq!(data["status"], licence_status.as_str());
    assert_eq!(data["expires_at"], expires_at.to_rfc3339());
    assert_eq!(data["billing_interval"], "month");
    assert_eq!(
        data["reactivated"],
        json!(false),
        "the licence was still in force when it was paid"
    );

    // The provider delivers the same payment again: nothing is announced.
    let (status, body) = deliver(&state, &sale.account, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(renewals_announced(&state, licence).await.len(), 1);
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_renewal_paid_after_the_licence_expired_is_announced_as_reactivated() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    mount_subscriptions(&server, &sale).await;
    let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "{body}");
    let (licence, _) = licences_of(&state, sale.product).await[0];

    // The paid period ran out with the card still being retried, and the
    // sweep announced the lapse.
    let lapsed = chrono::Utc::now() - chrono::Duration::days(2);
    age_to(&state, licence, lapsed).await;
    sawabona_core::webhooks::expiry::announce_expired_subscription_licenses(
        state.db.as_ref(),
        chrono::Utc::now(),
        10_000,
    )
    .await
    .expect("sweep");
    assert_eq!(
        announced_of(&state, licence, "license.expired").await.len(),
        1
    );

    // Then the retried charge succeeds.
    let late = format!("tr_rec{}", short());
    mount_recurring(&server, &sale, &late, "paid").await;
    let (status, body) = deliver(&state, &sale.account, &late).await;
    assert_eq!(status, 200, "{body}");

    let (_, _, licence_status, expires_at) = standing(&state, licence).await;
    assert_eq!(licence_status, "active");
    assert!(
        expires_at > chrono::Utc::now() + chrono::Duration::days(30),
        "the late payment extends the licence: {expires_at}"
    );
    let renewed = renewals_announced(&state, licence).await;
    assert_eq!(renewed.len(), 1, "{renewed:?}");
    assert_eq!(renewed[0]["data"]["reactivated"], json!(true));
    assert_eq!(renewed[0]["data"]["expires_at"], expires_at.to_rfc3339());

    // And the sweep owes nothing for the new date yet.
    sawabona_core::webhooks::expiry::announce_expired_subscription_licenses(
        state.db.as_ref(),
        chrono::Utc::now(),
        10_000,
    )
    .await
    .expect("sweep");
    assert_eq!(
        announced_of(&state, licence, "license.expired").await.len(),
        1
    );
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_suspended_licence_is_neither_lifted_nor_announced_by_a_renewal() {
    // A renewal never lifts a suspension (that is not billing's call), so it
    // must not tell a gateway to raise the plan of a key the engine refuses.
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    mount_subscriptions(&server, &sale).await;
    let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "{body}");
    let (licence, _) = licences_of(&state, sale.product).await[0];
    sqlx::query("UPDATE licenses SET status = 'suspended' WHERE id = $1")
        .bind(licence)
        .execute(state.db.as_ref())
        .await
        .expect("suspend");

    let renewal = format!("tr_rec{}", short());
    mount_recurring(&server, &sale, &renewal, "paid").await;
    let (status, body) = deliver(&state, &sale.account, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(standing(&state, licence).await.2, "suspended");
    assert!(renewals_announced(&state, licence).await.is_empty());
    server.verify().await;
}

// ── Revoking a subscribed licence stops the subscription ────────────────
//
// Revoking used to stop the software and leave the subscription billing: the
// customer paid every period for a licence that no longer validated. These
// drive both revoke routes against a licence a Mollie subscription pays for.

/// A sale delivered through the webhook: one licence, funded by one
/// subscription. Returns the licence.
async fn subscribed_licence(state: &AppState, server: &MockServer, sale: &Sale) -> Uuid {
    mount_subscriptions(server, sale).await;
    let (status, body) = deliver(state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "{body}");
    let licence = licences_of(state, sale.product).await[0].0;
    // Minted `test` from Mollie's test mode, while the operator key here
    // speaks for the environment a licence gets by default. Which one it is
    // is not what these tests check.
    let default_environment = sawabona_core::models::License::with_tenant(
        String::new(),
        "saw_k_env",
        sale.product,
        Uuid::nil(),
        1,
        1,
    )
    .environment;
    sqlx::query("UPDATE licenses SET environment = $2 WHERE id = $1")
        .bind(licence)
        .bind(default_environment)
        .execute(state.db.as_ref())
        .await
        .expect("environment");
    licence
}

/// Mollie's answer to a cancellation, mounted `expect` times.
async fn mount_cancel(server: &MockServer, sale: &Sale, answer: ResponseTemplate, expect: u64) {
    Mock::given(method("DELETE"))
        .and(path(format!(
            "/customers/{}/subscriptions/{}",
            sale.customer, sale.subscription
        )))
        .respond_with(answer)
        .expect(expect)
        .mount(server)
        .await;
}

async fn revoke(state: &AppState, route: &str, licence: Uuid) -> (u16, serde_json::Value) {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri(&format!("{route}/{licence}/revoke"))
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    (status, body)
}

async fn status_of(state: &AppState, licence: Uuid) -> String {
    sqlx::query_scalar::<_, String>("SELECT status::text FROM licenses WHERE id = $1")
        .bind(licence)
        .fetch_one(state.db.as_ref())
        .await
        .expect("status")
}

const HOLDER: &str = "/api/v1/licenses";
const ISSUER: &str = "/api/v1/issuer/licenses";

#[tokio::test]
#[serial]
async fn revoking_a_subscribed_licence_cancels_its_subscription_once() {
    for route in [HOLDER, ISSUER] {
        let server = mollie_server().await;
        let state = test_state().await;
        let sale = open_sale(&state, &server).await;
        let licence = subscribed_licence(&state, &server, &sale).await;
        mount_cancel(
            &server,
            &sale,
            ResponseTemplate::new(200)
                .set_body_json(json!({"id": sale.subscription, "status": "canceled"})),
            1,
        )
        .await;

        let (status, body) = revoke(&state, route, licence).await;
        assert_eq!(status, 200, "{route}: {body}");
        assert_eq!(status_of(&state, licence).await, "revoked");
        let c = &body["subscription_cancellation"];
        assert_eq!(c["status"], "cancelled", "{route}: {body}");
        assert_eq!(c["provider"], "mollie");
        assert_eq!(
            c["subscription_ref"],
            format!("{}/{}", sale.customer, sale.subscription)
        );

        // Twice: no error, and the provider is not asked again.
        let (status, body) = revoke(&state, route, licence).await;
        assert_eq!(status, 200, "{route}: {body}");
        assert_eq!(
            body["subscription_cancellation"]["status"], "already_revoked",
            "{body}"
        );
        server.verify().await;
    }
}

#[tokio::test]
#[serial]
async fn a_subscription_still_paying_for_another_licence_is_kept() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    let licence = subscribed_licence(&state, &server, &sale).await;
    mount_cancel(&server, &sale, ResponseTemplate::new(200), 0).await;

    // A second seat on the same subscription, still in use.
    let pool = state.db.as_ref();
    let plan = sqlx::query_scalar::<_, Uuid>("SELECT plan_id FROM licenses WHERE id = $1")
        .bind(licence)
        .fetch_one(pool)
        .await
        .expect("plan");
    let other = sawabona_core::models::License::with_tenant(
        sale.buyer.clone(),
        &format!("saw_k_{}", short()),
        sale.product,
        plan,
        1,
        30,
    );
    sawabona_core::db::repositories::LicenseRepository::create(pool, &other)
        .await
        .expect("second licence");
    sawabona_core::db::repositories::record_license_subscription(
        pool,
        other.id,
        "Mollie",
        &sale.account,
        &format!("{}/{}", sale.customer, sale.subscription),
    )
    .await
    .expect("link");

    let (status, body) = revoke(&state, HOLDER, licence).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(&state, licence).await, "revoked");
    assert_eq!(
        body["subscription_cancellation"]["status"], "kept",
        "{body}"
    );
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_prepaid_licence_asks_no_provider_anything() {
    let server = mollie_server().await;
    Mock::given(method("DELETE"))
        .respond_with(ResponseTemplate::new(200))
        .expect(0)
        .mount(&server)
        .await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    let pool = state.db.as_ref();
    let plan = sqlx::query_scalar::<_, Uuid>("SELECT id FROM plans WHERE product_id = $1")
        .bind(sale.product)
        .fetch_one(pool)
        .await
        .expect("plan");
    let prepaid = sawabona_core::models::License::with_tenant(
        sale.buyer.clone(),
        &format!("saw_k_{}", short()),
        sale.product,
        plan,
        1,
        90,
    );
    sawabona_core::db::repositories::LicenseRepository::create(pool, &prepaid)
        .await
        .expect("prepaid licence");

    let (status, body) = revoke(&state, ISSUER, prepaid.id).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(&state, prepaid.id).await, "revoked");
    assert!(body.get("subscription_cancellation").is_none(), "{body}");
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_provider_failure_leaves_the_licence_revoked_and_says_so() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    let licence = subscribed_licence(&state, &server, &sale).await;
    mount_cancel(
        &server,
        &sale,
        ResponseTemplate::new(503).set_body_json(json!({"detail": "Try again later"})),
        1,
    )
    .await;
    // The read-back says it is still running.
    Mock::given(method("GET"))
        .and(path(format!(
            "/customers/{}/subscriptions/{}",
            sale.customer, sale.subscription
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"id": sale.subscription, "status": "active"})),
        )
        .with_priority(1)
        .mount(&server)
        .await;

    let (status, body) = revoke(&state, HOLDER, licence).await;
    assert_eq!(status, 200, "the revocation stands: {body}");
    assert_eq!(status_of(&state, licence).await, "revoked");
    let c = &body["subscription_cancellation"];
    assert_eq!(c["status"], "not_cancelled", "{body}");
    assert!(
        c["detail"].as_str().unwrap_or("").contains("dashboard"),
        "{body}"
    );
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_subscription_already_cancelled_at_mollie_is_success() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    let licence = subscribed_licence(&state, &server, &sale).await;
    mount_cancel(
        &server,
        &sale,
        ResponseTemplate::new(422)
            .set_body_json(json!({"detail": "The subscription has been canceled"})),
        1,
    )
    .await;
    Mock::given(method("GET"))
        .and(path(format!(
            "/customers/{}/subscriptions/{}",
            sale.customer, sale.subscription
        )))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"id": sale.subscription, "status": "canceled"})),
        )
        .with_priority(1)
        .mount(&server)
        .await;

    let (status, body) = revoke(&state, ISSUER, licence).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["subscription_cancellation"]["status"], "cancelled",
        "{body}"
    );
    server.verify().await;
}

// ── A full refund ends the subscription ─────────────────────────────────

/// The first payment as Mollie returns it once refunded in full: still `paid`,
/// now carrying `amountRefunded`.
async fn mount_first_payment_charged_back(server: &MockServer, sale: &Sale) {
    Mock::given(method("GET"))
        .and(path(format!("/payments/{}", sale.first_payment)))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": "payment",
            "id": sale.first_payment,
            "mode": "test",
            "status": "paid",
            "sequenceType": "first",
            "customerId": sale.customer,
            "description": "Mollie product",
            "amount": {"currency": "EUR", "value": "12.50"},
            "amountChargedBack": {"currency": "EUR", "value": "12.50"},
            "metadata": {
                "sawabona_intent_id": sale.intent.to_string(),
                "sawabona_plan_id": sale.price,
                "sawabona_tenant": sale.buyer,
                "seats": "1"
            }
        })))
        .with_priority(1)
        .mount(server)
        .await;
}

async fn mount_first_payment_refunded(server: &MockServer, sale: &Sale, refunded: &str) {
    Mock::given(method("GET"))
        .and(path(format!("/payments/{}", sale.first_payment)))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": "payment",
            "id": sale.first_payment,
            "mode": "test",
            "status": "paid",
            "sequenceType": "first",
            "customerId": sale.customer,
            "description": "Mollie product",
            "amount": {"currency": "EUR", "value": "12.50"},
            "amountRefunded": {"currency": "EUR", "value": refunded},
            "metadata": {
                "sawabona_intent_id": sale.intent.to_string(),
                "sawabona_plan_id": sale.price,
                "sawabona_tenant": sale.buyer,
                "seats": "1"
            }
        })))
        .with_priority(1)
        .mount(server)
        .await;
}

#[tokio::test]
#[serial]
async fn a_first_payment_refunded_in_full_cancels_its_subscription() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    let licence = subscribed_licence(&state, &server, &sale).await;
    mount_cancel(
        &server,
        &sale,
        ResponseTemplate::new(200).set_body_json(json!({
            "resource": "subscription", "id": sale.subscription,
            "status": "canceled", "canceledAt": "2026-12-10T10:00:00+00:00"
        })),
        1,
    )
    .await;
    mount_first_payment_refunded(&server, &sale, "12.50").await;

    let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(&state, licence).await, "revoked", "{body}");
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_partial_refund_keeps_the_licence_and_subscription() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    let licence = subscribed_licence(&state, &server, &sale).await;
    mount_first_payment_refunded(&server, &sale, "5.00").await;

    let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(&state, licence).await, "active", "{body}");
    let requests = server.received_requests().await.unwrap();
    assert!(
        !requests
            .iter()
            .any(|r| { r.method.as_str() == "DELETE" && r.url.path().contains("/subscriptions/") }),
        "a partial refund must not cancel the Mollie subscription"
    );
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_chargeback_on_the_first_payment_revokes_once() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    let licence = subscribed_licence(&state, &server, &sale).await;
    mount_first_payment_charged_back(&server, &sale).await;

    let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(&state, licence).await, "revoked", "{body}");

    // Mollie can retry the same payment callback; the revocation is idempotent.
    let (status, body) = deliver(&state, &sale.account, &sale.first_payment).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(status_of(&state, licence).await, "revoked", "{body}");
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_refunded_renewal_the_first_payment_still_funds_keeps_the_subscription() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    let licence = subscribed_licence(&state, &server, &sale).await;
    let renewal = format!("tr_rec{}", short());
    mount_recurring(&server, &sale, &renewal, "paid").await;
    let (status, body) = deliver(&state, &sale.account, &renewal).await;
    assert_eq!(status, 200, "{body}");
    mount_cancel(&server, &sale, ResponseTemplate::new(200), 0).await;

    // The renewal refunded in full: what it paid for goes, the first
    // payment's period stays, and so does the subscription.
    Mock::given(method("GET"))
        .and(path(format!("/payments/{renewal}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "resource": "payment",
            "id": renewal,
            "mode": "test",
            "status": "paid",
            "sequenceType": "recurring",
            "customerId": sale.customer,
            "subscriptionId": sale.subscription,
            "amount": {"currency": "EUR", "value": "12.50"},
            "amountRefunded": {"currency": "EUR", "value": "12.50"},
            "metadata": {"sawabona_plan_id": sale.price, "sawabona_tenant": sale.buyer}
        })))
        .with_priority(1)
        .mount(&server)
        .await;
    let (status, body) = deliver(&state, &sale.account, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_ne!(status_of(&state, licence).await, "revoked", "{body}");
    server.verify().await;
}

// ── One Mollie customer per buyer ───────────────────────────────────────

async fn checkout(state: &AppState, sale: &Sale, email: Option<&str>) -> (u16, serde_json::Value) {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let mut metadata = serde_json::Map::new();
    if let Some(email) = email {
        metadata.insert("customer_email".into(), json!(email));
    }
    let req = test::TestRequest::post()
        .uri("/api/v1/checkout")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .set_json(json!({
            "provider": "mollie",
            "price_id": sale.price,
            "seller": sale.account,
            "tenant": sale.buyer,
            "seats": 1,
            "one_off": false,
            "success_url": "https://example.test/ok",
            "cancel_url": "https://example.test/no",
            "metadata": metadata,
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    (status, body)
}

async fn mount_checkout(server: &MockServer) {
    // A fresh payment id per call: a session is attached to one checkout.
    Mock::given(method("POST"))
        .and(path("/payments"))
        .respond_with(|_: &wiremock::Request| {
            ResponseTemplate::new(201).set_body_json(json!({
                "resource": "payment",
                "id": format!("tr_co{}", short()),
                "_links": {"checkout": {"href": "https://pay.mollie.test/x"}}
            }))
        })
        .mount(server)
        .await;
}

fn customers_created(requests: &[wiremock::Request]) -> usize {
    requests
        .iter()
        .filter(|r| r.method.as_str() == "POST" && r.url.path() == "/customers")
        .count()
}

fn payment_customers(requests: &[wiremock::Request]) -> Vec<String> {
    requests
        .iter()
        .filter(|r| r.method.as_str() == "POST" && r.url.path() == "/payments")
        .map(|r| {
            let body: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
            body["customerId"].as_str().unwrap_or("").to_string()
        })
        .collect()
}

#[tokio::test]
#[serial]
async fn a_buyer_who_subscribes_again_keeps_their_mollie_customer() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    mount_checkout(&server).await;
    let customer = format!("cst_kept{}", short());
    Mock::given(method("POST"))
        .and(path("/customers"))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(json!({"resource": "customer", "id": customer})),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path(format!("/customers/{customer}")))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"resource": "customer", "id": customer})),
        )
        .mount(&server)
        .await;

    let email = format!("Buyer{}@Example.test", short());
    for attempt in 0..2 {
        let (status, body) = checkout(&state, &sale, Some(&email)).await;
        assert_eq!(status, 200, "attempt {attempt}: {body}");
    }
    // The same buyer, written differently, is the same buyer.
    let (status, body) = checkout(&state, &sale, Some(&email.to_lowercase())).await;
    assert_eq!(status, 200, "{body}");

    let requests = server.received_requests().await.unwrap();
    assert_eq!(customers_created(&requests), 1);
    assert_eq!(payment_customers(&requests), vec![customer.clone(); 3]);

    // No email is stored, only its digest.
    let stored: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM provider_customers WHERE provider_account = $1 \
            AND customer_ref = $2 AND buyer_digest NOT LIKE '%@%'",
    )
    .bind(&sale.account)
    .bind(&customer)
    .fetch_one(state.db.as_ref())
    .await
    .expect("mapping");
    assert_eq!(stored, 1);
}

#[tokio::test]
#[serial]
async fn a_remembered_customer_mollie_deleted_is_replaced_and_remembered() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    mount_checkout(&server).await;
    let email = format!("gone{}@example.test", short());
    let old = format!("cst_old{}", short());
    let new = format!("cst_new{}", short());
    sawabona_core::db::repositories::remember_provider_customer(
        state.db.as_ref(),
        "mollie",
        &sale.account,
        &email,
        &old,
    )
    .await
    .expect("remember");
    Mock::given(method("GET"))
        .and(path(format!("/customers/{old}")))
        .respond_with(ResponseTemplate::new(410).set_body_json(json!({
            "status": 410, "title": "Gone", "detail": "The customer is no longer available"
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/customers"))
        .respond_with(
            ResponseTemplate::new(201).set_body_json(json!({"resource": "customer", "id": new})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let (status, body) = checkout(&state, &sale, Some(&email)).await;
    assert_eq!(status, 200, "{body}");
    let remembered = sawabona_core::db::repositories::provider_customer_for(
        state.db.as_ref(),
        "mollie",
        &sale.account,
        &email,
    )
    .await
    .expect("lookup");
    assert_eq!(remembered.as_deref(), Some(new.as_str()));
    assert_eq!(
        payment_customers(&server.received_requests().await.unwrap()),
        vec![new]
    );
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_checkout_with_no_buyer_email_gets_a_fresh_customer_each_time() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    mount_checkout(&server).await;
    Mock::given(method("POST"))
        .and(path("/customers"))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(json!({"resource": "customer", "id": "cst_anon"})),
        )
        .expect(2)
        .mount(&server)
        .await;
    for _ in 0..2 {
        let (status, body) = checkout(&state, &sale, None).await;
        assert_eq!(status, 200, "{body}");
    }
    server.verify().await;
}

// ── The customer's billing page: read, cancel at period end, resume ─────
//
// A customer's cancel must stop the renewals and nothing else: they paid for
// the period they are in. Mollie announces no cancellation, so the engine is
// the only place the licence can learn the paid-through date — and a resume
// is a new subscription on the same mandate, to which the licence must be
// re-linked or the next renewal finds nothing to extend.

async fn billing(
    state: &AppState,
    method: &str,
    uri: &str,
    body: Option<serde_json::Value>,
) -> (u16, serde_json::Value) {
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
    let body: serde_json::Value = test::read_body_json(resp).await;
    (status, body)
}

/// Mollie's view of the subscription: `answer` for the next `times` reads,
/// ahead of anything mounted before.
async fn mount_subscription_state(
    server: &MockServer,
    sale: &Sale,
    answer: serde_json::Value,
    priority: u8,
    times: Option<u64>,
) {
    let mock = Mock::given(method("GET"))
        .and(path(format!(
            "/customers/{}/subscriptions/{}",
            sale.customer, sale.subscription
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(answer))
        .with_priority(priority);
    match times {
        Some(n) => mock.up_to_n_times(n).mount(server).await,
        None => mock.mount(server).await,
    }
}

fn running(sale: &Sale, next_payment: chrono::NaiveDate, price: &str) -> serde_json::Value {
    json!({
        "id": sale.subscription,
        "customerId": sale.customer,
        "status": "active",
        "amount": {"currency": "EUR", "value": "12.50"},
        "interval": "1 month",
        "nextPaymentDate": next_payment.format("%Y-%m-%d").to_string(),
        "description": format!("Mollie product ({})", sale.first_payment),
        "metadata": {
            "sawabona_first_payment": sale.first_payment,
            "sawabona_plan_id": price,
            "sawabona_tenant": sale.buyer,
            "seats": "1"
        }
    })
}

async fn expiry_and_link(
    state: &AppState,
    licence: Uuid,
) -> (chrono::DateTime<chrono::Utc>, String) {
    sqlx::query_as::<_, (chrono::DateTime<chrono::Utc>, String)>(
        "SELECT l.expires_at, s.subscription_ref FROM licenses l \
           JOIN license_subscriptions s ON s.license_id = l.id WHERE l.id = $1",
    )
    .bind(licence)
    .fetch_one(state.db.as_ref())
    .await
    .expect("licence")
}

#[tokio::test]
#[serial]
async fn the_customers_cancel_keeps_the_paid_period_and_a_resume_renews_again() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    let licence = subscribed_licence(&state, &server, &sale).await;
    let paid_through = (chrono::Utc::now() + chrono::Duration::days(20)).date_naive();
    let paid_through_at = paid_through.and_hms_opt(0, 0, 0).unwrap().and_utc();

    // Two reads see it running: the page, then the cancel's own pre-read.
    mount_subscription_state(
        &server,
        &sale,
        running(&sale, paid_through, &sale.price),
        1,
        Some(2),
    )
    .await;
    let mut cancelled = running(&sale, paid_through, &sale.price);
    cancelled["status"] = json!("canceled");
    cancelled.as_object_mut().unwrap().remove("nextPaymentDate");
    mount_subscription_state(&server, &sale, cancelled.clone(), 2, None).await;
    mount_cancel(
        &server,
        &sale,
        ResponseTemplate::new(200).set_body_json(cancelled),
        1,
    )
    .await;

    let read = format!("/api/v1/subscription?tenant={}&provider=mollie", sale.buyer);
    let (status, body) = billing(&state, "GET", &read, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "active", "{body}");
    assert_eq!(body["renews"], true);
    assert_eq!(body["can_cancel"], true);
    assert_eq!(body["can_resume"], false);
    assert_eq!(body["plan_change_billed_now"], false);
    assert_eq!(body["plan_slug"], "pro");

    let who = json!({"tenant": sale.buyer, "provider": "mollie"});
    let (status, body) = billing(
        &state,
        "POST",
        "/api/v1/subscription/cancel",
        Some(who.clone()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "canceling");
    assert_eq!(body["renews"], false);
    // Nothing is cut off: the licence is active, trimmed to the day Mollie
    // would have charged next — the grace past it protects nobody now.
    assert_eq!(status_of(&state, licence).await, "active");
    let (expires, _) = expiry_and_link(&state, licence).await;
    assert_eq!(expires, paid_through_at);

    let (status, body) = billing(&state, "GET", &read, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "canceling", "{body}");
    assert_eq!(body["renews"], false);
    assert_eq!(body["can_cancel"], false);
    assert_eq!(body["can_resume"], true);
    assert_eq!(
        body["current_period_end"]
            .as_str()
            .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
            .map(|d| d.with_timezone(&chrono::Utc)),
        Some(paid_through_at)
    );

    // The customer changes their mind: a new subscription on the same
    // mandate, starting the day the old one would have charged.
    Mock::given(method("POST"))
        .and(path(format!("/customers/{}/subscriptions", sale.customer)))
        .and(wiremock::matchers::body_string_contains(
            "sawabona_resumed_from",
        ))
        .respond_with(
            ResponseTemplate::new(201)
                .set_body_json(json!({"id": "sub_resumed", "status": "active"})),
        )
        .with_priority(1)
        .expect(1)
        .mount(&server)
        .await;
    let (status, body) = billing(
        &state,
        "POST",
        "/api/v1/subscription/resume",
        Some(who.clone()),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["status"], "active");
    assert_eq!(body["renews"], true);

    let (expires, link) = expiry_and_link(&state, licence).await;
    // Re-linked, or the next renewal finds no licence to extend.
    assert_eq!(link, format!("{}/sub_resumed", sale.customer));
    // And the grace is back, since a renewal is expected again.
    assert!(expires > paid_through_at, "{expires}");

    // Asked again, nothing moves: the grace is counted from the day Mollie
    // charges next, not from an expiry that already carries it.
    Mock::given(method("GET"))
        .and(path(format!(
            "/customers/{}/subscriptions/sub_resumed",
            sale.customer
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "sub_resumed", "status": "active",
            "nextPaymentDate": paid_through.format("%Y-%m-%d").to_string()
        })))
        .mount(&server)
        .await;
    let (status, body) = billing(&state, "POST", "/api/v1/subscription/resume", Some(who)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(expiry_and_link(&state, licence).await.0, expires);

    let sent: serde_json::Value = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.method.as_str() == "POST")
        .filter_map(|r| serde_json::from_slice::<serde_json::Value>(&r.body).ok())
        .find(|b| b["metadata"]["sawabona_resumed_from"].is_string())
        .expect("the resume");
    assert_eq!(
        sent["startDate"],
        paid_through.format("%Y-%m-%d").to_string()
    );
    assert_eq!(sent["metadata"]["sawabona_plan_id"], sale.price);
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn another_tenant_cannot_read_or_cancel_this_subscription() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    subscribed_licence(&state, &server, &sale).await;
    mount_cancel(&server, &sale, ResponseTemplate::new(200), 0).await;

    let stranger = format!("buyer-{}", short());
    let (status, body) = billing(
        &state,
        "POST",
        "/api/v1/subscription/cancel",
        Some(json!({"tenant": stranger, "provider": "mollie"})),
    )
    .await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["reason"], "no_subscription");
    server.verify().await;
}

#[tokio::test]
#[serial]
async fn a_plan_change_on_mollie_lands_with_the_next_payment() {
    let server = mollie_server().await;
    let state = test_state().await;
    let sale = open_sale(&state, &server).await;
    let licence = subscribed_licence(&state, &server, &sale).await;
    let pool = state.db.as_ref();

    let business = Plan::new("Business".to_string(), sale.product, "business", 2500);
    PlanRepository::create(pool, &business).await.expect("plan");
    let business_price = format!("business-monthly-{}", short());
    insert_provider_price_mapping(
        pool,
        "mollie",
        &sale.account,
        sale.product,
        sale.product,
        business.id,
        &business_price,
        Some("month"),
        false,
        None,
        Some(2500),
        Some("EUR"),
    )
    .await
    .expect("mapping");

    let next = (chrono::Utc::now() + chrono::Duration::days(12)).date_naive();
    mount_subscription_state(
        &server,
        &sale,
        running(&sale, next, &sale.price),
        1,
        Some(1),
    )
    .await;
    let mut moved = running(&sale, next, &business_price);
    moved["amount"]["value"] = json!("25.00");
    // Every later read — the renewal's included — sees the new stamp.
    mount_subscription_state(&server, &sale, moved.clone(), 2, None).await;
    Mock::given(method("PATCH"))
        .and(path(format!(
            "/customers/{}/subscriptions/{}",
            sale.customer, sale.subscription
        )))
        .respond_with(ResponseTemplate::new(200).set_body_json(moved))
        .expect(1)
        .mount(&server)
        .await;

    let (status, body) = billing(
        &state,
        "POST",
        "/api/v1/subscription/plan",
        Some(json!({
            "tenant": sale.buyer,
            "plan_slug": "business",
            "billing_interval": "monthly",
            "provider": "mollie"
        })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    // An upgrade, and still not billed now: Mollie cannot prorate, and the
    // answer says when the customer actually moves.
    assert_eq!(body["effective"], "at_renewal", "{body}");
    assert!(body["effective_at"]
        .as_str()
        .unwrap()
        .starts_with(&next.format("%Y-%m-%d").to_string()));

    let patched: serde_json::Value = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.method.as_str() == "PATCH")
        .map(|r| serde_json::from_slice(&r.body).unwrap())
        .unwrap();
    assert_eq!(
        patched["amount"],
        json!({"currency": "EUR", "value": "25.00"})
    );
    assert_eq!(patched["metadata"]["sawabona_plan_id"], business_price);

    // Until that payment, the licence is still on Pro.
    assert_ne!(plan_of(&state, licence).await, Some(business.id));

    // The next payment is paid: it carries the new stamp, and the licence moves.
    let renewal = format!("tr_rec{}", short());
    mount_recurring(&server, &sale, &renewal, "paid").await;
    let (status, body) = deliver(&state, &sale.account, &renewal).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(plan_of(&state, licence).await, Some(business.id));
    server.verify().await;
}

async fn plan_of(state: &AppState, licence: Uuid) -> Option<Uuid> {
    sqlx::query_scalar::<_, Option<Uuid>>("SELECT plan_id FROM licenses WHERE id = $1")
        .bind(licence)
        .fetch_one(state.db.as_ref())
        .await
        .expect("plan")
}
