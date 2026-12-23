//! A paid subscription that ENDS is announced — at the end, not at the cancel.
//!
//! The engine used to enforce an ending and tell nobody: a provider's terminal
//! event suspended the licence, a Mollie subscription simply let it reach its
//! `expires_at`, and a gateway — which hears only what is announced — kept the
//! organisation on its paid plan for ever. Two announcements close that:
//!
//! * `license.suspended` (reason `subscription_ended`), in the transaction that
//!   suspends the licence on the provider's terminal event;
//! * `license.expired`, from a sweep, once per (licence, `expires_at`), for a
//!   subscription licence whose paid period ran out unrenewed.
//!
//! What must NOT happen is just as much the contract: a cancellation scheduled
//! for the period's end keeps the licence active and announces nothing until
//! the date passes.
//!
//! Runs against the PostgreSQL named by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here.

use std::sync::{Arc, Mutex};

use actix_web::web;
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use serde_json::{json, Value};
use serial_test::serial;
use uuid::Uuid;

use sawabona_api::handlers::webhooks::{handle_cancellation_scheduled, handle_subscription_ended};
use sawabona_api::services::TenantService;
use sawabona_api::state::AppState;
use sawabona_core::challenge::{
    ChallengeConfig, ChallengeEngine, ChallengeParameters, InMemoryChallengeStorage,
    OperationConfig,
};
use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{
    extend_license_expiry, record_license_subscription, LicenseRepository, PlanRepository,
    ProductRepository,
};
use sawabona_core::models::{License, LicenseStatus, Plan, Product};
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use sawabona_core::services::{PaymentProvider, WebhookEvent};
use sawabona_core::webhooks::expiry::announce_expired_subscription_licenses;

mod common;

/// The provider account the subscription was taken on.
const ACCOUNT: &str = "@owner";
/// Enough to take every expired licence the shared test database holds in one
/// sweep, so another test's leftovers never push this test's licence out.
const SWEEP: i64 = 10_000;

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

fn short() -> String {
    Uuid::new_v4().simple().to_string()[..8].to_string()
}

/// A product and a plan of its own.
async fn catalogue(state: &web::Data<AppState>) -> (Uuid, Uuid) {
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
    let plan = Plan::new("Pro".to_string(), product.id, "pro", 4900);
    PlanRepository::create(pool, &plan).await.expect("plan");
    (product.id, plan.id)
}

/// An active licence of `tenant`, expiring at `expires_at`.
async fn licence_of(
    state: &web::Data<AppState>,
    tenant: &str,
    (product, plan): (Uuid, Uuid),
    expires_at: DateTime<Utc>,
) -> Uuid {
    let pool = state.db();
    let licence = License::with_tenant(
        tenant.to_string(),
        &format!("saw_k_{}", Uuid::new_v4().simple()),
        product,
        plan,
        1,
        30,
    );
    LicenseRepository::create(pool, &licence)
        .await
        .expect("licence");
    sqlx::query("UPDATE licenses SET expires_at = $2, status = 'active' WHERE id = $1")
        .bind(licence.id)
        .bind(expires_at)
        .execute(pool)
        .await
        .expect("expiry");
    licence.id
}

/// An active licence funded by Paddle subscription `sub`, the way delivery
/// links it.
async fn subscribed(state: &web::Data<AppState>, sub: &str, expires_at: DateTime<Utc>) -> Uuid {
    let tenant = format!("org-{}", short());
    let id = licence_of(state, &tenant, catalogue(state).await, expires_at).await;
    record_license_subscription(state.db(), id, "Paddle", ACCOUNT, sub)
        .await
        .expect("link subscription");
    id
}

fn paddle_event(event_type: &str, sub: &str, data: Value) -> WebhookEvent {
    let event_id = format!("evt_{}", short());
    WebhookEvent {
        event_id: event_id.clone(),
        event_type: event_type.to_string(),
        provider: PaymentProvider::Paddle,
        subscription_id: Some(sub.to_string()),
        customer_id: None,
        timestamp: Utc::now(),
        data: json!({"event_id": event_id, "event_type": event_type, "data": data}),
    }
}

/// Paddle's terminal event: the subscription has ended, at period end.
fn canceled(sub: &str) -> WebhookEvent {
    paddle_event(
        "subscription.canceled",
        sub,
        json!({"id": sub, "status": "canceled", "scheduled_change": null}),
    )
}

/// Paddle's notice that the customer cancelled — effective at the end of the
/// period they paid for, which is `paid_through`.
fn cancellation_scheduled(sub: &str, paid_through: DateTime<Utc>) -> WebhookEvent {
    let at = paid_through.to_rfc3339_opts(SecondsFormat::Secs, true);
    paddle_event(
        "subscription.updated",
        sub,
        json!({
            "id": sub,
            "status": "active",
            "scheduled_change": {"action": "cancel", "effective_at": at},
            "current_billing_period": {
                "starts_at": (paid_through - Duration::days(30))
                    .to_rfc3339_opts(SecondsFormat::Secs, true),
                "ends_at": at,
            },
        }),
    )
}

/// Every announcement of `event_type` about `licence`, oldest first.
async fn announced(state: &web::Data<AppState>, licence: Uuid, event_type: &str) -> Vec<Value> {
    sqlx::query_scalar(
        "SELECT payload FROM webhook_event_obligations \
          WHERE event_type = $1 AND payload->'data'->>'license_id' = $2 \
          ORDER BY created_at",
    )
    .bind(event_type)
    .bind(licence.to_string())
    .fetch_all(state.db())
    .await
    .expect("read obligations")
}

async fn endings(state: &web::Data<AppState>, licence: Uuid) -> usize {
    announced(state, licence, "license.suspended").await.len()
        + announced(state, licence, "license.expired").await.len()
}

async fn licence(state: &web::Data<AppState>, id: Uuid) -> License {
    LicenseRepository::get_by_id(state.db(), id)
        .await
        .expect("read licence")
        .expect("licence exists")
}

/// The sweep reads every licence in the shared database, not just this test's:
/// one test sweeping a month ahead would announce another test's licence as
/// expired before that test had ended it. Hence `#[serial]` on every test here.
async fn sweep(state: &web::Data<AppState>, now: DateTime<Utc>) {
    announce_expired_subscription_licenses(state.db(), now, SWEEP)
        .await
        .expect("sweep");
}

#[actix_web::test]
#[serial(subscription_sweep)]
async fn a_paddle_cancellation_suspends_and_announces_once() {
    let state = state().await;
    let sub = format!("sub_{}", short());
    let id = subscribed(&state, &sub, Utc::now() + Duration::days(3)).await;

    handle_subscription_ended(&state, PaymentProvider::Paddle, ACCOUNT, &canceled(&sub))
        .await
        .expect("the ending is applied");
    let held = licence(&state, id).await;
    assert_eq!(held.status, LicenseStatus::Suspended);

    let suspended = announced(&state, id, "license.suspended").await;
    assert_eq!(suspended.len(), 1, "one ending, one announcement");
    let event = &suspended[0];
    assert_eq!(event["type"], "license.suspended");
    assert_eq!(event["tenant_id"], held.tenant_id.as_str());
    let data = &event["data"];
    assert_eq!(data["reason"], "subscription_ended");
    assert_eq!(data["tenant_id"], held.tenant_id.as_str());
    assert_eq!(data["product_id"], held.product_id.to_string());
    assert_eq!(data["plan_id"], held.plan_id.to_string());
    assert_eq!(data["plan_slug"], "pro");
    assert_eq!(data["status"], "suspended");
    assert!(data["superseded_by"].is_null(), "{data}");

    // The provider delivers it again: nothing new is announced.
    handle_subscription_ended(&state, PaymentProvider::Paddle, ACCOUNT, &canceled(&sub))
        .await
        .expect("a replay is acknowledged");
    assert_eq!(announced(&state, id, "license.suspended").await.len(), 1);

    // And a suspended licence is not announced a second time as expired once
    // its date passes: its ending was told already.
    sweep(&state, Utc::now() + Duration::days(4)).await;
    assert!(announced(&state, id, "license.expired").await.is_empty());
}

#[actix_web::test]
#[serial(subscription_sweep)]
async fn a_cancellation_at_period_end_keeps_the_licence_until_its_date_then_announces_once() {
    let state = state().await;
    let sub = format!("sub_{}", short());
    let paid_through = Utc::now() + Duration::days(30);
    // Created with the renewal grace past the paid-through date.
    let id = subscribed(&state, &sub, paid_through + Duration::days(3)).await;

    // The customer cancels: Paddle says the subscription stops renewing at
    // the end of the period they paid for.
    handle_cancellation_scheduled(
        &state,
        PaymentProvider::Paddle,
        ACCOUNT,
        &cancellation_scheduled(&sub, paid_through),
    )
    .await
    .expect("the cancellation notice is applied");

    let held = licence(&state, id).await;
    assert_eq!(
        held.status,
        LicenseStatus::Active,
        "the paid period is kept, in full"
    );
    assert_eq!(
        held.expires_at.timestamp(),
        paid_through.timestamp(),
        "only the grace is withdrawn"
    );
    assert_eq!(
        endings(&state, id).await,
        0,
        "nothing is announced when the cancel is requested"
    );

    // Any time before the date: still nothing.
    sweep(&state, Utc::now()).await;
    sweep(&state, paid_through - Duration::seconds(1)).await;
    assert_eq!(endings(&state, id).await, 0, "announced before the end");

    // The date passes with no renewal.
    let after = paid_through + Duration::seconds(1);
    sweep(&state, after).await;
    let expired = announced(&state, id, "license.expired").await;
    assert_eq!(expired.len(), 1);
    let data = &expired[0]["data"];
    assert_eq!(data["reason"], "expired");
    assert_eq!(data["tenant_id"], held.tenant_id.as_str());
    assert_eq!(data["expires_at"], held.expires_at.to_rfc3339());

    // A second sweep announces nothing more, and the licence is left as it
    // was: validation already refuses an expired key.
    sweep(&state, after).await;
    sweep(&state, after + Duration::days(1)).await;
    assert_eq!(announced(&state, id, "license.expired").await.len(), 1);
    assert!(announced(&state, id, "license.suspended").await.is_empty());
    assert_eq!(licence(&state, id).await.status, LicenseStatus::Active);
}

#[actix_web::test]
#[serial(subscription_sweep)]
async fn a_renewal_moves_the_announcement_to_the_new_date() {
    let state = state().await;
    let sub = format!("sub_{}", short());
    let first = Utc::now() + Duration::days(5);
    let id = subscribed(&state, &sub, first).await;

    // Renewed before the date: nothing is due at the old date.
    let renewed = first + Duration::days(30);
    assert!(extend_license_expiry(state.db(), id, renewed)
        .await
        .expect("renew"));
    sweep(&state, first + Duration::days(1)).await;
    assert_eq!(endings(&state, id).await, 0, "a renewed licence expired");

    // The new date passes unrenewed: announced once.
    sweep(&state, renewed + Duration::seconds(1)).await;
    assert_eq!(announced(&state, id, "license.expired").await.len(), 1);

    // Renewed late — after the expiry was announced. The new period has a
    // date of its own, and its expiry is announced too, once.
    let again = renewed + Duration::days(30);
    assert!(extend_license_expiry(state.db(), id, again)
        .await
        .expect("late renewal"));
    sweep(&state, renewed + Duration::days(1)).await;
    assert_eq!(announced(&state, id, "license.expired").await.len(), 1);
    sweep(&state, again + Duration::seconds(1)).await;
    sweep(&state, again + Duration::seconds(2)).await;
    let expired = announced(&state, id, "license.expired").await;
    assert_eq!(expired.len(), 2);
    assert_eq!(
        expired[1]["data"]["expires_at"],
        licence(&state, id).await.expires_at.to_rfc3339()
    );
}

#[actix_web::test]
#[serial(subscription_sweep)]
async fn a_licence_no_subscription_funds_is_never_announced_as_expired() {
    // A prepaid period or an operator's licence ends by design; nothing
    // stopped paying, and the sweep is about subscriptions.
    let state = state().await;
    let tenant = format!("org-{}", short());
    let id = licence_of(
        &state,
        &tenant,
        catalogue(&state).await,
        Utc::now() + Duration::days(1),
    )
    .await;
    sweep(&state, Utc::now() + Duration::days(2)).await;
    assert_eq!(endings(&state, id).await, 0);
}

#[actix_web::test]
#[serial(subscription_sweep)]
async fn an_ending_names_the_licence_that_still_stands() {
    // The customer took out a new subscription before the old one ran out.
    // The old one's ending names the new licence, so a gateway does not lower
    // the plan of somebody who is still paying.
    let state = state().await;
    let sub = format!("sub_{}", short());
    let ends = Utc::now() + Duration::days(2);
    let old = subscribed(&state, &sub, ends).await;
    let held = licence(&state, old).await;
    let new = licence_of(
        &state,
        &held.tenant_id,
        (held.product_id, held.plan_id),
        Utc::now() + Duration::days(40),
    )
    .await;

    sweep(&state, ends + Duration::seconds(1)).await;
    let expired = announced(&state, old, "license.expired").await;
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0]["data"]["superseded_by"], new.to_string());
}
