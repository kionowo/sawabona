//! Storing an ISV's payment credentials, driven through the real route with a
//! fake Stripe that remembers its endpoints and a database that fails on cue.
//!
//! The setup changes the ISV's provider account (an intake endpoint whose
//! signing secret is shown once, at creation) and then writes our database.
//! A database error in the first read was taken for "no secret stored", which
//! deleted a working account's endpoint; an error in the final write lost the
//! only copy of a new secret. Failures are injected with a table hidden for one
//! call and a trigger that refuses one tenant's row.

mod common;

use actix_web::{test, web};
use serde_json::json;
use serial_test::serial;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use uuid::Uuid;
use wiremock::matchers::{method, path, path_regex};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate};

use sawabona_api::routes::create_router;
use sawabona_api::services::TenantService;
use sawabona_api::state::AppState;
use sawabona_core::challenge::{
    ChallengeConfig, ChallengeEngine, ChallengeParameters, InMemoryChallengeStorage,
    OperationConfig,
};
use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::list_tenant_provider_configs;
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};

/// Migrations run once per test binary.
static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

const ADMIN_KEY: &str = "provider-setup-admin-key";

async fn test_state_with(tweak: impl FnOnce(&mut Config)) -> AppState {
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

    // The binary registers its providers at start-up; a test that skips this
    // step gets "provider not configured" from every webhook and proves
    // nothing about the ones it meant to exercise.
    let _ = sawabona_api::services::payment_bootstrap::register_configured_providers();

    tweak(&mut config);

    let db = create_pool(&config.database)
        .await
        .expect("test DB connection failed");
    // The schema, not just a connection: these tests read tables a fresh test
    // database does not have yet.
    //
    // ONCE per binary, not once per test. The whole migration set is some forty
    // statements; re-running it before each of thirty-six tests was most of
    // what this suite spent its time on, and it cannot have changed in between.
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

/// Stripe's webhook-endpoint API, with memory: what was created is listed
/// until it is deleted.
#[derive(Default)]
struct FakeStripe {
    endpoint: Mutex<Option<(String, String)>>,
    created: AtomicUsize,
    deleted: AtomicUsize,
    refuse_create: std::sync::atomic::AtomicBool,
    refuse_delete: std::sync::atomic::AtomicBool,
}

struct Endpoints(Arc<FakeStripe>);

impl Respond for Endpoints {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let fake = &self.0;
        match request.method.as_str() {
            "GET" => {
                let data = match fake.endpoint.lock().unwrap().clone() {
                    Some((id, url)) => json!([{
                        "id": id, "url": url, "status": "enabled",
                        "enabled_events": ["*"],
                    }]),
                    None => json!([]),
                };
                ResponseTemplate::new(200).set_body_json(json!({"data": data}))
            }
            // Widening an existing endpoint's events: accepted, nothing created.
            "POST" if request.url.path() != "/v1/webhook_endpoints" => {
                ResponseTemplate::new(200).set_body_json(json!({"updated": true}))
            }
            "POST" => {
                if fake.refuse_create.load(Ordering::SeqCst) {
                    return ResponseTemplate::new(500).set_body_json(json!({"error": "down"}));
                }
                let url = form_value(&request.body, "url").unwrap_or_default();
                let id = format!("we_{}", fake.created.fetch_add(1, Ordering::SeqCst) + 1);
                *fake.endpoint.lock().unwrap() = Some((id.clone(), url.clone()));
                ResponseTemplate::new(200).set_body_json(json!({
                    "id": id, "url": url, "status": "enabled",
                    "secret": format!("whsec_{}", Uuid::new_v4().simple()),
                }))
            }
            "DELETE" => {
                if fake.refuse_delete.load(Ordering::SeqCst) {
                    return ResponseTemplate::new(500).set_body_json(json!({"error": "down"}));
                }
                fake.deleted.fetch_add(1, Ordering::SeqCst);
                *fake.endpoint.lock().unwrap() = None;
                ResponseTemplate::new(200).set_body_json(json!({"deleted": true}))
            }
            _ => ResponseTemplate::new(405),
        }
    }
}

/// One field of a form-encoded body, percent-decoded.
fn form_value(body: &[u8], key: &str) -> Option<String> {
    let body = std::str::from_utf8(body).ok()?;
    let raw = body
        .split('&')
        .find_map(|pair| pair.strip_prefix(&format!("{key}=")))?;
    let bytes = raw.replace('+', " ").into_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

async fn fake_stripe() -> (MockServer, Arc<FakeStripe>) {
    let server = MockServer::start().await;
    let fake = Arc::new(FakeStripe::default());
    Mock::given(method("GET"))
        .and(path("/v1/prices"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
        .mount(&server)
        .await;
    Mock::given(path_regex(r"^/v1/webhook_endpoints(/[^/]+)?$"))
        .respond_with(Endpoints(fake.clone()))
        .mount(&server)
        .await;
    std::env::set_var("SAWABONA_PAYMENT__STRIPE__BASE_URL", server.uri());
    (server, fake)
}

async fn state() -> AppState {
    test_state_with(|cfg| {
        cfg.api_keys.admin_keys.push(ADMIN_KEY.to_string());
        cfg.api_keys.normalize();
    })
    .await
}

fn isv() -> String {
    format!("isv{}", Uuid::new_v4().simple())
}

async fn save(state: &AppState, tenant: &str, api_key: &str) -> (u16, serde_json::Value) {
    save_to(state, tenant, "stripe", api_key).await
}

async fn save_to(
    state: &AppState,
    tenant: &str,
    provider: &str,
    api_key: &str,
) -> (u16, serde_json::Value) {
    save_json(
        state,
        tenant,
        provider,
        json!({"api_key": api_key, "public_url": "https://engine.test"}),
    )
    .await
}

async fn save_json(
    state: &AppState,
    tenant: &str,
    provider: &str,
    body: serde_json::Value,
) -> (u16, serde_json::Value) {
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::put()
        .uri(&format!(
            "/api/v1/admin/payments/tenants/{tenant}/{provider}"
        ))
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .set_json(body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    (status, body)
}

async fn stored_secret(state: &AppState, tenant: &str) -> Option<(bool, bool)> {
    list_tenant_provider_configs(state.db.as_ref(), tenant)
        .await
        .expect("read")
        .into_iter()
        .find(|r| r.provider == "stripe" && (r.enabled || r.has_webhook_secret))
        .map(|r| (r.enabled, r.has_webhook_secret))
}

/// Refuse every write of this tenant's Stripe row until dropped.
async fn refuse_saves_for(state: &AppState, tenant: &str) -> String {
    let pool = state.db.as_ref();
    sqlx::query(
        "CREATE OR REPLACE FUNCTION provider_setup_test_refuse() RETURNS trigger AS $$ \
         BEGIN IF NEW.tenant_id = TG_ARGV[0] THEN RAISE EXCEPTION 'injected save failure'; END IF; \
         RETURN NEW; END $$ LANGUAGE plpgsql",
    )
    .execute(pool)
    .await
    .expect("function");
    let name = format!("refuse_{}", Uuid::new_v4().simple());
    sqlx::query(&format!(
        "CREATE TRIGGER {name} BEFORE INSERT OR UPDATE ON stripe_config FOR EACH ROW \
         EXECUTE FUNCTION provider_setup_test_refuse('{tenant}')"
    ))
    .execute(pool)
    .await
    .expect("trigger");
    name
}

async fn allow_saves(state: &AppState, trigger: &str) {
    sqlx::query(&format!(
        "DROP TRIGGER IF EXISTS {trigger} ON stripe_config"
    ))
    .execute(state.db.as_ref())
    .await
    .expect("drop trigger");
}

/// A read of the stored configuration that fails changes nothing remotely.
#[tokio::test]
#[serial]
async fn a_failed_configuration_read_changes_nothing_on_the_provider() {
    let (_server, fake) = fake_stripe().await;
    let state = state().await;
    let tenant = isv();

    // The listing reads every provider's table; hiding one makes it fail.
    let pool = state.db.as_ref();
    sqlx::query("ALTER TABLE pawapay_config RENAME TO pawapay_config_hidden_by_test")
        .execute(pool)
        .await
        .expect("hide");
    let (status, body) = save(&state, &tenant, "sk_test_isv_key").await;
    sqlx::query("ALTER TABLE pawapay_config_hidden_by_test RENAME TO pawapay_config")
        .execute(pool)
        .await
        .expect("restore");

    assert_eq!(status, 503, "{body}");
    assert_eq!(
        fake.created.load(Ordering::SeqCst),
        0,
        "no endpoint created"
    );
    assert_eq!(
        fake.deleted.load(Ordering::SeqCst),
        0,
        "no endpoint removed"
    );
    assert_eq!(stored_secret(&state, &tenant).await, None, "nothing stored");
}

/// A final save that fails removes the endpoint it created; a retry recovers.
#[tokio::test]
#[serial]
async fn a_failed_final_save_removes_its_endpoint_and_a_retry_recovers() {
    let (_server, fake) = fake_stripe().await;
    let state = state().await;
    let tenant = isv();

    let trigger = refuse_saves_for(&state, &tenant).await;
    let (status, body) = save(&state, &tenant, "sk_test_isv_key").await;
    allow_saves(&state, &trigger).await;

    assert_eq!(status, 503, "{body}");
    assert_eq!(fake.created.load(Ordering::SeqCst), 1);
    assert_eq!(
        fake.deleted.load(Ordering::SeqCst),
        1,
        "the orphan endpoint was removed"
    );
    assert!(fake.endpoint.lock().unwrap().is_none());

    let (status, body) = save(&state, &tenant, "sk_test_isv_key").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["enabled"], json!(true), "{body}");
    assert_eq!(stored_secret(&state, &tenant).await, Some((true, true)));
    assert!(fake.endpoint.lock().unwrap().is_some(), "one live endpoint");
}

/// Even when the compensating removal fails, the next save recovers.
#[tokio::test]
#[serial]
async fn a_failed_save_whose_removal_also_fails_is_recovered_by_the_next_save() {
    let (_server, fake) = fake_stripe().await;
    let state = state().await;
    let tenant = isv();

    fake.refuse_delete.store(true, Ordering::SeqCst);
    let trigger = refuse_saves_for(&state, &tenant).await;
    let (status, _) = save(&state, &tenant, "sk_test_isv_key").await;
    allow_saves(&state, &trigger).await;
    fake.refuse_delete.store(false, Ordering::SeqCst);
    assert_eq!(status, 503);
    assert!(
        fake.endpoint.lock().unwrap().is_some(),
        "an endpoint with a lost secret remains"
    );

    let (status, body) = save(&state, &tenant, "sk_test_isv_key").await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(body["enabled"], json!(true), "{body}");
    assert_eq!(
        fake.created.load(Ordering::SeqCst),
        2,
        "replaced by a fresh endpoint"
    );
    assert_eq!(stored_secret(&state, &tenant).await, Some((true, true)));
}

/// A working account whose re-save fails keeps its endpoint and its secret.
#[tokio::test]
#[serial]
async fn a_working_account_whose_update_fails_keeps_its_endpoint() {
    let (_server, fake) = fake_stripe().await;
    let state = state().await;
    let tenant = isv();
    let (status, body) = save(&state, &tenant, "sk_test_isv_key").await;
    assert_eq!(status, 200, "{body}");
    let endpoint = fake.endpoint.lock().unwrap().clone();

    let trigger = refuse_saves_for(&state, &tenant).await;
    let (status, body) = save(&state, &tenant, "sk_test_isv_rotated_key").await;
    allow_saves(&state, &trigger).await;

    assert_eq!(status, 503, "{body}");
    assert_eq!(
        fake.deleted.load(Ordering::SeqCst),
        0,
        "the working endpoint was not touched"
    );
    assert_eq!(*fake.endpoint.lock().unwrap(), endpoint);
    assert_eq!(
        stored_secret(&state, &tenant).await,
        Some((true, true)),
        "its secret is still stored"
    );
}

/// An endpoint creation the provider refuses stores the account disabled.
#[tokio::test]
#[serial]
async fn a_refused_endpoint_creation_stores_the_account_disabled() {
    let (_server, fake) = fake_stripe().await;
    let state = state().await;
    let tenant = isv();
    fake.refuse_create.store(true, Ordering::SeqCst);

    let (status, body) = save(&state, &tenant, "sk_test_isv_key").await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["enabled"],
        json!(false),
        "no secret, so not enabled: {body}"
    );
    assert_eq!(body["webhook_registered"], json!(false), "{body}");
    assert_eq!(fake.deleted.load(Ordering::SeqCst), 0);
}

/// An endpoint we hold no secret for, which the provider refuses to remove:
/// nothing is stored and nothing is created beside it.
#[tokio::test]
#[serial]
async fn a_refused_endpoint_removal_stores_nothing() {
    let (_server, fake) = fake_stripe().await;
    let state = state().await;
    let tenant = isv();
    *fake.endpoint.lock().unwrap() = Some((
        "we_stale".to_string(),
        format!("https://engine.test/api/v1/webhooks/stripe/t/{tenant}"),
    ));
    fake.refuse_delete.store(true, Ordering::SeqCst);

    let (status, body) = save(&state, &tenant, "sk_test_isv_key").await;

    assert_eq!(status, 400, "{body}");
    assert_eq!(fake.created.load(Ordering::SeqCst), 0);
    assert_eq!(stored_secret(&state, &tenant).await, None);
}

/// Two saves at once leave one endpoint and a stored secret for it.
#[tokio::test]
#[serial]
async fn two_saves_at_once_create_one_endpoint() {
    let (_server, fake) = fake_stripe().await;
    let state = state().await;
    let tenant = isv();

    let (a, b) = futures::join!(
        save(&state, &tenant, "sk_test_isv_key"),
        save(&state, &tenant, "sk_test_isv_key")
    );

    assert_eq!((a.0, b.0), (200, 200), "{} / {}", a.1, b.1);
    assert_eq!(
        fake.created.load(Ordering::SeqCst),
        1,
        "one endpoint, not two"
    );
    assert_eq!(fake.deleted.load(Ordering::SeqCst), 0);
    assert_eq!(stored_secret(&state, &tenant).await, Some((true, true)));
}

/// Saving a working account again — a rotated key — keeps it enabled.
#[tokio::test]
#[serial]
async fn re_saving_a_working_account_keeps_it_enabled() {
    let (_server, fake) = fake_stripe().await;
    let state = state().await;
    let tenant = isv();
    let (status, body) = save(&state, &tenant, "sk_test_isv_key").await;
    assert_eq!(
        (status, body["enabled"].clone()),
        (200, json!(true)),
        "{body}"
    );

    let (status, body) = save(&state, &tenant, "sk_test_isv_rotated_key").await;

    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["enabled"],
        json!(true),
        "the stored secret still verifies: {body}"
    );
    assert_eq!(stored_secret(&state, &tenant).await, Some((true, true)));
    assert_eq!(
        fake.created.load(Ordering::SeqCst),
        1,
        "its endpoint is reused"
    );
}

/// `(enabled, has_webhook_secret)` of one provider's row for a tenant.
// Only the Mollie and pawaPay tests read it, and they compile only with their
// provider's feature; ungated, the default build fails clippy on dead code.
#[cfg(any(feature = "mollie", feature = "pawapay"))]
async fn stored_row(state: &AppState, tenant: &str, provider: &str) -> Option<(bool, bool)> {
    list_tenant_provider_configs(state.db.as_ref(), tenant)
        .await
        .expect("read")
        .into_iter()
        .find(|r| r.provider == provider)
        .map(|r| (r.enabled, r.has_webhook_secret))
}

/// A setup whose endpoint could not be created is stored disabled, and a
/// disabled account takes no payment: the checkout is refused before the
/// provider is asked for a session.
#[tokio::test]
#[serial]
async fn a_failed_endpoint_setup_cannot_collect_payment() {
    use sawabona_core::db::repositories::{PlanRepository, ProductRepository};
    use sawabona_core::models::{Plan, Product};

    let (server, fake) = fake_stripe().await;
    Mock::given(method("POST"))
        .and(path("/v1/checkout/sessions"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "id": "cs_never", "url": "https://checkout.test/never",
        })))
        .expect(0)
        .mount(&server)
        .await;
    let state = state().await;
    let tenant = isv();
    fake.refuse_create.store(true, Ordering::SeqCst);

    let (status, body) = save(&state, &tenant, "sk_test_isv_key").await;
    assert_eq!(
        (status, body["enabled"].clone()),
        (200, json!(false)),
        "{body}"
    );

    // A product this tenant sells, priced on its own account.
    let pool = state.db.as_ref();
    let short: String = Uuid::new_v4()
        .simple()
        .to_string()
        .chars()
        .take(8)
        .collect();
    let product = Product::new(
        format!("Setup {short}"),
        format!("setup-{short}"),
        "1.0.0".to_string(),
    );
    ProductRepository::create(pool, &product)
        .await
        .expect("product");
    sqlx::query("UPDATE products SET tenant_id = $2 WHERE id = $1")
        .bind(product.id)
        .bind(&tenant)
        .execute(pool)
        .await
        .expect("ownership");
    let plan = Plan::new("Setup".to_string(), product.id, "team", 4900);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let price = format!("price_setup_{}", Uuid::new_v4().simple());
    sawabona_core::db::repositories::insert_provider_price_mapping(
        pool,
        "stripe",
        &tenant,
        product.id,
        product.id,
        plan.id,
        &price,
        Some("month"),
        false,
        None,
        None,
        None,
    )
    .await
    .expect("mapping");

    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
    let req = test::TestRequest::post()
        .uri("/api/v1/checkout")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .set_json(json!({
            "provider": "stripe",
            "price_id": price,
            "seller": tenant,
            "tenant": format!("buyer{}", Uuid::new_v4().simple()),
            "seats": 1,
            "one_off": false,
            "success_url": "https://example.test/ok",
            "cancel_url": "https://example.test/no",
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;

    assert_eq!(status, 409, "{body}");
    assert_eq!(body["reason"], json!("payment_account_disabled"), "{body}");
    server.verify().await;
}

/// Mollie holds no shared secret: a proven key and a callback on this engine's
/// intake enable it, with no dummy secret.
#[cfg(feature = "mollie")]
#[tokio::test]
#[serial]
async fn mollie_is_enabled_without_a_webhook_secret() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/methods"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!({"count": 0, "_embedded": {"methods": []}})),
        )
        .mount(&server)
        .await;
    std::env::set_var("SAWABONA_PAYMENT__MOLLIE__BASE_URL", server.uri());
    std::env::set_var("SAWABONA_PAYMENT_PROVIDERS", "stripe,mollie,pawapay");
    let state = state().await;
    let tenant = isv();

    let (status, body) = save_to(&state, &tenant, "mollie", "test_isv_mollie_key").await;
    std::env::remove_var("SAWABONA_PAYMENT__MOLLIE__BASE_URL");

    assert_eq!(status, 200, "{body}");
    assert_eq!(body["enabled"], json!(true), "{body}");
    assert_eq!(body["key_verified"], json!(true), "{body}");
    assert_eq!(
        stored_row(&state, &tenant, "mollie").await,
        Some((true, false))
    );
}

/// pawaPay signs with its own published key, so it needs no shared secret —
/// but its callback URL and signed callbacks are set by hand in its dashboard.
/// An API token alone stays disabled; a confirmation of this callback, with
/// signing on, enables collection and is kept for later saves.
#[cfg(feature = "pawapay")]
#[tokio::test]
#[serial]
async fn pawapay_collects_only_once_its_callback_and_signing_are_confirmed() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/active-conf"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"countries": []})))
        .mount(&server)
        .await;
    std::env::set_var("SAWABONA_PAYMENT__PAWAPAY__BASE_URL", server.uri());
    std::env::set_var("SAWABONA_PAYMENT_PROVIDERS", "stripe,mollie,pawapay");
    let state = state().await;
    let tenant = isv();
    let token = "pawapay_isv_api_token";

    // The token alone: proven, and still not ready to collect.
    let (status, body) = save_to(&state, &tenant, "pawapay", token).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["key_verified"], json!(true), "{body}");
    assert_eq!(body["enabled"], json!(false), "{body}");
    assert_eq!(
        body["callback_confirmation_required"],
        json!(true),
        "{body}"
    );
    assert!(body["webhook_setup_url"].is_string(), "{body}");
    assert_eq!(
        stored_row(&state, &tenant, "pawapay").await,
        Some((false, false))
    );
    let webhook_url = body["webhook_url"]
        .as_str()
        .expect("webhook_url")
        .to_string();

    let confirm = |url: &str, signed: bool| {
        json!({
            "api_key": token,
            "public_url": "https://engine.test",
            "callback_confirmed_url": url,
            "signed_callbacks_enabled": signed,
        })
    };
    // A confirmation of another address, or of unsigned callbacks, is refused.
    let (status, body) = save_json(
        &state,
        &tenant,
        "pawapay",
        confirm("https://elsewhere.test/cb", true),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let (status, body) = save_json(&state, &tenant, "pawapay", confirm(&webhook_url, false)).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(
        stored_row(&state, &tenant, "pawapay").await,
        Some((false, false))
    );

    // Confirmed: enabled, still with no shared secret.
    let (status, body) = save_json(&state, &tenant, "pawapay", confirm(&webhook_url, true)).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["enabled"], json!(true), "{body}");
    assert_eq!(
        body["callback_confirmation_required"],
        json!(false),
        "{body}"
    );
    assert_eq!(
        stored_row(&state, &tenant, "pawapay").await,
        Some((true, false))
    );

    // A later save — a rotated token — keeps the stored confirmation.
    let (status, body) = save_to(&state, &tenant, "pawapay", "pawapay_isv_rotated_token").await;
    std::env::remove_var("SAWABONA_PAYMENT__PAWAPAY__BASE_URL");
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["enabled"],
        json!(true),
        "the confirmation was stored: {body}"
    );
}

/// The console's "Test" button on the platform's own pawaPay account. The
/// health check had no pawaPay arm, so it answered "Unknown provider" to a
/// token that worked — the one check an operator runs after rotating it.
#[cfg(feature = "pawapay")]
#[tokio::test]
#[serial]
async fn the_platform_pawapay_token_can_be_tested() {
    let token = "pawapay_platform_api_token";
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v2/active-conf"))
        .and(wiremock::matchers::header(
            "Authorization",
            format!("Bearer {token}").as_str(),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"countries": []})))
        .mount(&server)
        .await;
    std::env::set_var("SAWABONA_PAYMENT__PAWAPAY__BASE_URL", server.uri());
    std::env::set_var("SAWABONA_PAYMENT_PROVIDERS", "stripe,mollie,pawapay");
    let state = state().await;
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let saved = test::TestRequest::put()
        .uri("/api/v1/admin/payments/providers/pawapay")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .set_json(json!({"api_key": token, "enabled": true}))
        .to_request();
    let resp = test::call_service(&app, saved).await;
    assert_eq!(resp.status().as_u16(), 200);

    let tested = test::TestRequest::post()
        .uri("/api/v1/admin/payments/providers/pawapay/test")
        .insert_header(("Authorization", format!("ApiKey {ADMIN_KEY}")))
        .to_request();
    let resp = test::call_service(&app, tested).await;
    let status = resp.status().as_u16();
    let body: serde_json::Value = test::read_body_json(resp).await;
    std::env::remove_var("SAWABONA_PAYMENT__PAWAPAY__BASE_URL");
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["healthy"], json!(true), "{body}");
}
