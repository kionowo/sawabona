//! The auth middleware with hashed API keys, end to end through actix.
//!
//! A configured key may be an Argon2id hash (`sawabona key hash`) or, during
//! the transition, plaintext. These drive the real `AuthMiddleware` and the
//! tenant middleware behind it on a throwaway route, with a state whose
//! database pool is never opened — the API-key path does not touch the
//! database — and capture every log line the requests produce, which must
//! never hold a key.
//!
//! The latency measurement at the bottom is `#[ignore]`d; run it with
//! `cargo test --release -p sawabona-api --test api_key_hashing_tests -- --ignored --nocapture`.

use actix_web::{test, web, App, HttpMessage, HttpRequest, HttpResponse};
use sawabona_api::middleware::auth::{KeyRole, RequestEnvironment, RequestRole};
use sawabona_api::middleware::{AuthMiddleware, TenantMiddleware};
use sawabona_api::services::TenantService;
use sawabona_api::state::AppState;
use sawabona_core::challenge::{ChallengeConfig, ChallengeEngine, InMemoryChallengeStorage};
use sawabona_core::config::Config;
use sawabona_core::security::{ApiKeyManager, IpWhitelist, SecurityMonitor, TotpManager};
use std::io::Write;
use std::sync::{Arc, Mutex};

const ADMIN: &str = "sk_admin_mw_test_1f2e3d4c5b6a79881726354a";
const WRITER: &str = "sk_write_mw_test_aa11bb22cc33dd44ee55ff66";
const LEGACY: &str = "sk_legacy_mw_test_0099887766554433221100ff";
const TESTKEY: &str = "sk_test_mw_test_5a5a5a5a6b6b6b6b7c7c7c7c";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

fn state_with(keys: Vec<String>, admin_keys: Vec<String>, test_keys: Vec<String>) -> AppState {
    let mut config = Config::default();
    config.api_keys.keys = keys;
    config.api_keys.admin_keys = admin_keys;
    config.api_keys.test_keys = test_keys;
    config.api_keys.normalize();
    let db = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .expect("a lazy pool opens nothing");
    AppState {
        api_keys: Arc::new(config.api_keys.keys.clone()),
        admin_keys: Arc::new(config.api_keys.admin_keys.clone()),
        jwt_secret: Arc::new(config.jwt.secret.clone()),
        tenant_service: Arc::new(TenantService::new(config.tenancy.default_tenant.clone())),
        config: Arc::new(config),
        db: Arc::new(db),
        ip_whitelist: Arc::new(IpWhitelist::new(false)),
        totp_manager: Arc::new(
            TotpManager::new(
                "MZXW6YTBOI7WMZ3TORQXG5DFOJSA".to_string(),
                "sawabona".to_string(),
                "Sawabona".to_string(),
            )
            .expect("TOTP init"),
        ),
        security_monitor: Arc::new(Mutex::new(SecurityMonitor::new(5, 300))),
        challenge_engine: Arc::new(
            ChallengeEngine::new(ChallengeConfig::production_default()).expect("challenge"),
        ),
        challenge_storage: Arc::new(InMemoryChallengeStorage::new()),
        plan_pubsub: None,
        rate_limiter: Default::default(),
    }
}

async fn whoami(req: HttpRequest) -> HttpResponse {
    let ext = req.extensions();
    let role = ext.get::<RequestRole>().map(|r| r.0);
    let env = ext.get::<RequestEnvironment>().map(|e| e.0.clone());
    HttpResponse::Ok().body(format!(
        "{}|{}",
        match role {
            Some(KeyRole::Admin) => "admin",
            Some(KeyRole::ReadOnly) => "readonly",
            Some(KeyRole::Write) => "write",
            Some(KeyRole::LicenseClient) => "licence",
            None => "none",
        },
        env.unwrap_or_default()
    ))
}

/// (status, body) of `GET /api/v1/whoami` with `key`.
async fn call(state: &AppState, key: &str) -> (u16, String) {
    let data = web::Data::new(state.clone());
    let app = test::init_service(
        App::new()
            .app_data(data.clone())
            .wrap(TenantMiddleware)
            .wrap(AuthMiddleware::with_state(data))
            .route("/api/v1/whoami", web::get().to(whoami)),
    )
    .await;
    let req = test::TestRequest::get()
        .uri("/api/v1/whoami")
        .insert_header(("Authorization", format!("ApiKey {key}")))
        .to_request();
    match test::try_call_service(&app, req).await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let body = test::read_body(resp).await;
            (status, String::from_utf8_lossy(&body).into_owned())
        }
        Err(e) => (e.as_response_error().status_code().as_u16(), String::new()),
    }
}

fn capture() -> (Captured, tracing::subscriber::DefaultGuard) {
    let sink = Captured::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    (sink, tracing::subscriber::set_default(subscriber))
}

#[actix_web::test]
async fn a_hashed_key_is_accepted_and_resolves_its_role() {
    let (log, _guard) = capture();
    let admin_hash = ApiKeyManager::hash_key(ADMIN).unwrap();
    let writer_hash = ApiKeyManager::hash_key(WRITER).unwrap();
    let test_hash = ApiKeyManager::hash_key(TESTKEY).unwrap();
    let state = state_with(
        vec![admin_hash.clone(), writer_hash],
        // A DIFFERENT hash of the same admin key: lists are matched by key,
        // not by the stored string, so an operator who hashed it twice still
        // gets an admin.
        vec![ApiKeyManager::hash_key(ADMIN).unwrap()],
        vec![test_hash],
    );

    assert_eq!(call(&state, ADMIN).await, (200, "admin|live".to_string()));
    assert_eq!(call(&state, WRITER).await, (200, "write|live".to_string()));
    assert_eq!(call(&state, TESTKEY).await, (200, "write|test".to_string()));

    let text = log.text();
    for secret in [ADMIN, WRITER, TESTKEY, admin_hash.as_str()] {
        assert!(
            !text.contains(secret),
            "a key or its hash was logged: {text}"
        );
    }
}

#[actix_web::test]
async fn a_wrong_key_is_refused() {
    let (log, _guard) = capture();
    let state = state_with(
        vec![ApiKeyManager::hash_key(ADMIN).unwrap(), LEGACY.to_string()],
        vec![],
        vec![],
    );
    let wrong = "sk_wrong_mw_test_ffffffffffffffffffffffff";
    for presented in [wrong, "", &ADMIN[..ADMIN.len() - 1], &format!("{LEGACY}x")] {
        assert_eq!(
            call(&state, presented).await.0,
            401,
            "accepted {presented:?}"
        );
    }
    // The hash itself, presented as if it were the key, is not the key.
    let hash = state.api_keys()[0].clone();
    assert_eq!(call(&state, &hash).await.0, 401);

    let text = log.text();
    assert!(
        text.contains("Invalid API key"),
        "the refusal is logged: {text}"
    );
    for secret in [wrong, ADMIN, LEGACY, hash.as_str()] {
        assert!(!text.contains(secret), "a key was logged: {text}");
    }
}

/// A tenant binding keyed by the key's hash still binds: the bound key may not
/// claim another tenant through `X-Tenant-Id`.
#[actix_web::test]
async fn a_hashed_tenant_binding_still_refuses_another_tenant() {
    let (log, _guard) = capture();
    let mut state = state_with(
        vec![ApiKeyManager::hash_key(WRITER).unwrap()],
        vec![],
        vec![],
    );
    let mut config = (*state.config).clone();
    config.api_keys.key_tenants.insert(
        ApiKeyManager::hash_key(WRITER).unwrap(),
        "tenant-a".to_string(),
    );
    state.config = Arc::new(config);
    let data = web::Data::new(state);
    let app = test::init_service(
        App::new()
            .app_data(data.clone())
            .wrap(TenantMiddleware)
            .wrap(AuthMiddleware::with_state(data))
            .route("/api/v1/whoami", web::get().to(whoami)),
    )
    .await;
    let status = |tenant: &'static str| {
        test::TestRequest::get()
            .uri("/api/v1/whoami")
            .insert_header(("Authorization", format!("ApiKey {WRITER}")))
            .insert_header(("X-Tenant-Id", tenant))
            .to_request()
    };
    let code = |r: Result<actix_web::dev::ServiceResponse, actix_web::Error>| match r {
        Ok(resp) => resp.status().as_u16(),
        Err(e) => e.as_response_error().status_code().as_u16(),
    };
    assert_eq!(
        code(test::try_call_service(&app, status("tenant-a")).await),
        200
    );
    assert_eq!(
        code(test::try_call_service(&app, status("tenant-b")).await),
        403
    );
    assert!(!log.text().contains(WRITER));
}

#[actix_web::test]
async fn a_plaintext_key_is_still_accepted_during_the_transition() {
    let (log, _guard) = capture();
    let state = state_with(vec![LEGACY.to_string()], vec![LEGACY.to_string()], vec![]);
    assert_eq!(call(&state, LEGACY).await, (200, "admin|live".to_string()));
    assert!(!log.text().contains(LEGACY));
}

/// What the middleware costs with hashed keys: the first request for a key
/// pays Argon2id for each stored hash it is compared with; every request after
/// it is served from the process cache.
#[actix_web::test]
#[ignore = "measurement; run with --release --ignored --nocapture"]
async fn measure_hashed_key_latency() {
    use std::time::Instant;
    let hash = ApiKeyManager::hash_key(ADMIN).unwrap();

    let t = Instant::now();
    let n = 20;
    for _ in 0..n {
        assert!(ApiKeyManager::verify_key(ADMIN, &hash).unwrap());
    }
    println!(
        "argon2id verify (m=19456,t=2,p=1): {:?} each",
        t.elapsed() / n
    );

    let matcher = sawabona_core::security::KeyMatcher::new();
    let t = Instant::now();
    assert!(matcher.matches(ADMIN, &hash));
    println!("first match (cache miss): {:?}", t.elapsed());
    let t = Instant::now();
    let n = 100_000;
    for _ in 0..n {
        assert!(matcher.matches(ADMIN, &hash));
    }
    println!("cached match: {:?} each", t.elapsed() / n);
    let t = Instant::now();
    for _ in 0..n {
        assert!(matcher.matches(LEGACY, LEGACY));
    }
    println!("plaintext constant-time match: {:?} each", t.elapsed() / n);

    // Through the middleware: 8 hashed keys configured, the admin one last.
    let mut keys: Vec<String> = (0..7)
        .map(|i| ApiKeyManager::hash_key(&format!("sk_other_{i}_0123456789abcdef")).unwrap())
        .collect();
    keys.push(hash.clone());
    let state = state_with(keys, vec![hash], vec![]);
    let t = Instant::now();
    assert_eq!(call(&state, ADMIN).await.0, 200);
    println!("first request, 8 hashed keys, key last: {:?}", t.elapsed());
    let t = Instant::now();
    let n = 200;
    for _ in 0..n {
        assert_eq!(call(&state, ADMIN).await.0, 200);
    }
    println!(
        "later requests (incl. building the test service): {:?} each",
        t.elapsed() / n
    );
    let t = Instant::now();
    assert_eq!(call(&state, "sk_wrong_measure_000000000000").await.0, 401);
    println!("a wrong key, 8 hashed keys: {:?}", t.elapsed());
}
