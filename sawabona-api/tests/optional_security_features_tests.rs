//! The IP allowlist and TOTP, on the credential they are meant for.
//!
//! Both settings existed and neither did anything to a management API key.
//! They were evaluated inside the `Bearer` branch of the auth middleware —
//! licence tokens, held by end users' devices — and the allowlist they consulted
//! was built as `IpWhitelist::new(false)`, which answers "yes" to every address.
//! There was no configuration field for the addresses either, so
//! `SAWABONA_SECURITY__ENABLE_IP_WHITELIST=true` changed nothing anywhere and
//! said nothing about it.
//!
//! These drive `init` and the real router, so they cover the whole path: the
//! config field, the whitelist built from it at start-up, and the middleware
//! that reads it. A unit test of `is_whitelisted` would have passed throughout.
//!
//! Runs against the PostgreSQL named by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here.

mod common;

use actix_web::{test, web};
use serial_test::serial;

use sawabona_api::init;
use sawabona_api::routes::create_router;
use sawabona_core::config::Config;
use sawabona_core::security::TotpManager;

const KEY: &str = "optional-security-admin-key";

/// A Base32 secret that is not one of the placeholders `check_totp_config`
/// refuses.
const TOTP_SECRET: &str = "MZXW6YTBOI7WMZ3TORQXG5DFOJSA";

/// One route every management key may call, and a cheap one.
const A_MANAGEMENT_ROUTE: &str = "/api/v1/products";

fn base_config() -> Config {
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
    config.database.auto_migrate = false;
    config.api_keys.keys = vec![KEY.to_string()];
    config.api_keys.admin_keys = vec![KEY.to_string()];
    config
}

/// The status a management call gets, from `peer` and with `totp` if given.
async fn call_status(config: Config, peer: &str, totp: Option<&str>) -> u16 {
    let state = init(config).await.expect("init");
    let app = test::init_service(create_router(web::Data::new(state))).await;

    let mut req = test::TestRequest::get()
        .uri(A_MANAGEMENT_ROUTE)
        .insert_header(("Authorization", format!("ApiKey {KEY}")))
        .peer_addr(format!("{peer}:51234").parse().expect("peer address"));
    if let Some(code) = totp {
        req = req.insert_header(("X-TOTP-Code", code.to_string()));
    }

    // The refusals arrive as middleware errors, not responses.
    match test::try_call_service(&app, req.to_request()).await {
        Ok(resp) => resp.status().as_u16(),
        Err(e) => e.as_response_error().status_code().as_u16(),
    }
}

// ── The allowlist ───────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn off_by_default_every_address_is_accepted() {
    let status = call_status(base_config(), "198.51.100.23", None).await;
    assert_eq!(
        status, 200,
        "the default configuration refused a management call"
    );
}

#[tokio::test]
#[serial]
async fn an_allowed_address_is_accepted() {
    let mut config = base_config();
    config.security.enable_ip_whitelist = true;
    config.security.allowed_ips = vec!["203.0.113.7".to_string(), "198.51.100.23".to_string()];
    let status = call_status(config, "198.51.100.23", None).await;
    assert_eq!(status, 200, "an address on the list was refused");
}

#[tokio::test]
#[serial]
async fn an_address_that_is_not_on_the_list_is_refused() {
    let mut config = base_config();
    config.security.enable_ip_whitelist = true;
    config.security.allowed_ips = vec!["203.0.113.7".to_string()];
    let status = call_status(config, "198.51.100.23", None).await;
    assert_eq!(
        status, 403,
        "an API key was accepted from an address the allowlist does not name — \
         which is the state this feature existed in for its whole life"
    );
}

/// The whole point: before this, turning the setting on changed nothing.
#[tokio::test]
#[serial]
async fn turning_the_setting_on_changes_the_answer() {
    let mut off = base_config();
    off.security.allowed_ips = vec!["203.0.113.7".to_string()];
    assert_eq!(call_status(off, "198.51.100.23", None).await, 200);

    let mut on = base_config();
    on.security.enable_ip_whitelist = true;
    on.security.allowed_ips = vec!["203.0.113.7".to_string()];
    assert_eq!(call_status(on, "198.51.100.23", None).await, 403);
}

/// Enabled with nothing to enforce refuses to START, rather than refusing every
/// request — including the one that would fix it.
// `#[tokio::test]` although nothing here awaits: `use actix_web::test`
// brings actix's own `#[test]` attribute into scope, which requires `async`.
#[tokio::test]
#[serial]
async fn an_enabled_and_empty_allowlist_stops_the_server() {
    let mut config = base_config();
    config.security.enable_ip_whitelist = true;
    config.security.allowed_ips = vec![];
    // The guard lives in `Config::from_env`; re-validating the loaded value is
    // what a caller building a Config by hand gets.
    let err = Config::validate_security(&config)
        .expect_err("an allowlist that is on and empty was accepted");
    assert!(
        err.to_string().contains("ALLOWED_IPS"),
        "the refusal does not name the variable: {err}"
    );
}

// `#[tokio::test]` although nothing here awaits: `use actix_web::test`
// brings actix's own `#[test]` attribute into scope, which requires `async`.
#[tokio::test]
#[serial]
async fn an_allowlist_entry_that_is_not_an_address_stops_the_server() {
    let mut config = base_config();
    config.security.enable_ip_whitelist = true;
    config.security.allowed_ips = vec!["office.example.com".to_string()];
    let err =
        Config::validate_security(&config).expect_err("a host name in the allowlist was accepted");
    assert!(
        err.to_string().contains("office.example.com"),
        "the refusal does not quote the bad entry: {err}"
    );
}

// ── TOTP ────────────────────────────────────────────────────────────────

fn totp_config() -> Config {
    let mut config = base_config();
    config.security.enable_totp = true;
    config.security.totp_secret = Some(TOTP_SECRET.to_string());
    config
}

fn a_valid_code() -> String {
    TotpManager::new(
        TOTP_SECRET.to_string(),
        "sawabona".to_string(),
        "Sawabona".to_string(),
    )
    .expect("totp manager")
    .generate_code()
    .expect("code")
}

#[tokio::test]
#[serial]
async fn a_valid_code_is_accepted() {
    let status = call_status(totp_config(), "198.51.100.23", Some(&a_valid_code())).await;
    assert_eq!(status, 200, "a current TOTP code was refused");
}

#[tokio::test]
#[serial]
async fn a_missing_code_is_refused() {
    let status = call_status(totp_config(), "198.51.100.23", None).await;
    assert_eq!(
        status, 401,
        "a management key with TOTP required was accepted without a code"
    );
}

#[tokio::test]
#[serial]
async fn an_invalid_code_is_refused() {
    let status = call_status(totp_config(), "198.51.100.23", Some("000000")).await;
    assert_eq!(status, 401, "a wrong TOTP code was accepted");
}

#[tokio::test]
#[serial]
async fn a_code_is_not_required_when_the_feature_is_off() {
    let status = call_status(base_config(), "198.51.100.23", None).await;
    assert_eq!(
        status, 200,
        "TOTP is opt-in; a deployment that did not ask for it must not need a code"
    );
}

// ── Machines and people ─────────────────────────────────────────────────
//
// A second factor is something a PERSON types. The SaaS gateway calling this
// engine has nobody at the keyboard, so requiring one of it hardens nothing and
// stops the product — and it did: the TOTP check ran against every API key,
// before the key's role had even been resolved, so turning
// `SAWABONA_SECURITY__ENABLE_TOTP` on refused every gateway request with a 401
// on its first call. Every licence check, every checkout, every console.

/// The key a gateway holds: a product key, confined to its own product.
const GATEWAY_KEY: &str = "gateway-product-key";
/// An admin key a gateway holds, which has to be declared a service key.
const GATEWAY_ADMIN_KEY: &str = "gateway-admin-key";

fn totp_config_with_a_gateway() -> Config {
    let mut config = totp_config();
    config.api_keys.keys.push(GATEWAY_KEY.to_string());
    config
        .api_keys
        .product_keys
        .push(format!("{GATEWAY_KEY}:widgets"));
    config.api_keys.keys.push(GATEWAY_ADMIN_KEY.to_string());
    config
        .api_keys
        .admin_keys
        .push(GATEWAY_ADMIN_KEY.to_string());
    config
        .api_keys
        .service_keys
        .push(GATEWAY_ADMIN_KEY.to_string());
    config
}

/// The status `key` gets on a management call, with no TOTP code at all —
/// which is what every gateway in the estate sends.
async fn status_for_key(config: Config, key: &str) -> u16 {
    let state = init(config).await.expect("init");
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let req = test::TestRequest::get()
        .uri(A_MANAGEMENT_ROUTE)
        .insert_header(("Authorization", format!("ApiKey {key}")))
        .peer_addr("198.51.100.23:51234".parse().expect("peer"))
        .to_request();
    match test::try_call_service(&app, req).await {
        Ok(resp) => resp.status().as_u16(),
        Err(e) => e.as_response_error().status_code().as_u16(),
    }
}

#[tokio::test]
#[serial]
async fn a_gateways_product_key_still_works_with_totp_on() {
    let status = status_for_key(totp_config_with_a_gateway(), GATEWAY_KEY).await;
    assert_eq!(
        status, 200,
        "turning TOTP on locked the SaaS gateway out of the engine — every \
         licence check, checkout and console call, on the first request"
    );
}

#[tokio::test]
#[serial]
async fn a_gateways_admin_key_works_once_it_is_declared_a_service_key() {
    let status = status_for_key(totp_config_with_a_gateway(), GATEWAY_ADMIN_KEY).await;
    assert_eq!(status, 200, "a declared service key was asked for a code");
}

/// And the exemption is not a hole: the operator's own admin key, which nobody
/// declared a service key, still has to present one.
#[tokio::test]
#[serial]
async fn a_persons_admin_key_is_still_refused_without_a_code() {
    let status = status_for_key(totp_config_with_a_gateway(), KEY).await;
    assert_eq!(
        status, 401,
        "a human admin key reached a management route with no second factor"
    );
}

#[tokio::test]
#[serial]
async fn a_persons_admin_key_passes_with_a_code() {
    let state = init(totp_config_with_a_gateway()).await.expect("init");
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let req = test::TestRequest::get()
        .uri(A_MANAGEMENT_ROUTE)
        .insert_header(("Authorization", format!("ApiKey {KEY}")))
        .insert_header(("X-TOTP-Code", a_valid_code()))
        .peer_addr("198.51.100.23:51234".parse().expect("peer"))
        .to_request();
    let status = match test::try_call_service(&app, req).await {
        Ok(resp) => resp.status().as_u16(),
        Err(e) => e.as_response_error().status_code().as_u16(),
    };
    assert_eq!(status, 200);
}

/// The exemption is from TOTP and from nothing else.
#[tokio::test]
#[serial]
async fn a_service_key_is_still_bound_by_the_ip_allowlist() {
    let mut config = totp_config_with_a_gateway();
    config.security.enable_ip_whitelist = true;
    config.security.allowed_ips = vec!["203.0.113.7".to_string()];

    let state = init(config).await.expect("init");
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let req = test::TestRequest::get()
        .uri(A_MANAGEMENT_ROUTE)
        .insert_header(("Authorization", format!("ApiKey {GATEWAY_KEY}")))
        .peer_addr("198.51.100.23:51234".parse().expect("peer"))
        .to_request();
    let status = match test::try_call_service(&app, req).await {
        Ok(resp) => resp.status().as_u16(),
        Err(e) => e.as_response_error().status_code().as_u16(),
    };
    assert_eq!(
        status, 403,
        "a service key skipped the IP allowlist as well — the exemption is from \
         the second factor alone, because an address is something a machine has"
    );
}

/// A person at a browser tool on another origin can send the header at all.
#[tokio::test]
#[serial]
async fn the_preflight_admits_the_totp_header() {
    let mut config = totp_config_with_a_gateway();
    config.cors.allowed_origins = vec!["https://console.example".to_string()];
    let state = init(config).await.expect("init");
    let app = test::init_service(create_router(web::Data::new(state))).await;
    let req = test::TestRequest::default()
        .method(actix_web::http::Method::OPTIONS)
        .uri(A_MANAGEMENT_ROUTE)
        .insert_header(("Origin", "https://console.example"))
        .insert_header(("Access-Control-Request-Method", "GET"))
        .insert_header((
            "Access-Control-Request-Headers",
            "authorization,x-totp-code",
        ))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let allowed = resp
        .headers()
        .get("access-control-allow-headers")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase();
    assert!(
        allowed.contains("x-totp-code"),
        "the preflight rejects the second-factor header, so TOTP reads as \
         'this console cannot authenticate at all': {allowed:?}"
    );
}
