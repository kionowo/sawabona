//! Integration tests for security features
//!

use actix_web::http::Method;
use sawabona_api::error::ApiError;
use sawabona_api::middleware::auth::{
    enforce_license_ownership, license_token_path_allowed, RequestLicenseScope,
};
use sawabona_api::middleware::security_features::{SecurityContext, SecurityValidator};
use sawabona_core::config::SecurityFeatureConfig;
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use std::sync::{Arc, Mutex};

// ---------------------------------------------------------------------------
// License-token surface confinement
//
// A valid license JWT (what `/api/v1/licenses/validate` hands SDK clients)
// authenticates a *license*, not a management principal. The auth middleware
// stamps it `KeyRole::LicenseClient` and rejects it with 403 on any route
// outside the license-scoped surface — decided by `license_token_path_allowed`.
// These tests pin that surface: a license client reaches keyless usage and the
// listing of its own machines, and is 403'd on everything else — including the
// two OPERATOR seat-release routes, which charge no transfer allowance and so
// let a holder ignore the one their plan sells.
// ---------------------------------------------------------------------------

/// The management routes a license token must be rejected on (would 403).
const MANAGEMENT_ROUTES: &[&str] = &[
    "/api/v1/licenses",
    "/api/v1/licenses/abc",
    "/api/v1/licenses/key/PLAINTEXT",
    "/api/v1/licenses/abc/revoke",
    "/api/v1/licenses/abc/rotate",
    "/api/v1/licenses/abc/transfer",
    "/api/v1/licenses/abc/pending-key",
    "/api/v1/licenses/abc/offline-token",
    "/api/v1/products",
    "/api/v1/products/abc",
    "/api/v1/plans",
    "/api/v1/plans/abc",
    "/api/v1/tenant",
    "/api/v1/admin/read-tokens",
    "/api/v1/admin/payments/providers",
    "/api/v1/webhook-endpoints",
];

/// The operator's seat release, with the method each is registered under.
///
/// Both hand a seat back and charge NOTHING — correct for an operator acting on
/// a customer's behalf, and a hole for the customer. A blanket
/// `/api/v1/devices/` allowance let a licence token call them, so
/// `max_transfers_per_month` could be ignored by releasing and reactivating.
const OPERATOR_SEAT_RELEASE: &[(Method, &str)] = &[
    (Method::POST, "/api/v1/devices/dev-1/deactivate"),
    (Method::DELETE, "/api/v1/devices/dev-1"),
];

#[test]
fn test_license_token_403_on_management_routes() {
    for route in MANAGEMENT_ROUTES {
        for method in [Method::GET, Method::POST, Method::PUT, Method::DELETE] {
            assert!(
                !license_token_path_allowed(&method, route),
                "license JWT must be rejected (403) on management route {method} {route}",
            );
        }
    }
}

#[test]
fn test_license_token_cannot_reach_the_unmetered_seat_release() {
    for (method, route) in OPERATOR_SEAT_RELEASE {
        assert!(
            !license_token_path_allowed(method, route),
            "a licence token reaching {method} {route} spends no transfer \
             allowance, so the plan's limit can be ignored",
        );
    }
}

#[test]
fn test_the_metered_release_is_the_one_a_holder_reaches() {
    // It is bootstrap-open — the licence key in the body IS the credential —
    // so it is not on this list and does not need to be. What matters is that
    // it is the ONLY release a holder can perform, and it charges the
    // allowance inside the transaction that frees the seat.
    assert!(!license_token_path_allowed(
        &Method::POST,
        "/api/v1/licenses/self/devices/release"
    ));
}

#[test]
fn test_license_token_allowed_on_license_scoped_surface() {
    // Keyless usage reporting, and reading its own machines. That is all.
    for (method, route) in [
        (Method::POST, "/api/v1/licenses/usage"),
        (Method::GET, "/api/v1/licenses/abc/devices"),
    ] {
        assert!(
            license_token_path_allowed(&method, route),
            "license JWT must reach license-scoped route {method} {route}",
        );
    }
}

// ---------------------------------------------------------------------------
// Per-resource license binding
//
// Reaching the device surface is necessary but not sufficient: a license token
// for license A must NOT be able to (de)activate / delete a device that belongs
// to license B, even though `POST /api/v1/devices/{id}/deactivate` is on the
// allowed surface. The handlers enforce this via `enforce_license_ownership`
// against the token's `license_id` claim (stamped as `RequestLicenseScope`).
// ---------------------------------------------------------------------------

#[test]
fn test_license_a_token_rejected_on_license_b_device() {
    use actix_web::test::TestRequest;
    use actix_web::HttpMessage; // brings `extensions_mut` into scope

    let license_a = uuid::Uuid::new_v4();
    let license_b = uuid::Uuid::new_v4();

    // Request authenticated by a license-A JWT (scope stamped by the middleware).
    let req = TestRequest::default().to_http_request();
    req.extensions_mut()
        .insert(RequestLicenseScope(Some(license_a)));

    // Targeting license A's own device is allowed...
    assert!(
        enforce_license_ownership(&req, &license_a).is_ok(),
        "license A token must reach its own resources",
    );

    // ...but targeting a device owned by license B is rejected (404, non-oracle).
    assert!(
        matches!(
            enforce_license_ownership(&req, &license_b),
            Err(ApiError::NotFound(_))
        ),
        "license A token must be rejected on license B's device",
    );
}

#[test]
fn test_ip_whitelist_allows_whitelisted_ip() {
    let mut whitelist = IpWhitelist::new(true);
    whitelist.add_ip("192.168.1.1").expect("Failed to add IP");

    let result = whitelist.is_whitelisted("192.168.1.1");
    assert!(
        result.is_ok() && result.unwrap(),
        "Whitelisted IP should be allowed"
    );
}

#[test]
fn test_ip_whitelist_blocks_non_whitelisted_ip() {
    let mut whitelist = IpWhitelist::new(true);
    whitelist.add_ip("192.168.1.1").expect("Failed to add IP");

    let result = whitelist.is_whitelisted("192.168.1.2");
    assert!(
        result.is_ok() && !result.unwrap(),
        "Non-whitelisted IP should be blocked"
    );
}

#[test]
fn test_ip_whitelist_disabled_allows_all() {
    let whitelist = IpWhitelist::new(false);
    let result = whitelist.is_whitelisted("192.168.1.1");
    assert!(
        result.is_ok() && result.unwrap(),
        "Disabled whitelist should allow all IPs"
    );
}

#[test]
fn test_totp_code_generation_and_verification() {
    let totp = TotpManager::new(
        "JBSWY3DPEBLW64TMMQ======".to_string(),
        "test@example.com".to_string(),
        "TestApp".to_string(),
    )
    .expect("Failed to create TOTP manager");

    let code = totp.generate_code().expect("Failed to generate code");
    assert!(!code.is_empty(), "TOTP code should not be empty");
    assert!(
        code.chars().all(|c| c.is_numeric()),
        "TOTP code should be numeric"
    );
}

#[test]
fn test_security_monitor_logs_events() {
    let mut monitor = SecurityMonitor::new(3, 60);

    let event = sawabona_core::security::SecurityEvent::new(
        sawabona_core::security::SecurityEventType::FailedLogin,
        Some("user123".to_string()),
        "192.168.1.1".to_string(),
        "Invalid password".to_string(),
    );

    let result = monitor.log_event(event);
    assert!(result.is_ok(), "Event logging should succeed");

    let events = monitor.get_user_events("user123");
    assert_eq!(events.len(), 1, "Should have one event for user");
}

#[tokio::test]
async fn test_security_validator_passes_with_its_checks_off() {
    // IP whitelist and TOTP off, monitoring on: nothing to refuse (no DB needed)
    let config = Arc::new(SecurityFeatureConfig {
        enable_ip_whitelist: false,
        enable_totp: false,
        trusted_proxies: Vec::new(),
        edge_secret: None,
        internal_hosts: Vec::new(),
        totp_secret: None,
        allowed_ips: Vec::new(),
    });

    let validator = SecurityValidator::new(
        config,
        Some(Arc::new(IpWhitelist::new(false))),
        None,
        Some(Arc::new(Mutex::new(SecurityMonitor::new(5, 300)))),
    );

    let context = SecurityContext {
        ip_address: "192.168.1.1".to_string(),
        device_fingerprint: "fingerprint123".to_string(),
        totp_code: None,
    };

    let result = validator.validate(&context).await;
    assert!(
        result.is_ok(),
        "Validation should succeed when the whitelist and TOTP are off"
    );
}
