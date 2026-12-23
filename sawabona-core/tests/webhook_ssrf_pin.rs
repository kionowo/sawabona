//! C10: the webhook delivery client is PINNED to the addresses the SSRF check
//! validated, so reqwest never runs its own second DNS lookup — closing the
//! rebinding window (public at validation, private at connect).
//!
//! Real DNS rebinding is non-deterministic, so we prove the pin MECHANICALLY:
//! a hostname that does NOT resolve in real DNS is pinned to a local test
//! server's address; the POST still lands there (only possible via the pin).
//! Plus: `validate_and_resolve` returns the validated addrs for an allowed host
//! and refuses a forbidden one before any connect.

use std::net::SocketAddr;
use std::time::Duration;

use sawabona_core::webhooks::pinned_delivery_client;
use sawabona_core::webhooks::ssrf::validate_and_resolve;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The pin forces the connection to the validated address even when the URL's
/// hostname would NOT resolve via the system resolver.
#[tokio::test]
async fn pin_forces_connection_to_validated_addr() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/hook"))
        .respond_with(ResponseTemplate::new(200))
        .expect(1)
        .mount(&server)
        .await;

    // server.uri() is http://127.0.0.1:PORT — extract the port.
    let uri = server.uri();
    let server_addr: SocketAddr = uri
        .trim_start_matches("http://")
        .parse()
        .expect("mock server addr");
    let port = server_addr.port();

    // A hostname that does NOT resolve in real DNS, pinned to the local server.
    // reqwest ignores the port inside the pinned SocketAddr and uses the URL's
    // port, so both must carry `port`.
    let host = "webhook-rebind.invalid";
    let pinned = SocketAddr::from(([127, 0, 0, 1], port));
    let client = pinned_delivery_client(
        host,
        &[pinned],
        Duration::from_secs(5),
        Duration::from_secs(5),
    )
    .expect("build pinned client");

    let resp = client
        .post(format!("http://{host}:{port}/hook"))
        .body("{}")
        .send()
        .await
        .expect("POST must reach the PINNED addr despite the unresolvable host");
    assert!(resp.status().is_success());

    // wiremock verifies `.expect(1)` on drop; assert explicitly too.
    let received = server.received_requests().await.expect("recorded requests");
    assert_eq!(
        received.len(),
        1,
        "exactly one request landed on the pinned server"
    );
}

/// `validate_and_resolve` returns the validated addresses for an allowed
/// destination (IP literal → resolves to itself, deterministic, no network).
#[tokio::test]
async fn validate_and_resolve_returns_allowed_addrs() {
    let v = validate_and_resolve("http://8.8.8.8/hook", false)
        .await
        .expect("public IP literal is allowed");
    assert_eq!(v.host, "8.8.8.8");
    assert!(
        v.addrs
            .iter()
            .any(|a| a.ip().to_string() == "8.8.8.8" && a.port() == 80),
        "returns the validated addr with the URL's port, got {:?}",
        v.addrs
    );
}

/// A forbidden destination is refused during validation — BEFORE any client is
/// built or any connection attempted.
#[tokio::test]
async fn validate_and_resolve_refuses_forbidden_before_connect() {
    for raw in [
        "http://127.0.0.1/hook",
        "http://169.254.169.254/latest/meta-data",
        "http://10.0.0.5/hook",
    ] {
        assert!(
            validate_and_resolve(raw, false).await.is_err(),
            "{raw} must be refused before connect"
        );
    }
}
