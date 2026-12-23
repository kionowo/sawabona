//! The dispatcher offers no way to skip the SSRF guard.
//!
//! `WebhookDispatchConfig` is a PUBLIC struct: anything linking this crate
//! builds one — the API layer, a product embedding the core, a future worker.
//! It carried a `bool` that chose an unvalidated HTTP client, added so a test
//! could deliver to its own listener on loopback. A test convenience on a
//! public struct is a production switch: set it, and every delivery that
//! dispatcher makes goes to whatever address the row names, `169.254.169.254`
//! included.
//!
//! It is gone, and a test reaches its listener the way an operator reaches a
//! private service — by naming one host and one port in
//! `SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS`, which is validated like everything
//! else.
//!
//! **Why read the source rather than the type.** A field that is absent cannot
//! be named in a test: `cfg.unrestricted = true` would not compile, so the
//! check would be a comment. Reading the file is what catches the field coming
//! back — under this name or another — and what catches a second unvalidated
//! `reqwest::Client` being built beside the pinned one, which is the same hole
//! wearing different clothes.

use std::path::PathBuf;

fn dispatcher_source() -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/webhooks/mod.rs");
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?} must be readable: {e}"))
}

#[test]
fn the_dispatch_config_carries_no_switch_that_skips_validation() {
    let src = dispatcher_source();
    let start = src
        .find("pub struct WebhookDispatchConfig {")
        .expect("WebhookDispatchConfig moved; this test can no longer find the struct");
    let body = &src[start..];
    let end = body
        .find("\n}")
        .expect("unterminated WebhookDispatchConfig");
    let body = &body[..end].to_lowercase();

    for word in [
        "unrestricted",
        "allow_private",
        "skip_ssrf",
        "insecure",
        "bypass",
        "plain_client",
    ] {
        assert!(
            !body.contains(word),
            "WebhookDispatchConfig carries a field mentioning {word:?}. It is a \
             public struct: whatever the field is called, anything linking this \
             crate can set it, and a delivery that skips the SSRF check reaches \
             the private network. A test reaches its own listener through \
             SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS."
        );
    }
}

#[test]
fn the_delivery_path_builds_exactly_one_client_and_validates_first() {
    let src = dispatcher_source();
    let start = src
        .find("async fn deliver_one(")
        .expect("deliver_one moved; this test can no longer find the delivery path");
    let body = &src[start..];
    let end = body
        .find("\n    async fn ")
        .or_else(|| body.find("\n    fn "))
        .unwrap_or(body.len());
    let body = &body[..end];

    assert!(
        body.contains("validate_and_resolve"),
        "the delivery path no longer validates its destination"
    );
    assert_eq!(
        body.matches("reqwest::Client::builder").count(),
        0,
        "deliver_one builds an HTTP client of its own. Every client it uses must \
         come from the pinned cache, which connects ONLY to the addresses \
         validate_and_resolve returned — a client built here is one that \
         resolves the host again and can land somewhere else."
    );
}

#[test]
fn nothing_in_the_module_builds_an_unpinned_client() {
    // The seam was a second, cached `reqwest::Client` beside the pinned one.
    // One builder in the module, in the function that pins.
    let src = dispatcher_source();
    let builders = src.matches("reqwest::Client::builder").count();
    assert_eq!(
        builders, 1,
        "the webhook module builds {builders} HTTP clients. There is one \
         legitimate builder — the pinned one — and a second is how the \
         unvalidated path existed before."
    );
}
