//! The settlement, against the real Paddle sandbox.
//!
//! **Why this exists as an ignored test rather than a script.** Every shape in
//! `settle_usage` is a guess until a real account answers: which field carries a
//! lookup key, whether a charge accepts `custom_data`, whether the transaction
//! list echoes it back. A mock server confirms what we already believe.
//!
//! Run it deliberately, with a sandbox key:
//!
//! ```text
//! PADDLE_SANDBOX_API_KEY=pdl_sdbx_… \
//! PADDLE_SANDBOX_SUBSCRIPTION=sub_… \
//!   cargo test -p sawabona-payment-paddle --test sandbox_usage -- --ignored --nocapture
//! ```
//!
//! It charges a real sandbox subscription — no money, but a real transaction.

use sawabona_core::services::payments::{PaymentProviderTrait, ProviderConfig, UsageSettlement};
use sawabona_payment_paddle::PaddleProvider;

fn provider() -> Option<(PaddleProvider, String)> {
    let key = std::env::var("PADDLE_SANDBOX_API_KEY").ok()?;
    let subscription = std::env::var("PADDLE_SANDBOX_SUBSCRIPTION").ok()?;
    let config = ProviderConfig {
        enabled: true,
        api_key: key,
        webhook_secret: None,
        test_mode: true,
        merchant_account: None,
        // Empty, so the sandbox host is resolved from the key's own prefix —
        // the rule the adapter already carries.
        base_url: None,
        notification_url: None,
    };
    Some((PaddleProvider::new(config), subscription))
}

#[tokio::test]
#[ignore = "talks to the Paddle sandbox; needs PADDLE_SANDBOX_API_KEY"]
async fn a_settlement_reaches_the_sandbox_and_repeats_harmlessly() {
    let Some((provider, subscription_ref)) = provider() else {
        eprintln!("skipped: PADDLE_SANDBOX_API_KEY / _SUBSCRIPTION not set");
        return;
    };
    // A reference that is this run's own, so a second run of the suite is a
    // fresh settlement rather than a duplicate of the last one.
    let reference = format!(
        "sandbox:evidence_entries:{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    );
    let settlement = UsageSettlement {
        subscription_ref,
        price_lookup_key: "evidence_entries_alchemy".to_string(),
        // Overridable so a second run can charge a DIFFERENT quantity: the
        // guard suppresses an identical charge for ten minutes, which is the
        // point, and a run that wants to see a charge land asks for another
        // size.
        blocks: std::env::var("PADDLE_SANDBOX_BLOCKS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3),
        // Charged now, which is the cancellation path — the one that would
        // otherwise lose the money.
        immediate: true,
        reference,
    };

    provider
        .settle_usage(&settlement)
        .await
        .expect("the sandbox accepted the charge");

    // And again: Paddle has no idempotency keys, so the adapter reads the
    // subscription's transactions before charging. The second call must find
    // its own reference and do nothing.
    provider
        .settle_usage(&settlement)
        .await
        .expect("a repeat is harmless");
}
