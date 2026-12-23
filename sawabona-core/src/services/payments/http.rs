//! The HTTP client every payment provider calls through, with bounded waits.
//!
//! Each provider built its own `reqwest::Client::new()`, which has no timeout
//! at all, and a new one per request. A provider that accepted the connection
//! and then stopped answering held the request task for as long as the socket
//! stayed open: a checkout, a key check, or a webhook's read-back of the
//! payment — including the receipt fetch that runs after a webhook is claimed
//! and before its licence is committed, which a redelivery may reclaim once the
//! claim goes stale. Every provider call now waits at most the configured
//! connect and request timeouts, over a shared connection pool.
//!
//! **One pool per thread, which is one pool per runtime.** A pooled connection
//! is driven by a task on the runtime that opened it; a request from another
//! runtime reaches that task only while its runtime lives. The pool was one
//! for the whole process, and two things run more than one runtime: every
//! actix worker is its own, so a worker sent its calls through a connection
//! another worker's runtime drove; and every `#[tokio::test]` is its own, so
//! a test could draw a connection whose runtime had ended with the previous
//! test — `dispatch task is gone: runtime dropped the dispatch task`, red on
//! one provider suite or another on most CI runs. A thread never outlives
//! the runtime it serves in either case, so a client kept per thread is kept
//! per runtime. Clones of it still share that thread's pool.
//!
//! Nothing here retries. A provider's POST creates a checkout, a subscription
//! or an endpoint, and none of them is sent with an idempotency key, so a
//! replay could create a second one; the caller answers "retry" instead.

use std::cell::OnceCell;
use std::sync::OnceLock;
use std::time::Duration;

use crate::error::Error;

/// Seconds allowed to open a connection to a provider, by default.
pub const DEFAULT_CONNECT_TIMEOUT_SECS: u64 = 5;
/// Seconds allowed for a whole provider call, response body included, by default.
pub const DEFAULT_REQUEST_TIMEOUT_SECS: u64 = 20;

static TIMEOUTS: OnceLock<(Duration, Duration)> = OnceLock::new();

thread_local! {
    static CLIENT: OnceCell<reqwest::Client> = const { OnceCell::new() };
}

/// Set the timeouts the shared client is built with. Called once at start-up,
/// before any provider is created; returns `false` when they were already set
/// (the first value stays). A zero is read as one second, never as "no limit".
pub fn configure(connect_timeout_secs: u64, request_timeout_secs: u64) -> bool {
    TIMEOUTS
        .set((
            Duration::from_secs(connect_timeout_secs.max(1)),
            Duration::from_secs(request_timeout_secs.max(1)),
        ))
        .is_ok()
}

/// This thread's client, with the configured timeouts (the defaults if
/// [`configure`] was never called). Cheap to clone: clones share the
/// thread's pool, and a thread's pool is driven by its own runtime.
pub fn client() -> reqwest::Client {
    CLIENT.with(|client| {
        client
            .get_or_init(|| {
                let (connect, request) = *TIMEOUTS.get_or_init(|| {
                    (
                        Duration::from_secs(DEFAULT_CONNECT_TIMEOUT_SECS),
                        Duration::from_secs(DEFAULT_REQUEST_TIMEOUT_SECS),
                    )
                });
                client_with(connect, request)
            })
            .clone()
    })
}

/// A client with these timeouts, for a caller that needs its own bound — a
/// test proving an operation stops within it.
///
/// TLS 1.3 only, with the post-quantum key exchange first: every provider
/// answers in 1.3, so a server offering less is refused (see [`crate::tls`]).
pub fn client_with(connect: Duration, request: Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .use_preconfigured_tls(crate::tls::client_config(crate::tls::MinTls::Tls13))
        .connect_timeout(connect)
        .timeout(request)
        .build()
        .expect("a reqwest client with timeouts always builds")
}

/// The engine error for a failed call to `provider`.
///
/// A timeout or a connection that could not be made is the provider being
/// unavailable, which the API answers with 503 so the caller retries; anything
/// else stays an internal error, as before.
pub fn request_error(provider: &str, e: reqwest::Error) -> Error {
    if e.is_timeout() || e.is_connect() {
        Error::PaymentProviderError(format!(
            "{provider} did not answer in time or could not be reached: {e}"
        ))
    } else {
        Error::InternalError(format!("{provider} API error: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_provider_that_never_answers_is_abandoned_within_the_bound() {
        // Accepts the connection and never writes a byte.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        let client = client_with(Duration::from_secs(1), Duration::from_millis(300));

        let started = std::time::Instant::now();
        let err = client
            .get(format!("http://{addr}/v1/prices"))
            .send()
            .await
            .expect_err("a silent provider must not be waited on forever");

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
        assert!(matches!(
            request_error("Stripe", err),
            Error::PaymentProviderError(_)
        ));
    }

    #[tokio::test]
    async fn a_refused_connection_is_a_provider_outage() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let err = client_with(Duration::from_secs(1), Duration::from_secs(1))
            .get(format!("http://{addr}/"))
            .send()
            .await
            .expect_err("nothing listens there");

        assert!(matches!(
            request_error("Mollie", err),
            Error::PaymentProviderError(_)
        ));
    }
}
