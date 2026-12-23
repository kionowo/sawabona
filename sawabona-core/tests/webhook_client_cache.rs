//! C6: the webhook dispatcher caches pinned delivery clients per
//! (scheme, host, port) so repeated deliveries to ONE stable endpoint reuse a
//! connection pool + TLS client instead of rebuilding both per POST — while an
//! address-set change forces a newly pinned client.
//!
//! Kernel-level connection reuse is not directly observable, so we prove the
//! CACHE behavior that produces it, deterministically and without DNS/network:
//! - Repeated lookups to a stable endpoint reuse the SAME cached client and the
//!   cache holds exactly ONE entry.
//! - A changed validated addr set replaces the cached client (a NEW one is
//!   built), still under the same single key.

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use sawabona_core::webhooks::{ClientCacheOutcome, ClientKey, PinnedClientCache};

fn key() -> ClientKey {
    // No DNS: from_url only parses scheme/host/port.
    ClientKey::from_url("https://hooks.example.com/webhook").expect("parse key")
}

fn addrs(last_octet: u8) -> Vec<SocketAddr> {
    vec![SocketAddr::from(([203, 0, 113, last_octet], 443))]
}

const REQ_TO: Duration = Duration::from_secs(10);
const CONN_TO: Duration = Duration::from_secs(5);

/// Repeated deliveries to one stable endpoint reuse the same cached client, and
/// the cache never grows past a single entry for that (scheme, host, port).
#[tokio::test]
async fn stable_endpoint_reuses_one_cached_client() {
    let cache = PinnedClientCache::new(256);
    let k = key();
    let a = addrs(10);
    let now = Instant::now();

    // First delivery: cache miss → build + insert.
    let (_c0, out0) = cache
        .reconcile(&k, &k.host, &a, REQ_TO, CONN_TO, now)
        .await
        .expect("build first client");
    assert_eq!(out0, ClientCacheOutcome::BuiltFresh);
    assert_eq!(cache.len().await, 1, "one entry after first delivery");

    // Subsequent deliveries within the revalidation interval take the fast path
    // (no re-resolve) and reuse the cached client.
    for _ in 0..25 {
        let reused = cache
            .get_if_fresh(&k, Instant::now(), Duration::from_secs(60))
            .await;
        assert!(
            reused.is_some(),
            "cached client reused without re-resolving"
        );
    }
    assert_eq!(
        cache.len().await,
        1,
        "still exactly one entry after 25 reuses"
    );

    // Even when the interval elapses and we re-resolve to the SAME addr set, the
    // existing client is reused (only validated_at refreshes) — not rebuilt.
    let (_c1, out1) = cache
        .reconcile(&k, &k.host, &a, REQ_TO, CONN_TO, Instant::now())
        .await
        .expect("reconcile same addrs");
    assert_eq!(out1, ClientCacheOutcome::ReusedSameAddrs);
    assert_eq!(cache.len().await, 1);
}

/// A changed validated address set triggers a newly pinned client that replaces
/// the cached entry (same key, rebuilt client).
#[tokio::test]
async fn address_set_change_rebuilds_pinned_client() {
    let cache = PinnedClientCache::new(256);
    let k = key();

    // Seed a cached entry pinned to one addr set.
    let (_c0, out0) = cache
        .reconcile(&k, &k.host, &addrs(10), REQ_TO, CONN_TO, Instant::now())
        .await
        .expect("seed client");
    assert_eq!(out0, ClientCacheOutcome::BuiltFresh);

    // The host now resolves to a DIFFERENT validated addr set → rebuild.
    let (_c1, out1) = cache
        .reconcile(&k, &k.host, &addrs(20), REQ_TO, CONN_TO, Instant::now())
        .await
        .expect("rebuild on addr change");
    assert_eq!(
        out1,
        ClientCacheOutcome::RebuiltAddrsChanged,
        "changed addr set builds a new pinned client"
    );
    // Same key, replaced in place — still one entry, not two.
    assert_eq!(
        cache.len().await,
        1,
        "rebuilt entry replaces, not duplicates"
    );
}

/// Freshness is bounded: once the interval elapses, the fast path stops handing
/// back the cached client (forcing a re-resolve/revalidate on the slow path).
#[tokio::test]
async fn stale_entry_is_not_served_by_fast_path() {
    let cache = PinnedClientCache::new(256);
    let k = key();
    let seeded_at = Instant::now();
    cache
        .reconcile(&k, &k.host, &addrs(10), REQ_TO, CONN_TO, seeded_at)
        .await
        .expect("seed");

    // A zero-length interval makes any entry immediately stale.
    let served = cache
        .get_if_fresh(&k, Instant::now(), Duration::from_secs(0))
        .await;
    assert!(
        served.is_none(),
        "a stale entry is not served without revalidation"
    );
}

/// The cache is bounded: exceeding the cap evicts the least-recently-validated
/// entry rather than growing without limit.
#[tokio::test]
async fn cache_is_bounded_and_evicts_oldest() {
    let cache = PinnedClientCache::new(2);
    let base = Instant::now();

    let k1 = ClientKey::from_url("https://one.example.com/h").unwrap();
    let k2 = ClientKey::from_url("https://two.example.com/h").unwrap();
    let k3 = ClientKey::from_url("https://three.example.com/h").unwrap();

    // Insert k1 (oldest), then k2.
    cache
        .reconcile(&k1, &k1.host, &addrs(1), REQ_TO, CONN_TO, base)
        .await
        .unwrap();
    cache
        .reconcile(
            &k2,
            &k2.host,
            &addrs(2),
            REQ_TO,
            CONN_TO,
            base + Duration::from_secs(1),
        )
        .await
        .unwrap();
    assert_eq!(cache.len().await, 2);

    // Inserting k3 at capacity evicts the least-recently-validated (k1).
    cache
        .reconcile(
            &k3,
            &k3.host,
            &addrs(3),
            REQ_TO,
            CONN_TO,
            base + Duration::from_secs(2),
        )
        .await
        .unwrap();
    assert_eq!(cache.len().await, 2, "cap holds at 2");
    assert!(
        cache
            .get_if_fresh(&k1, Instant::now(), Duration::from_secs(60))
            .await
            .is_none(),
        "oldest entry (k1) was evicted"
    );
    assert!(
        cache
            .get_if_fresh(&k3, Instant::now(), Duration::from_secs(60))
            .await
            .is_some(),
        "newest entry (k3) is present"
    );
}
