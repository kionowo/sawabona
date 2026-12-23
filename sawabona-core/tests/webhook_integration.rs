//! Integration tests for outgoing webhooks against a real database:
//! enqueue fan-out + filtering, and the dispatcher's delivered / retry / dead
//! state machine (success path uses a throwaway local HTTP server).

mod common;

use chrono::Utc;
use common::db::TestDatabase;
use common::fixtures::*;
use sawabona_core::db::repositories::WebhookEndpointRepository;
use sawabona_core::models::{WebhookEndpoint, WebhookEventType};
use sawabona_core::webhooks::{self, encrypt_secret, WebhookDispatchConfig, WebhookDispatcher};
use serial_test::serial;
use uuid::Uuid;

/// 32 zero bytes, base64 — a valid at-rest key for the dispatcher tests.
const TEST_KEY_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

async fn insert_endpoint(
    pool: &sqlx::PgPool,
    product_id: Uuid,
    tenant_id: Option<&str>,
    event_types: &[&str],
    url: &str,
    secret_encrypted: &str,
) -> WebhookEndpoint {
    let now = Utc::now();
    let ep = WebhookEndpoint {
        id: Uuid::new_v4(),
        product_id,
        tenant_id: tenant_id.map(|s| s.to_string()),
        url: url.to_string(),
        secret_encrypted: secret_encrypted.to_string(),
        event_types: event_types.iter().map(|s| s.to_string()).collect(),
        is_active: true,
        created_at: now,
        updated_at: now,
    };
    WebhookEndpointRepository::create(pool, &ep)
        .await
        .expect("create endpoint");
    ep
}

/// Let the dispatcher reach one of this file's own listeners.
///
/// Every test server here binds `127.0.0.1` on an ephemeral port, which the
/// SSRF guard refuses like any other loopback address — correctly. A test
/// reaches it the way an OPERATOR reaches a private service: by naming it
/// exactly, one host and one port, in `SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS`.
///
/// There used to be a `bool` on `WebhookDispatchConfig` instead, which chose an
/// unvalidated HTTP client. That struct is public, so anything linking this
/// crate could set it and turn the guard off for every delivery — a test
/// convenience that shipped. Going through the real allowlist means these tests
/// exercise the path a deployment exercises, which is also the point.
///
/// Appends rather than replaces: a test may spawn several listeners, and the
/// ports are unique, so an entry left by an earlier test can allow nothing that
/// is not already gone. A test proving a REFUSAL clears the variable itself.
fn allow_destination(addr: &std::net::SocketAddr) {
    const VAR: &str = "SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS";
    let entry = format!("{}:{}", addr.ip(), addr.port());
    let joined = match std::env::var(VAR) {
        Ok(existing) if !existing.trim().is_empty() => format!("{existing},{entry}"),
        _ => entry,
    };
    std::env::set_var(VAR, joined);
}

/// The destination these tests use when they want a delivery to FAIL: port 1 on
/// loopback, where nothing listens.
///
/// It has to be on the allowlist like any other. Left off, the guard refuses it
/// as a BLOCKED DESTINATION, which is permanent and parks the delivery `dead`
/// on the first attempt — so a test about retrying never retries, and a test
/// about a failure that stays `pending` sees `dead`. The behaviour under test
/// is a connection that is refused, and reaching the point of refusal is what
/// naming it buys.
const NOTHING_LISTENS_HERE: &str = "http://127.0.0.1:1/hook";

fn allow_the_failing_destination() {
    allow_destination(&std::net::SocketAddr::from(([127, 0, 0, 1], 1)));
}

/// A throwaway server that answers `200 OK` after `delay`, handling each
/// connection concurrently. Used to model a slow destination for the
/// bounded-concurrency benchmark (C12).
async fn spawn_slow_ok_server(delay: std::time::Duration) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            if let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(delay).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = sock.flush().await;
                });
            }
        }
    });
    allow_destination(&addr);
    format!("http://{addr}/hook")
}

/// A throwaway server that answers every connection with `200 OK`. Returns the
/// base URL to point an endpoint at.
async fn spawn_ok_server() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await; // drain request (best-effort)
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                let _ = sock.flush().await;
            }
        }
    });
    allow_destination(&addr);
    format!("http://{addr}/hook")
}

#[tokio::test]
#[serial]
async fn test_webhook_enqueue_fans_out_with_filters() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    // 3 endpoints with different filters. secret_encrypted is irrelevant here
    // (enqueue/find_matching never decrypt), so a placeholder is fine.
    insert_endpoint(&pool, product.id, None, &[], "http://x/all", "x").await; // all events, all tenants
    insert_endpoint(
        &pool,
        product.id,
        None,
        &["license.revoked"],
        "http://x/rev",
        "x",
    )
    .await; // revoked only
    insert_endpoint(&pool, product.id, Some("tenant-x"), &[], "http://x/tx", "x").await; // tenant-x only

    // license.created for tenant-y: only the all/all endpoint matches.
    let n1 = webhooks::enqueue_event(
        &pool,
        WebhookEventType::LicenseCreated,
        product.id,
        "tenant-y",
        serde_json::json!({"k": "v"}),
    )
    .await
    .expect("enqueue created");
    assert_eq!(
        n1, 1,
        "created/tenant-y matches only the all-events endpoint"
    );

    // license.revoked for tenant-x: all-events + revoked-only + tenant-x = 3.
    let n2 = webhooks::enqueue_event(
        &pool,
        WebhookEventType::LicenseRevoked,
        product.id,
        "tenant-x",
        serde_json::json!({"k": "v"}),
    )
    .await
    .expect("enqueue revoked");
    assert_eq!(n2, 3, "revoked/tenant-x matches all three endpoints");

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_webhook_dispatcher_delivers_on_2xx() {
    std::env::set_var("SAWABONA_ENCRYPTION_KEY", TEST_KEY_B64);
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let url = spawn_ok_server().await;

    // Endpoint with a real encrypted secret (AAD = its own id).
    let master = sawabona_core::crypto::Keyring::from_env().unwrap();
    let id = Uuid::new_v4();
    let enc = encrypt_secret(&master, id, "whsec_test").unwrap();
    let now = Utc::now();
    let ep = WebhookEndpoint {
        id,
        product_id: product.id,
        tenant_id: None,
        url,
        secret_encrypted: enc,
        event_types: vec![],
        is_active: true,
        created_at: now,
        updated_at: now,
    };
    WebhookEndpointRepository::create(&pool, &ep).await.unwrap();

    webhooks::enqueue_event(
        &pool,
        WebhookEventType::LicenseCreated,
        product.id,
        "t",
        serde_json::json!({"id": 1}),
    )
    .await
    .unwrap();

    let cfg = WebhookDispatchConfig {
        batch_size: 100,
        max_attempts: 3,
        base_backoff_secs: 0,
        backoff_cap_secs: 0,
        request_timeout_secs: 5,
        max_concurrency: 16,
        max_per_host: 4,
        claim_lease_secs: 300,
    };
    let dispatcher = WebhookDispatcher::new(pool.clone(), cfg).unwrap();
    let attempted = dispatcher.run_once().await.unwrap();
    assert_eq!(attempted, 1);

    let (status, code): (String, Option<i32>) = sqlx::query_as(
        "SELECT status, response_status FROM webhook_deliveries WHERE endpoint_id = $1",
    )
    .bind(ep.id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(status, "delivered");
    assert_eq!(code, Some(200));

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_webhook_dispatcher_retries_then_dead() {
    std::env::set_var("SAWABONA_ENCRYPTION_KEY", TEST_KEY_B64);
    let db = TestDatabase::setup().await;
    allow_the_failing_destination();
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");

    let master = sawabona_core::crypto::Keyring::from_env().unwrap();
    let id = Uuid::new_v4();
    let enc = encrypt_secret(&master, id, "whsec_test").unwrap();
    let now = Utc::now();
    let ep = WebhookEndpoint {
        id,
        product_id: product.id,
        tenant_id: None,
        // Port 1 → connection refused immediately (deterministic failure).
        url: NOTHING_LISTENS_HERE.to_string(),
        secret_encrypted: enc,
        event_types: vec![],
        is_active: true,
        created_at: now,
        updated_at: now,
    };
    WebhookEndpointRepository::create(&pool, &ep).await.unwrap();

    webhooks::enqueue_event(
        &pool,
        WebhookEventType::LicenseRevoked,
        product.id,
        "t",
        serde_json::json!({}),
    )
    .await
    .unwrap();

    // base_backoff = 0 → next_attempt stays "now", so each sweep re-picks it.
    let cfg = WebhookDispatchConfig {
        batch_size: 100,
        max_attempts: 3,
        base_backoff_secs: 0,
        backoff_cap_secs: 0,
        request_timeout_secs: 2,
        max_concurrency: 16,
        max_per_host: 4,
        claim_lease_secs: 300,
    };
    let dispatcher = WebhookDispatcher::new(pool.clone(), cfg).unwrap();
    dispatcher.run_once().await.unwrap(); // attempt 1
    dispatcher.run_once().await.unwrap(); // attempt 2
    dispatcher.run_once().await.unwrap(); // attempt 3 → exhausted → dead

    let (status, attempts): (String, i32) =
        sqlx::query_as("SELECT status, attempts FROM webhook_deliveries WHERE endpoint_id = $1")
            .bind(ep.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "dead");
    assert_eq!(attempts, 3);

    db.teardown().await;
}

/// C12: a sweep with several slow destinations plus one failing endpoint must
/// deliver concurrently — the fast/failing rows are NOT serialized behind the
/// slowest timeout, and each row records its own outcome.
#[tokio::test]
#[serial]
async fn test_dispatcher_delivers_concurrently_not_serially() {
    std::env::set_var("SAWABONA_ENCRYPTION_KEY", TEST_KEY_B64);
    let db = TestDatabase::setup().await;
    allow_the_failing_destination();
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let master = sawabona_core::crypto::Keyring::from_env().unwrap();

    // Three slow-but-OK endpoints (~1s each) + one instantly-failing endpoint.
    let slow_delay = std::time::Duration::from_millis(1000);
    let mut slow_ids = Vec::new();
    for _ in 0..3 {
        let url = spawn_slow_ok_server(slow_delay).await;
        let id = Uuid::new_v4();
        let enc = encrypt_secret(&master, id, "whsec").unwrap();
        let now = Utc::now();
        let ep = WebhookEndpoint {
            id,
            product_id: product.id,
            tenant_id: None,
            url,
            secret_encrypted: enc,
            event_types: vec![],
            is_active: true,
            created_at: now,
            updated_at: now,
        };
        WebhookEndpointRepository::create(&pool, &ep).await.unwrap();
        slow_ids.push(id);
    }
    // Failing endpoint: connection refused (port 1).
    let fail_id = Uuid::new_v4();
    let enc = encrypt_secret(&master, fail_id, "whsec").unwrap();
    let now = Utc::now();
    WebhookEndpointRepository::create(
        &pool,
        &WebhookEndpoint {
            id: fail_id,
            product_id: product.id,
            tenant_id: None,
            url: NOTHING_LISTENS_HERE.to_string(),
            secret_encrypted: enc,
            event_types: vec![],
            is_active: true,
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .unwrap();

    // One event fans out to all four endpoints.
    webhooks::enqueue_event(
        &pool,
        WebhookEventType::LicenseCreated,
        product.id,
        "t",
        serde_json::json!({"id": 1}),
    )
    .await
    .unwrap();

    let cfg = WebhookDispatchConfig {
        batch_size: 100,
        max_attempts: 3,
        base_backoff_secs: 60,
        backoff_cap_secs: 60,
        request_timeout_secs: 5,
        max_concurrency: 16,
        max_per_host: 4,
        claim_lease_secs: 300,
    };
    let dispatcher = WebhookDispatcher::new(pool.clone(), cfg).unwrap();

    let start = std::time::Instant::now();
    let attempted = dispatcher.run_once().await.unwrap();
    let elapsed = start.elapsed();
    assert_eq!(attempted, 4);

    // Serial delivery would take ~3× slow_delay (3s); concurrent is ~1× (1s).
    // A comfortable bound proves the three slow deliveries overlapped and the
    // failing one didn't stall them.
    assert!(
        elapsed < std::time::Duration::from_millis(2500),
        "deliveries were serialized, not concurrent: {elapsed:?}"
    );

    // Each row recorded its own outcome independently.
    for id in &slow_ids {
        let status: String =
            sqlx::query_scalar("SELECT status FROM webhook_deliveries WHERE endpoint_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(
            status, "delivered",
            "slow endpoint {id} should have delivered"
        );
    }
    let (fail_status, fail_attempts): (String, i32) =
        sqlx::query_as("SELECT status, attempts FROM webhook_deliveries WHERE endpoint_id = $1")
            .bind(fail_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        fail_status, "pending",
        "failing endpoint retries independently"
    );
    assert_eq!(fail_attempts, 1);

    db.teardown().await;
}

// ── C9: atomic claim (FOR UPDATE SKIP LOCKED + lease) ────────────────────────

use sawabona_core::db::repositories::WebhookDeliveryRepository;
use sawabona_core::models::WebhookDelivery;

async fn insert_due_delivery(pool: &sqlx::PgPool, endpoint_id: Uuid) -> Uuid {
    let now = Utc::now();
    let d = WebhookDelivery {
        id: Uuid::new_v4(),
        endpoint_id,
        event_id: Uuid::new_v4(),
        event_type: "license.created".into(),
        payload: serde_json::json!({"k": 1}),
        status: "pending".into(),
        attempts: 0,
        next_attempt_at: now,
        last_error: None,
        response_status: None,
        created_at: now,
        updated_at: now,
        delivered_at: None,
    };
    WebhookDeliveryRepository::enqueue(pool, &d).await.unwrap();
    d.id
}

#[tokio::test]
#[serial]
async fn test_claim_is_atomic_across_workers() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let ep = insert_endpoint(&pool, product.id, None, &[], "http://x/all", "x").await;

    // 5 due deliveries; two workers claim concurrently.
    for _ in 0..5 {
        insert_due_delivery(&pool, ep.id).await;
    }
    let (wa, wb) = (Uuid::new_v4(), Uuid::new_v4());
    let (p1, p2) = (pool.clone(), pool.clone());
    let (ra, rb) = tokio::join!(
        async move {
            WebhookDeliveryRepository::claim_due(&p1, 10, wa, 300)
                .await
                .unwrap()
        },
        async move {
            WebhookDeliveryRepository::claim_due(&p2, 10, wb, 300)
                .await
                .unwrap()
        },
    );
    let ids_a: std::collections::HashSet<Uuid> = ra.iter().map(|d| d.id).collect();
    let ids_b: std::collections::HashSet<Uuid> = rb.iter().map(|d| d.id).collect();
    assert!(
        ids_a.is_disjoint(&ids_b),
        "no delivery claimed by both workers"
    );
    assert_eq!(
        ids_a.len() + ids_b.len(),
        5,
        "each due delivery claimed exactly once"
    );

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_lease_blocks_reclaim_until_expired_and_owner_gates_finalize() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let ep = insert_endpoint(&pool, product.id, None, &[], "http://x/all", "x").await;
    let did = insert_due_delivery(&pool, ep.id).await;
    let (owner, other) = (Uuid::new_v4(), Uuid::new_v4());

    // owner claims with a long lease; a second worker can't re-claim it.
    let first = WebhookDeliveryRepository::claim_due(&pool, 10, owner, 3600)
        .await
        .unwrap();
    assert_eq!(first.len(), 1);
    let none = WebhookDeliveryRepository::claim_due(&pool, 10, other, 3600)
        .await
        .unwrap();
    assert!(none.is_empty(), "leased delivery is not re-claimable");

    // A non-owner cannot finalize it (owner-gated update affects 0 rows).
    WebhookDeliveryRepository::mark_delivered(&pool, did, 200, other)
        .await
        .unwrap();
    let status: (String,) = sqlx::query_as("SELECT status FROM webhook_deliveries WHERE id = $1")
        .bind(did)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status.0, "pending", "non-owner must not mark delivered");

    // Expire the lease → another worker recovers it (crash recovery).
    sqlx::query(
        "UPDATE webhook_deliveries SET locked_until = NOW() - INTERVAL '1 minute' WHERE id = $1",
    )
    .bind(did)
    .execute(&pool)
    .await
    .unwrap();
    let recovered = WebhookDeliveryRepository::claim_due(&pool, 10, other, 3600)
        .await
        .unwrap();
    assert_eq!(recovered.len(), 1, "expired lease is re-claimable");

    db.teardown().await;
}

// ── C17: batch fan-out enqueue is atomic ─────────────────────────────────────

#[tokio::test]
#[serial]
async fn test_enqueue_event_fans_out_atomically_one_event_id() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    // 3 endpoints, all events.
    for i in 0..3 {
        insert_endpoint(&pool, product.id, None, &[], &format!("http://x/{i}"), "x").await;
    }
    webhooks::enqueue_event(
        &pool,
        WebhookEventType::LicenseCreated,
        product.id,
        "t",
        serde_json::json!({"id": 1}),
    )
    .await
    .unwrap();

    let rows: Vec<(Uuid,)> = sqlx::query_as("SELECT event_id FROM webhook_deliveries")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), 3, "one delivery per endpoint");
    let distinct: std::collections::HashSet<Uuid> = rows.iter().map(|r| r.0).collect();
    assert_eq!(distinct.len(), 1, "all fan-out rows share ONE event id");

    db.teardown().await;
}

// ── C9: lease renewal keeps a row owned while queued/in flight, so a second
// dispatcher never re-claims it — each delivery is POSTed exactly once ─────────

/// A throwaway server that answers `200 OK` after `delay` and COUNTS how many
/// requests it received (across all connections). Returns `(url, counter)`.
async fn spawn_counting_slow_server(
    delay: std::time::Duration,
) -> (String, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let counter = Arc::new(AtomicUsize::new(0));
    let c = counter.clone();
    tokio::spawn(async move {
        loop {
            if let Ok((mut sock, _)) = listener.accept().await {
                let c = c.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await; // drain request (best-effort)
                                                       // Count once we've actually received the request bytes.
                    c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(delay).await;
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let _ = sock.flush().await;
                });
            }
        }
    });
    allow_destination(&addr);
    (format!("http://{addr}/hook"), counter)
}

/// Two dispatchers run concurrently against the same DB with a SHORT lease and
/// a slow endpoint. Without lease renewal the lease would expire mid-delivery
/// and the second dispatcher would re-claim and double-POST. With renewal, the
/// owner keeps the lease alive for the whole (queued + in-flight) lifetime, so
/// the endpoint is hit EXACTLY ONCE.
#[tokio::test]
#[serial]
async fn test_two_dispatchers_lease_renewal_delivers_once() {
    use std::sync::atomic::Ordering;
    std::env::set_var("SAWABONA_ENCRYPTION_KEY", TEST_KEY_B64);
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let master = sawabona_core::crypto::Keyring::from_env().unwrap();

    // Slow endpoint: response takes ~3s, longer than the 2s lease — so renewal
    // is REQUIRED to keep ownership across the in-flight window.
    let (url, hits) = spawn_counting_slow_server(std::time::Duration::from_secs(3)).await;
    let id = Uuid::new_v4();
    let enc = encrypt_secret(&master, id, "whsec_test").unwrap();
    let now = Utc::now();
    let ep = WebhookEndpoint {
        id,
        product_id: product.id,
        tenant_id: None,
        url,
        secret_encrypted: enc,
        event_types: vec![],
        is_active: true,
        created_at: now,
        updated_at: now,
    };
    WebhookEndpointRepository::create(&pool, &ep).await.unwrap();

    webhooks::enqueue_event(
        &pool,
        WebhookEventType::LicenseCreated,
        product.id,
        "t",
        serde_json::json!({"id": 1}),
    )
    .await
    .unwrap();

    // Short lease (2s), saturated host semaphore (max_per_host=1), request
    // timeout comfortably above the 3s response so the delivery itself succeeds.
    let cfg = || WebhookDispatchConfig {
        batch_size: 100,
        max_attempts: 3,
        base_backoff_secs: 0,
        backoff_cap_secs: 0,
        request_timeout_secs: 15,
        max_concurrency: 4,
        max_per_host: 1,
        claim_lease_secs: 2,
    };
    let d1 = WebhookDispatcher::new(pool.clone(), cfg()).unwrap();
    let d2 = WebhookDispatcher::new(pool.clone(), cfg()).unwrap();

    // d1.run_once() blocks until its in-flight delivery (~3s) finishes. While it
    // runs, d2 sweeps every 500ms trying to re-claim the (renewed) lease.
    let d1_fut = d1.run_once();
    let d2_loop = async {
        for _ in 0..8 {
            d2.run_once().await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        }
    };
    let (r1, _) = tokio::join!(d1_fut, d2_loop);
    assert_eq!(
        r1.unwrap(),
        1,
        "d1 claimed and attempted exactly the one due row"
    );

    // Renewal kept the lease alive → the second dispatcher never reclaimed it →
    // the endpoint was hit exactly once.
    assert_eq!(
        hits.load(Ordering::SeqCst),
        1,
        "each delivery POSTed exactly once (no double delivery from lease reclaim)"
    );

    let (status,): (String,) =
        sqlx::query_as("SELECT status FROM webhook_deliveries WHERE endpoint_id = $1")
            .bind(ep.id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "delivered");

    db.teardown().await;
}

/// Endpoints whose secrets were sealed before and after a key rotation, and
/// one written by the old raw path (the current key, labelled version 1), are
/// all delivered by a dispatcher holding the rotated keyring.
#[tokio::test]
#[serial]
async fn test_a_rotated_keyring_delivers_to_endpoints_sealed_under_every_version() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sawabona_core::crypto::encryption::{encrypt, Keyring};
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let (k1, k2) = ([41u8; 32], [42u8; 32]);
    let before = Keyring::from_keys(1, &[(1, k1)]).unwrap();
    let after = Keyring::from_keys(2, &[(1, k1), (2, k2)]).unwrap();

    let mut ids = Vec::new();
    for sealed_by in ["v1", "v2", "raw"] {
        let url = spawn_ok_server().await;
        let id = Uuid::new_v4();
        let enc = match sealed_by {
            "v1" => encrypt_secret(&before, id, "whsec_test").unwrap(),
            "v2" => encrypt_secret(&after, id, "whsec_test").unwrap(),
            _ => STANDARD.encode(
                serde_json::to_vec(&encrypt(&k2, b"whsec_test", Some(id.as_bytes())).unwrap())
                    .unwrap(),
            ),
        };
        let now = Utc::now();
        let ep = WebhookEndpoint {
            id,
            product_id: product.id,
            tenant_id: None,
            url,
            secret_encrypted: enc,
            event_types: vec![],
            is_active: true,
            created_at: now,
            updated_at: now,
        };
        WebhookEndpointRepository::create(&pool, &ep).await.unwrap();
        ids.push(id);
    }
    webhooks::enqueue_event(
        &pool,
        WebhookEventType::LicenseCreated,
        product.id,
        "t",
        serde_json::json!({"id": 1}),
    )
    .await
    .unwrap();

    let cfg = WebhookDispatchConfig {
        batch_size: 100,
        max_attempts: 3,
        base_backoff_secs: 0,
        backoff_cap_secs: 0,
        request_timeout_secs: 5,
        max_concurrency: 16,
        max_per_host: 4,
        claim_lease_secs: 300,
    };
    let dispatcher = WebhookDispatcher::with_keyring(pool.clone(), cfg, after);
    dispatcher.run_once().await.unwrap();

    for id in ids {
        let status: String =
            sqlx::query_scalar("SELECT status FROM webhook_deliveries WHERE endpoint_id = $1")
                .bind(id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(status, "delivered", "endpoint {id}");
    }
    db.teardown().await;
}

/// A secret the raw path wrote under an intermediate key (key 2, labelled 1)
/// is delivered after a second rotation, and rewritten under the current
/// version so the fallback is no longer needed for it.
#[tokio::test]
#[serial]
async fn test_an_intermediate_key_secret_is_delivered_and_relabelled_after_two_rotations() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sawabona_core::crypto::encryption::{decode_encrypted_secret, encrypt, Keyring};
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("product");
    let (k1, k2, k3) = ([51u8; 32], [52u8; 32], [53u8; 32]);
    let url = spawn_ok_server().await;
    let id = Uuid::new_v4();
    let raw = STANDARD.encode(
        serde_json::to_vec(&encrypt(&k2, b"whsec_test", Some(id.as_bytes())).unwrap()).unwrap(),
    );
    let now = Utc::now();
    let ep = WebhookEndpoint {
        id,
        product_id: product.id,
        tenant_id: None,
        url,
        secret_encrypted: raw.clone(),
        event_types: vec![],
        is_active: true,
        created_at: now,
        updated_at: now,
    };
    WebhookEndpointRepository::create(&pool, &ep).await.unwrap();
    webhooks::enqueue_event(
        &pool,
        WebhookEventType::LicenseCreated,
        product.id,
        "t",
        serde_json::json!({"id": 1}),
    )
    .await
    .unwrap();

    let cfg = WebhookDispatchConfig {
        batch_size: 100,
        max_attempts: 3,
        base_backoff_secs: 0,
        backoff_cap_secs: 0,
        request_timeout_secs: 5,
        max_concurrency: 16,
        max_per_host: 4,
        claim_lease_secs: 300,
    };
    let keyring = Keyring::from_keys(3, &[(1, k1), (2, k2), (3, k3)]).unwrap();
    WebhookDispatcher::with_keyring(pool.clone(), cfg, keyring)
        .run_once()
        .await
        .unwrap();

    let status: String =
        sqlx::query_scalar("SELECT status FROM webhook_deliveries WHERE endpoint_id = $1")
            .bind(id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(status, "delivered");
    let stored = WebhookEndpointRepository::get_by_id(&pool, id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(stored.secret_encrypted, raw, "rewritten");
    let cipher = decode_encrypted_secret(&stored.secret_encrypted).unwrap();
    assert_eq!(cipher.key_version, 3);
    let only_k3 = Keyring::from_keys(3, &[(3, k3)]).unwrap();
    assert_eq!(
        only_k3.open(&cipher, Some(id.as_bytes())).unwrap(),
        b"whsec_test"
    );
    db.teardown().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// The delivery path always validates, and the exception is one pair wide
// ─────────────────────────────────────────────────────────────────────────────
//
// `Config.webhooks.allow_private_destinations` was wired straight into the
// dispatcher, and it did not relax the SSRF guard — it removed it. The delivery
// path built a plain HTTP client and POSTed wherever the row said: loopback,
// RFC1918, `169.254.169.254`. One setting in one environment file, and anybody
// who could create an endpoint could read this network through the engine.
//
// The setting is refused at start-up now, and nothing wires it here: a
// dispatcher built the way production builds one always validates. These two
// prove the remaining exception is exactly as wide as it says — one host, one
// port, named by an operator.

/// A dispatcher built the way `spawn_webhook_dispatcher_task` builds it: no
/// test seam, so the SSRF guard applies to every delivery.
fn production_shaped_cfg() -> WebhookDispatchConfig {
    WebhookDispatchConfig {
        batch_size: 100,
        max_attempts: 1,
        base_backoff_secs: 0,
        backoff_cap_secs: 0,
        request_timeout_secs: 5,
        max_concurrency: 16,
        max_per_host: 4,
        claim_lease_secs: 300,
    }
}

/// Register an endpoint on `url` and queue one event for it.
async fn endpoint_with_one_event(
    pool: &sqlx::Pool<sqlx::Postgres>,
    url: String,
) -> WebhookEndpoint {
    let product = insert_test_product(pool).await.expect("product");
    let master = sawabona_core::crypto::Keyring::from_env().unwrap();
    let id = Uuid::new_v4();
    let enc = encrypt_secret(&master, id, "whsec_test").unwrap();
    let now = Utc::now();
    let ep = WebhookEndpoint {
        id,
        product_id: product.id,
        tenant_id: None,
        url,
        secret_encrypted: enc,
        event_types: vec![],
        is_active: true,
        created_at: now,
        updated_at: now,
    };
    WebhookEndpointRepository::create(pool, &ep).await.unwrap();
    webhooks::enqueue_event(
        pool,
        WebhookEventType::LicenseCreated,
        product.id,
        "t",
        serde_json::json!({"id": 1}),
    )
    .await
    .unwrap();
    ep
}

async fn delivery_outcome(
    pool: &sqlx::Pool<sqlx::Postgres>,
    endpoint_id: Uuid,
) -> (String, Option<String>) {
    sqlx::query_as("SELECT status, last_error FROM webhook_deliveries WHERE endpoint_id = $1")
        .bind(endpoint_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[tokio::test]
#[serial]
async fn a_private_destination_nobody_named_is_not_delivered_to() {
    std::env::set_var("SAWABONA_ENCRYPTION_KEY", TEST_KEY_B64);
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    // A real listener on loopback, so nothing about this fails for want of a
    // server: the refusal has to come from the guard. The spawner allows its
    // own address, as every test here needs; this one takes that back, because
    // what it proves is what happens to a destination NOBODY named.
    let url = spawn_ok_server().await;
    std::env::remove_var("SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS");
    let ep = endpoint_with_one_event(&pool, url).await;

    let dispatcher = WebhookDispatcher::new(pool.clone(), production_shaped_cfg()).unwrap();
    dispatcher.run_once().await.unwrap();

    let (status, error) = delivery_outcome(&pool, ep.id).await;
    assert_ne!(
        status, "delivered",
        "a loopback destination was delivered to"
    );
    assert!(
        error
            .as_deref()
            .unwrap_or("")
            .contains("blocked destination"),
        "the refusal should say the destination was blocked, got {error:?}"
    );

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn the_exact_pair_an_operator_named_is_delivered_to_and_its_neighbours_are_not() {
    std::env::set_var("SAWABONA_ENCRYPTION_KEY", TEST_KEY_B64);
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let url = spawn_ok_server().await;
    // The spawner named exactly this host and this port, and nothing else.
    let parsed = url::Url::parse(&url).expect("the test server's url");
    let host = parsed.host_str().expect("host").to_string();
    let port = parsed.port().expect("the test server binds a port");

    let allowed = endpoint_with_one_event(&pool, url.clone()).await;
    let dispatcher = WebhookDispatcher::new(pool.clone(), production_shaped_cfg()).unwrap();
    dispatcher.run_once().await.unwrap();
    let (status, error) = delivery_outcome(&pool, allowed.id).await;
    assert_eq!(
        status, "delivered",
        "the destination an operator named was refused: {error:?}"
    );

    // The SAME host on another port: not named, not delivered to. A suffix
    // allowance skipped the port check entirely, so every port was open.
    let other_port = if port == 1 { 2 } else { port - 1 };
    let neighbour =
        endpoint_with_one_event(&pool, format!("http://{host}:{other_port}/hook")).await;
    dispatcher.run_once().await.unwrap();
    let (status, error) = delivery_outcome(&pool, neighbour.id).await;
    assert_ne!(
        status, "delivered",
        "an unnamed port on the same host was delivered to"
    );
    assert!(
        error
            .as_deref()
            .unwrap_or("")
            .contains("blocked destination"),
        "the neighbour should be refused as a blocked destination, got {error:?}"
    );

    std::env::remove_var("SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS");
    db.teardown().await;
}
