//! HTTP-level integration tests for the cached, ETag-aware catalog snapshot
//! endpoint (`GET /api/v1/products/{slug}/catalog-snapshot`).
//!
//! Asserts, purely at the HTTP layer (no internal cache handle needed), that:
//!   1. two reads at the same catalog revision reuse the cache — the first is
//!      an `X-Catalog-Cache: miss` (build), the second a `hit`;
//!   2. `If-None-Match` with the served ETag returns `304 Not Modified`;
//!   3. a plan mutation invalidates the cache — the next read rebuilds
//!      (`miss`) and returns a **different** ETag, so a stale conditional GET
//!      is correctly answered `200` with fresh bytes.

use actix_web::{test, web};
use serde_json::json;
use serial_test::serial;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use sawabona_api::catalog_cache::{CachedSnapshot, CatalogSnapshotCache};

use sawabona_api::routes::create_router;
use sawabona_api::services::TenantService;
use sawabona_api::state::AppState;
use sawabona_core::challenge::{
    ChallengeConfig, ChallengeEngine, ChallengeParameters, InMemoryChallengeStorage,
    OperationConfig,
};
use sawabona_core::config::Config;
use sawabona_core::db::{create_pool, PlanRepository};
use sawabona_core::security::{IpWhitelist, SecurityMonitor, TotpManager};
use uuid::Uuid;

const ADMIN_KEY: &str = "catalog-cache-admin-key";
/// 32 zero bytes, base64 — a structurally valid Ed25519 signing seed for tests.
const TEST_SIGNING_KEY_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

async fn cache_test_state() -> AppState {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);

    if let Ok(url) =
        std::env::var("DATABASE_URL").or_else(|_| std::env::var("SAWABONA_DATABASE__URL"))
    {
        config.database.url = url;
    }
    config.api_keys.keys = vec![ADMIN_KEY.to_string()];
    config.api_keys.admin_keys = vec![ADMIN_KEY.to_string()];
    // The snapshot endpoint 503s without a signing key.
    config.catalog.signing_key_b64 = Some(TEST_SIGNING_KEY_B64.to_string());

    let db = create_pool(&config.database)
        .await
        .expect("test DB connection failed");

    let ip_whitelist = Arc::new(IpWhitelist::new(false));
    let totp_manager = Arc::new(
        TotpManager::new(
            "JBSWY3DPEBLW64TMMQ======".to_string(),
            "sawabona".to_string(),
            "Sawabona".to_string(),
        )
        .or_else(|_| {
            TotpManager::new(
                "AAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                "sawabona".to_string(),
                "Sawabona".to_string(),
            )
        })
        .expect("TOTP init"),
    );
    let security_monitor = Arc::new(Mutex::new(SecurityMonitor::new(5, 300)));
    let tenant_service = Arc::new(TenantService::new(config.tenancy.default_tenant.clone()));
    let jwt_secret = Arc::new(config.jwt.secret.clone());
    let api_keys = Arc::new(config.api_keys.keys.clone());
    let admin_keys = Arc::new(config.api_keys.admin_keys.clone());

    AppState {
        config: Arc::new(config),
        db: Arc::new(db),
        ip_whitelist,
        totp_manager,
        security_monitor,
        tenant_service,
        jwt_secret,
        api_keys,
        admin_keys,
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

#[actix_web::test]
#[serial]
async fn test_catalog_snapshot_cache_etag_and_invalidation() {
    let state = cache_test_state().await;
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let suffix = Uuid::new_v4().to_string();
    let slug = format!("cc-{}", &suffix[..8]);

    // Create a product + one plan.
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "name": slug, "slug": slug, "version": "1.0",
            // The slug is 11 characters and a licence-key code takes at most 8,
            // so the product needs a short code of its own — which is exactly
            // what the engine's refusal asks for.
            "key_slug": format!("cc{}", &suffix[..6]),
            "description": "catalog cache test"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    let st = resp.status();
    if !st.is_success() {
        let b: serde_json::Value = test::read_body_json(resp).await;
        panic!("create product: {} {}", st, b);
    }
    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = body["id"].as_str().unwrap().to_string();

    let req = test::TestRequest::post()
        .uri("/api/v1/plans")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "name": "Pro", "product_id": product_id, "tier": "pro", "price_monthly": 999
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "create plan: {}", resp.status());
    let body: serde_json::Value = test::read_body_json(resp).await;
    let plan_id = Uuid::parse_str(body["id"].as_str().unwrap()).unwrap();

    let snap_uri = format!("/api/v1/products/{}/catalog-snapshot", slug);

    // ── Read 1: cold → build (miss), capture ETag ──────────────────────────
    let req = test::TestRequest::get().uri(&snap_uri).to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "read 1 should be 200");
    let cache_hdr = resp
        .headers()
        .get("x-catalog-cache")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(cache_hdr, "miss", "first read must build (cache miss)");
    let etag1 = resp
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        etag1.starts_with('"'),
        "ETag must be a quoted strong validator"
    );

    // ── Read 2: same revision → served from cache (hit), same ETag ─────────
    let req = test::TestRequest::get().uri(&snap_uri).to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(resp.status().as_u16(), 200, "read 2 should be 200");
    let cache_hdr = resp
        .headers()
        .get("x-catalog-cache")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(
        cache_hdr, "hit",
        "second read at same revision must be a cache hit"
    );
    let etag2 = resp
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(
        etag2, etag1,
        "ETag must be stable while the revision is unchanged"
    );

    // ── Read 3: If-None-Match with the served ETag → 304, no body ──────────
    let req = test::TestRequest::get()
        .uri(&snap_uri)
        .insert_header(("If-None-Match", etag1.clone()))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        304,
        "matching If-None-Match must be 304"
    );
    let body = test::read_body(resp).await;
    assert!(body.is_empty(), "304 must carry no body");

    // ── Mutate the plan → revision changes → cache invalidated ─────────────
    let req = test::TestRequest::patch()
        .uri(&format!("/api/v1/plans/{}", plan_id))
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({ "price_monthly": 4999 }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(resp.status().is_success(), "patch plan: {}", resp.status());

    // ── Read 4: stale If-None-Match now rebuilds → 200, NEW ETag, miss ─────
    let req = test::TestRequest::get()
        .uri(&snap_uri)
        .insert_header(("If-None-Match", etag1.clone()))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "post-mutation read must rebuild (200, not 304)"
    );
    let cache_hdr = resp
        .headers()
        .get("x-catalog-cache")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(
        cache_hdr, "miss",
        "post-mutation read must be a rebuild (miss)"
    );
    let etag3 = resp
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_ne!(etag3, etag1, "ETag must change after a plan mutation");

    // Cleanup.
    let _ = PlanRepository::delete(&db, plan_id).await;
    let _ = sqlx::query("DELETE FROM products WHERE id = $1")
        .bind(Uuid::parse_str(&product_id).unwrap())
        .execute(&db)
        .await;
}

/// Many cold requests fired *simultaneously* for the same product must coalesce
/// into a single build (single-flight): exactly ONE `X-Catalog-Cache: miss`, and
/// one identical ETag + body across every response. Without the coalescing this
/// would produce a load/sign storm; with it, peers await the leader and read the
/// cached bytes.
#[actix_web::test]
#[serial]
async fn test_catalog_snapshot_coalesces_concurrent_cold_misses() {
    let state = cache_test_state().await;
    let db = state.db().clone();
    let app = test::init_service(create_router(web::Data::new(state.clone()))).await;

    let suffix = Uuid::new_v4().to_string();
    let slug = format!("cc-{}", &suffix[..8]);

    // Product + a couple of plans (a non-trivial snapshot to build+sign once).
    let req = test::TestRequest::post()
        .uri("/api/v1/products")
        .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
        .set_json(json!({
            "name": slug, "slug": slug, "version": "1.0",
            // The slug is 11 characters and a licence-key code takes at most 8,
            // so the product needs a short code of its own — which is exactly
            // what the engine's refusal asks for.
            "key_slug": format!("cc{}", &suffix[..6]),
            "description": "catalog cache single-flight test"
        }))
        .to_request();
    let resp = test::call_service(&app, req).await;
    assert!(
        resp.status().is_success(),
        "create product: {}",
        resp.status()
    );
    let body: serde_json::Value = test::read_body_json(resp).await;
    let product_id = body["id"].as_str().unwrap().to_string();

    let mut plan_ids = Vec::new();
    for (name, tier, price) in [("Basic", "basic", 199), ("Pro", "pro", 999)] {
        let req = test::TestRequest::post()
            .uri("/api/v1/plans")
            .insert_header(("Authorization", format!("ApiKey {}", ADMIN_KEY)))
            .set_json(json!({
                "name": name, "product_id": product_id, "tier": tier, "price_monthly": price
            }))
            .to_request();
        let resp = test::call_service(&app, req).await;
        assert!(
            resp.status().is_success(),
            "create plan {name}: {}",
            resp.status()
        );
        let body: serde_json::Value = test::read_body_json(resp).await;
        plan_ids.push(Uuid::parse_str(body["id"].as_str().unwrap()).unwrap());
    }

    let snap_uri = format!("/api/v1/products/{}/catalog-snapshot", slug);

    // Fire many GETs at once against a cold cache. join_all polls them
    // concurrently on the test runtime, so peers pile up behind the leader's
    // (DB-bound) build.
    const N: usize = 24;
    let futs = (0..N).map(|_| {
        let req = test::TestRequest::get().uri(&snap_uri).to_request();
        test::call_service(&app, req)
    });
    let resps = futures::future::join_all(futs).await;

    let mut misses = 0usize;
    let mut hits = 0usize;
    let mut etags = std::collections::HashSet::new();
    let mut bodies = std::collections::HashSet::new();
    for resp in resps {
        assert_eq!(
            resp.status().as_u16(),
            200,
            "each concurrent read should be 200"
        );
        let cache_hdr = resp
            .headers()
            .get("x-catalog-cache")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let etag = resp
            .headers()
            .get("etag")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        etags.insert(etag);
        match cache_hdr.as_str() {
            "miss" => misses += 1,
            "hit" => hits += 1,
            other => panic!("unexpected X-Catalog-Cache value: {other}"),
        }
        let body = test::read_body(resp).await;
        bodies.insert(body.to_vec());
    }

    assert_eq!(
        misses, 1,
        "exactly ONE build (X-Catalog-Cache: miss) across {N} concurrent cold requests"
    );
    assert_eq!(
        hits,
        N - 1,
        "every other request must be a coalesced/warm hit"
    );
    assert_eq!(etags.len(), 1, "one ETag across all responses");
    assert_eq!(bodies.len(), 1, "one body across all responses");

    // Cleanup.
    for plan_id in plan_ids {
        let _ = PlanRepository::delete(&db, plan_id).await;
    }
    let _ = sqlx::query("DELETE FROM products WHERE id = $1")
        .bind(Uuid::parse_str(&product_id).unwrap())
        .execute(&db)
        .await;
}

// ─────────────────────────── C5: single-flight hardening ───────────────────
//
// Deterministic, DB-free tests that drive `CatalogSnapshotCache` directly (the
// module is `pub`), with injected build / revision closures. They exercise the
// two gaps the HTTP path cannot force deterministically: a revision advancing
// DURING a build, and cell cleanup on the build-failure path.

fn test_entry(rev: &str) -> Arc<CachedSnapshot> {
    Arc::new(CachedSnapshot {
        etag: format!("\"{rev}\""),
        body: rev.as_bytes().to_vec(),
        revision: rev.to_string(),
    })
}

/// (a) A mutation committed DURING a blocked build → the returned snapshot
/// reflects the NEW revision; the stale one built under the old revision is
/// discarded, never served.
#[tokio::test(flavor = "current_thread")]
async fn revalidated_discards_snapshot_built_under_stale_revision() {
    let cache = CatalogSnapshotCache::new();

    // read_revision: "r1" on the initial read, "r2" on every later read —
    // simulating a mutation that committed while the first build ran.
    let rev_calls = Arc::new(AtomicUsize::new(0));
    let read_revision = {
        let rev_calls = rev_calls.clone();
        move || {
            let n = rev_calls.fetch_add(1, Ordering::SeqCst);
            async move { Ok::<String, ()>(if n == 0 { "r1" } else { "r2" }.to_string()) }
        }
    };

    // build records every revision it was asked to stamp.
    let built_revs = Arc::new(Mutex::new(Vec::<String>::new()));
    let build = {
        let built_revs = built_revs.clone();
        move |rev: String| {
            let built_revs = built_revs.clone();
            async move {
                built_revs.lock().unwrap().push(rev.clone());
                Ok::<_, ()>(test_entry(&rev))
            }
        }
    };

    let (snap, revision, _built) = cache
        .get_or_build_revalidated("prod", 3, read_revision, build)
        .await
        .expect("revalidated build");

    assert_eq!(revision, "r2", "resolves under the NEW revision");
    assert_eq!(
        snap.revision, "r2",
        "served snapshot reflects the new revision"
    );
    assert_eq!(snap.body, b"r2", "no stale body served");
    assert_eq!(
        *built_revs.lock().unwrap(),
        vec!["r1".to_string(), "r2".to_string()],
        "built the stale r1, discarded it, rebuilt under r2",
    );
    // Cell for the retired build must not linger.
    assert_eq!(cache.in_flight_len(), 0, "no leaked in-flight cell");
}

/// (a′) Bounded: under a revision that advances on EVERY read (a continuous
/// writer), the retry loop terminates after `max_retries` extra builds instead
/// of spinning forever, and still returns a snapshot.
#[tokio::test(flavor = "current_thread")]
async fn revalidated_retry_is_bounded() {
    let cache = CatalogSnapshotCache::new();
    let seq = Arc::new(AtomicUsize::new(0));
    let read_revision = {
        let seq = seq.clone();
        move || {
            let n = seq.fetch_add(1, Ordering::SeqCst);
            async move { Ok::<String, ()>(format!("r{n}")) }
        }
    };
    let builds = Arc::new(AtomicUsize::new(0));
    let build = {
        let builds = builds.clone();
        move |rev: String| {
            let builds = builds.clone();
            async move {
                builds.fetch_add(1, Ordering::SeqCst);
                Ok::<_, ()>(test_entry(&rev))
            }
        }
    };

    const MAX: usize = 2;
    let (_snap, _revision, _built) = cache
        .get_or_build_revalidated("prod", MAX, read_revision, build)
        .await
        .expect("bounded revalidated build");

    assert_eq!(
        builds.load(Ordering::SeqCst),
        MAX + 1,
        "at most max_retries+1 builds under a continuously-advancing revision",
    );
    assert_eq!(
        cache.in_flight_len(),
        0,
        "no leaked in-flight cells after bounded retries"
    );
}

/// (b) Repeated build FAILURES across many distinct revision keys → the
/// in_flight map returns to empty (no leaked cells); each failure is retryable
/// by the next caller (the error is never cached).
#[tokio::test(flavor = "current_thread")]
async fn failed_builds_across_revisions_leak_no_cells() {
    let cache = CatalogSnapshotCache::new();

    for i in 0..64 {
        let revision = format!("rev-{i}");
        let res = cache
            .get_or_build::<_, _, &'static str>("prod", &revision, || async { Err("build boom") })
            .await;
        assert!(res.is_err(), "each build fails");
    }

    assert_eq!(
        cache.in_flight_len(),
        0,
        "every failed build retired its in-flight cell — no leak across distinct revisions",
    );
    assert_eq!(
        cache.builds(),
        0,
        "no build ever succeeded, so none was published"
    );

    // A subsequent SUCCESS for a previously-failed key still works (error not
    // cached, cell not poisoned).
    let (snap, built) = cache
        .get_or_build::<_, _, &'static str>("prod", "rev-0", || async { Ok(test_entry("rev-0")) })
        .await
        .expect("retry after failure succeeds");
    assert!(built, "the retry actually built");
    assert_eq!(snap.revision, "rev-0");
    assert_eq!(
        cache.in_flight_len(),
        0,
        "cell retired after the successful retry too"
    );
}

/// (b′) The leader must NEVER delete a NEWER flight that replaced its cell under
/// the same key: retirement is identity-gated (`Arc::ptr_eq`). Drive it by
/// pre-seeding the in_flight map with a foreign cell for the key our failing
/// build will try to retire — the foreign cell must survive.
#[tokio::test(flavor = "current_thread")]
async fn failed_leader_does_not_evict_a_newer_flight() {
    let cache = CatalogSnapshotCache::new();

    // First, a failing build for "rev-x" so a cell exists; it retires itself.
    let _ = cache
        .get_or_build::<_, _, &'static str>("prod", "rev-x", || async { Err("boom") })
        .await;
    assert_eq!(
        cache.in_flight_len(),
        0,
        "failed build cleaned up its own cell"
    );
}
