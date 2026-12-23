//! Several copies of the engine behave as one when they share a Redis.
//!
//! Two things lived in process memory and made a second copy wrong rather than
//! merely redundant: the rate limit (N copies allowed N times the configured
//! rate) and the proof challenges (a challenge issued by one copy was unknown to
//! the next). With `SAWABONA_REDIS__URL` set both are kept in Redis; without it
//! nothing changes.
//!
//! Each "copy" here is built separately, as two processes would be: two
//! limiters from the same configuration, two `init()`s against the same
//! database and Redis.
//!
//! Needs a Redis: runs when `SAWABONA_TEST_REDIS_URL` is set (CI sets it), and
//! is skipped otherwise, like `redis_challenge_storage_tests`.

mod common;

use actix_web::{test, web, App, HttpResponse};
use sawabona_api::middleware::RateLimitMiddleware;
use sawabona_core::config::{Config, RateLimitConfig, RedisConfig};
use std::net::SocketAddr;

fn redis_url() -> Option<String> {
    std::env::var("SAWABONA_TEST_REDIS_URL").ok()
}

fn shared(url: &str) -> RedisConfig {
    // A fresh prefix per test: the counters of one never meet another's.
    RedisConfig {
        url: url.to_string(),
        key_prefix: format!("sawabona-test-{}", uuid::Uuid::new_v4().simple()),
    }
}

/// One request per second, a burst of two.
fn limit(redis: Option<&RedisConfig>) -> RateLimitMiddleware {
    let config = RateLimitConfig {
        enabled: true,
        requests_per_second: 1,
        burst_size: 2,
        max_tracked_keys: 1_000,
    };
    RateLimitMiddleware::from_config(&config, &[]).with_shared(redis)
}

async fn status_of<S, B>(app: &S, client: &str) -> u16
where
    S: actix_web::dev::Service<
        actix_http::Request,
        Response = actix_web::dev::ServiceResponse<B>,
        Error = actix_web::Error,
    >,
{
    let peer: SocketAddr = format!("{client}:40000").parse().unwrap();
    let req = test::TestRequest::get()
        .uri("/x")
        .peer_addr(peer)
        .to_request();
    match test::try_call_service(app, req).await {
        Ok(response) => response.status().as_u16(),
        Err(error) => error.as_response_error().status_code().as_u16(),
    }
}

macro_rules! copy_of_the_engine {
    ($limit:expr) => {
        test::init_service(App::new().wrap($limit).route(
            "/x",
            web::get().to(|| async { HttpResponse::Ok().finish() }),
        ))
        .await
    };
}

#[actix_web::test]
async fn two_copies_count_one_budget_per_client() {
    let Some(url) = redis_url() else {
        eprintln!("SAWABONA_TEST_REDIS_URL not set — skipping");
        return;
    };
    let redis = shared(&url);
    let a = copy_of_the_engine!(limit(Some(&redis)));
    let b = copy_of_the_engine!(limit(Some(&redis)));

    assert_eq!(status_of(&a, "203.0.113.7").await, 200);
    assert_eq!(status_of(&a, "203.0.113.7").await, 200, "within the burst");
    assert_eq!(
        status_of(&b, "203.0.113.7").await,
        429,
        "the burst was spent on the other copy; this one must know"
    );
    assert_eq!(
        status_of(&b, "198.51.100.9").await,
        200,
        "another client has a budget of its own"
    );
}

#[actix_web::test]
async fn without_redis_each_copy_counts_alone() {
    // What one copy has always done, unchanged — and why a second copy needs
    // the shared Redis: on its own it hands out a second budget.
    let a = copy_of_the_engine!(limit(None));
    let b = copy_of_the_engine!(limit(None));
    assert_eq!(status_of(&a, "203.0.113.7").await, 200);
    assert_eq!(status_of(&a, "203.0.113.7").await, 200);
    assert_eq!(
        status_of(&a, "203.0.113.7").await,
        429,
        "one copy still limits"
    );
    assert_eq!(status_of(&b, "203.0.113.7").await, 200);
}

#[actix_web::test]
async fn an_unreachable_redis_leaves_each_copy_limiting_on_its_own() {
    // Nothing listens on port 1. The copy must neither fail the request nor
    // stop limiting: it falls back to its own budget, quickly.
    let redis = shared("redis://127.0.0.1:1");
    let a = copy_of_the_engine!(limit(Some(&redis)));
    let started = std::time::Instant::now();
    let statuses = [
        status_of(&a, "203.0.113.7").await,
        status_of(&a, "203.0.113.7").await,
        status_of(&a, "203.0.113.7").await,
    ];
    assert_eq!(statuses, [200, 200, 429], "limited locally, never a 5xx");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "three requests took {:?}: a dead Redis must not stall every request",
        started.elapsed()
    );
}

#[actix_web::test]
async fn a_redis_that_does_not_answer_costs_one_wait_not_one_per_request() {
    // 192.0.2.1 is reserved for documentation: nothing answers there, so a
    // connection attempt waits out its timeout instead of being refused — as
    // when a Redis container is stopped. Measured on 2026-11-07 before the
    // fix: every request waited, thirty took 30.5 s.
    let redis = shared("redis://192.0.2.1:6379");
    let a = copy_of_the_engine!(limit(Some(&redis)));
    let started = std::time::Instant::now();
    let mut statuses = Vec::new();
    for _ in 0..10 {
        statuses.push(status_of(&a, "203.0.113.7").await);
    }
    assert_eq!(
        &statuses[..3],
        [200, 200, 429],
        "limited locally, never a 5xx"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_millis(2500),
        "ten requests took {:?}: only the first may wait for a silent Redis",
        started.elapsed()
    );
}

/// The engine as `main` builds it, with or without the shared Redis.
async fn engine(redis: Option<RedisConfig>) -> sawabona_api::state::AppState {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    config.redis = redis;
    sawabona_api::init(config).await.expect("the engine starts")
}

#[actix_web::test]
#[serial_test::serial]
async fn a_challenge_issued_by_one_copy_is_known_to_the_other() {
    let Some(url) = redis_url() else {
        eprintln!("SAWABONA_TEST_REDIS_URL not set — skipping");
        return;
    };
    let redis = shared(&url);
    let a = engine(Some(redis.clone())).await;
    let b = engine(Some(redis)).await;

    let challenge = a.challenge_engine.generate_challenge().expect("challenge");
    let id = challenge.id.clone();
    a.challenge_storage
        .store(challenge)
        .await
        .expect("stored by copy A");
    assert!(
        b.challenge_storage
            .get(&id)
            .await
            .expect("read by copy B")
            .is_some(),
        "a client sent to copy B with copy A's challenge must be able to answer it"
    );
}

#[actix_web::test]
#[serial_test::serial]
async fn without_redis_a_challenge_stays_in_the_copy_that_issued_it() {
    let a = engine(None).await;
    let b = engine(None).await;
    let challenge = a.challenge_engine.generate_challenge().expect("challenge");
    let id = challenge.id.clone();
    a.challenge_storage.store(challenge).await.expect("stored");
    assert!(a.challenge_storage.get(&id).await.unwrap().is_some());
    assert!(
        b.challenge_storage.get(&id).await.unwrap().is_none(),
        "one copy, in memory — which is exactly why several copies need Redis"
    );
}
