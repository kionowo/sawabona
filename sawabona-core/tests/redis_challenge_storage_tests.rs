//! Redis challenge storage integration tests.
//!
//! These tests run only when `SAWABONA_TEST_REDIS_URL` is set in the
//! environment (e.g. `redis://localhost:6379`). They validate that the
//! Redis-backed `ChallengeRepository` plumbing is sound — what the API
//! server uses whenever `SAWABONA_REDIS__URL` (`Config.redis`) is set.
//!
//! Run locally with:
//! ```bash
//! SAWABONA_TEST_REDIS_URL=redis://localhost:6379 \
//!     cargo test -p sawabona-core --test redis_challenge_storage_tests
//! ```

use sawabona_core::challenge::{Challenge, ChallengeRepository, RedisChallengeStorage};
use std::time::{SystemTime, UNIX_EPOCH};

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn make_challenge(id: &str, ttl_secs: u64) -> Challenge {
    let now = now_secs();
    Challenge {
        id: id.to_string(),
        seed: 42,
        operations: vec![],
        created_at: now,
        expires_at: now + ttl_secs,
        bound_license_key: Some("LIC-TEST-12345".to_string()),
        bound_product_slug: Some("test-product".to_string()),
        bound_device_hash: Some("dev-abc".to_string()),
        require_gpv: false,
        proof_version: 1,
    }
}

/// Returns the test Redis URL, or `None` if the env var is not set.
/// When unset, the test should early-return (skipped) so default
/// `cargo test` does not require Redis to pass.
fn redis_url() -> Option<String> {
    std::env::var("SAWABONA_TEST_REDIS_URL").ok()
}

async fn fresh_storage(prefix: &str) -> Option<RedisChallengeStorage> {
    let url = redis_url()?;
    let storage = RedisChallengeStorage::new(&url, prefix)
        .await
        .expect("failed to connect to test Redis");
    storage.clear().await.expect("failed to clear test prefix");
    Some(storage)
}

#[tokio::test]
async fn store_and_get_round_trip() {
    let Some(storage) = fresh_storage("sawabona:test:store_get").await else {
        eprintln!("SAWABONA_TEST_REDIS_URL not set — skipping");
        return;
    };

    let challenge = make_challenge("chal_redis_1", 60);
    storage.store(challenge.clone()).await.unwrap();

    let retrieved = storage.get("chal_redis_1").await.unwrap();
    assert!(
        retrieved.is_some(),
        "stored challenge should be retrievable"
    );
    let got = retrieved.unwrap();
    assert_eq!(got.id, challenge.id);
    assert_eq!(got.seed, 42);
    assert_eq!(got.bound_license_key.as_deref(), Some("LIC-TEST-12345"));
    assert_eq!(got.bound_device_hash.as_deref(), Some("dev-abc"));
}

#[tokio::test]
async fn get_missing_returns_none() {
    let Some(storage) = fresh_storage("sawabona:test:missing").await else {
        return;
    };
    let result = storage.get("does-not-exist").await.unwrap();
    assert!(result.is_none());
}

#[tokio::test]
async fn remove_makes_subsequent_get_return_none() {
    let Some(storage) = fresh_storage("sawabona:test:remove").await else {
        return;
    };

    let challenge = make_challenge("chal_redis_remove", 60);
    storage.store(challenge).await.unwrap();
    assert!(storage.validate("chal_redis_remove").await.unwrap());

    storage.remove("chal_redis_remove").await.unwrap();
    assert!(storage.get("chal_redis_remove").await.unwrap().is_none());
    assert!(!storage.validate("chal_redis_remove").await.unwrap());
}

#[tokio::test]
async fn ttl_expires_via_redis_native_expiry() {
    let Some(storage) = fresh_storage("sawabona:test:ttl").await else {
        return;
    };

    // 1-second TTL — Redis SETEX should drop it shortly after.
    let challenge = make_challenge("chal_redis_ttl", 1);
    storage.store(challenge).await.unwrap();

    // Sanity check: present immediately after store
    assert!(storage.get("chal_redis_ttl").await.unwrap().is_some());

    // Wait past TTL + grace
    tokio::time::sleep(std::time::Duration::from_secs(2)).await;

    let after = storage.get("chal_redis_ttl").await.unwrap();
    assert!(after.is_none(), "Redis should have expired the key");
}

#[tokio::test]
async fn count_and_clear_isolated_by_prefix() {
    let Some(storage) = fresh_storage("sawabona:test:count").await else {
        return;
    };

    for i in 0..3 {
        let c = make_challenge(&format!("chal_redis_c{}", i), 60);
        storage.store(c).await.unwrap();
    }

    let count = storage.count().await.unwrap();
    assert_eq!(count, 3);

    storage.clear().await.unwrap();
    assert_eq!(storage.count().await.unwrap(), 0);
}

#[tokio::test]
async fn does_not_leak_across_prefixes() {
    let Some(a) = fresh_storage("sawabona:test:iso_a").await else {
        return;
    };
    let Some(b) = fresh_storage("sawabona:test:iso_b").await else {
        return;
    };

    a.store(make_challenge("shared_id", 60)).await.unwrap();
    // Same id, different prefix → must be a distinct key in Redis.
    assert!(b.get("shared_id").await.unwrap().is_none());
    assert!(a.get("shared_id").await.unwrap().is_some());

    a.clear().await.unwrap();
    b.clear().await.unwrap();
}
