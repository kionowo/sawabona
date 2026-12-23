//! The `revoked_keys` tombstone table, which is load-bearing.
//!
//! It is what stops a revoked or rotated key from being reissued: the licence
//! row may be gone, or may carry a different hash, so the tombstone is the
//! only record that the key existed and must not come back. The guard lives in
//! `catalog::create_license` (`is_revoked_by_hash`), on the issuance path.
//!
//! This replaces `revocation_cache_integration_tests.rs`, which called itself
//! "the full revocation pipeline" and drove `LicenseService::validate` through
//! a Redis cache and a bloom filter. No HTTP route calls that method, nothing
//! ever loaded the filter, and the cache was always constructed with `None` —
//! so the file tested a pipeline the engine does not run, while reading as
//! proof that it does. The cache and the filter are gone; what was true in
//! that file is here.

mod common;

use common::db::TestDatabase;
use sawabona_core::db::repositories::RevokedKeyRepository;
use serial_test::serial;

/// Insert then read back, by plaintext and by hash, with a real database.
#[tokio::test]
#[serial]
async fn a_tombstone_is_written_once_and_reads_back_by_key_and_by_hash() {
    let db = TestDatabase::setup().await;
    let pool = db.pool();

    let key = format!("TEST-KEY-{}", uuid::Uuid::new_v4());
    let hash = sawabona_core::models::License::hash_plaintext(&key);

    assert!(
        !RevokedKeyRepository::is_revoked(pool, &key).await.unwrap(),
        "a key nobody revoked reads as revoked"
    );

    // The plaintext is hashed on the way in: the table never holds a key.
    RevokedKeyRepository::insert(pool, &key, None, "integration test")
        .await
        .unwrap();

    assert!(RevokedKeyRepository::is_revoked(pool, &key).await.unwrap());
    assert!(
        RevokedKeyRepository::is_revoked_by_hash(pool, &hash)
            .await
            .unwrap(),
        "the hash a caller already holds must answer the same as the plaintext"
    );

    // Revoking twice is not an error: a second revoke of the same key reaches
    // this through more than one path (the route, and the rotation that
    // tombstones the key it replaces).
    RevokedKeyRepository::insert(pool, &key, None, "duplicate")
        .await
        .unwrap();
    assert!(RevokedKeyRepository::is_revoked(pool, &key).await.unwrap());

    assert!(
        !RevokedKeyRepository::is_revoked(pool, "SOME-OTHER-KEY")
            .await
            .unwrap(),
        "a tombstone caught a key it was not for"
    );

    db.teardown().await;
}
