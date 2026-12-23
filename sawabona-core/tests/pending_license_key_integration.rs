//! Integration tests for the pending-license-key delivery path.
//!
//! Drives `PendingLicenseKeyRepository` directly against a real
//! Postgres test DB, asserting:
//!   - the encrypted plaintext round-trips through insert + surface
//!   - surface() can only succeed once (FU2-style "exactly once")
//!   - expired rows return None
//!   - AAD binding to license_id rejects ciphertext-id mismatch
//!
//! These cover the storage layer; the HTTP route on top is exercised
//! in sawabona-api's integration suite.

mod common;

use chrono::Duration;
use common::db::TestDatabase;
use common::fixtures::*;
use sawabona_core::crypto::Keyring;
use sawabona_core::db::repositories::PendingLicenseKeyRepository;
use serial_test::serial;

/// Deterministic 32-byte master key for tests. Production uses
/// `SAWABONA_ENCRYPTION_KEY` (base64 → 32 bytes); tests build it
/// inline so the suite doesn't depend on env state.
fn test_master_key() -> Keyring {
    Keyring::from_keys(1, &[(1, raw_key(13))]).unwrap()
}

fn raw_key(seed: u8) -> [u8; 32] {
    let mut k = [0u8; 32];
    for (i, b) in k.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(seed);
    }
    k
}

#[tokio::test]
#[serial]
async fn pending_key_insert_then_surface_once() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("insert product");
    let license = insert_test_license_active(&pool, product.id)
        .await
        .expect("insert license");

    let key = test_master_key();
    let plaintext = format!("PLAINTEXT-{}", uuid::Uuid::new_v4());

    PendingLicenseKeyRepository::insert(&pool, license.id, &plaintext, Duration::days(1), &key)
        .await
        .expect("insert");

    // First retrieval surfaces the plaintext.
    let first = PendingLicenseKeyRepository::surface(&pool, license.id, &key)
        .await
        .expect("surface first");
    assert_eq!(first.as_deref(), Some(plaintext.as_str()));

    // Second retrieval must 404 — surfaced_at is set, the WHERE filter
    // excludes the row.
    let second = PendingLicenseKeyRepository::surface(&pool, license.id, &key)
        .await
        .expect("surface second");
    assert!(second.is_none(), "second surface must be empty");

    // Row still exists for audit.
    let peek = PendingLicenseKeyRepository::peek(&pool, license.id)
        .await
        .expect("peek")
        .expect("row should still exist for audit");
    assert!(peek.1.is_some(), "surfaced_at must be stamped");

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn pending_key_unknown_license_yields_none() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let key = test_master_key();

    // Ask for a license that has no pending row at all.
    let bogus = uuid::Uuid::new_v4();
    let res = PendingLicenseKeyRepository::surface(&pool, bogus, &key)
        .await
        .expect("surface");
    assert!(res.is_none());

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn pending_key_expired_yields_none() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("insert product");
    let license = insert_test_license_active(&pool, product.id)
        .await
        .expect("insert license");

    let key = test_master_key();
    let plaintext = "expired-plaintext".to_string();

    // Insert with positive TTL, then nudge expires_at into the past.
    // This is more honest than a negative TTL because the repo's own
    // arithmetic stays sound — we're modelling "wall-clock advanced
    // past expiry" without time-travel.
    PendingLicenseKeyRepository::insert(&pool, license.id, &plaintext, Duration::days(1), &key)
        .await
        .expect("insert");
    sqlx::query("UPDATE pending_license_keys SET expires_at = NOW() - INTERVAL '1 hour' WHERE license_id = $1")
        .bind(license.id)
        .execute(&pool)
        .await
        .expect("force-expire");

    let res = PendingLicenseKeyRepository::surface(&pool, license.id, &key)
        .await
        .expect("surface");
    assert!(res.is_none(), "expired row must not surface");

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn pending_key_aad_binds_ciphertext_to_license_id() {
    // A ciphertext encrypted under license A's AAD must NOT decrypt
    // when retrieved with license B's id — even by an attacker who
    // somehow swaps the row's `license_id` field.
    use chrono::Utc;
    use sawabona_core::models::License;

    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let product = insert_test_product(&pool).await.expect("insert product");
    let license_a = insert_test_license_active(&pool, product.id)
        .await
        .expect("insert license a");

    // license_b shares license_a's plan (the high-level fixture
    // creates a fresh tier="starter" plan per call, which the
    // (product_id, tier) UNIQUE index would reject — multiple
    // licenses against one plan is the realistic shape anyway).
    let license_b_id = uuid::Uuid::new_v4();
    let plaintext_b = format!("PLAINTEXT-B-{}", license_b_id);
    let key_hash_b = License::hash_plaintext(&plaintext_b);
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO licenses (id, tenant_id, key_hash, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at) \
         VALUES ($1, 'deftnt', $2, $3, $4, 'active', $5, $6, 5, 0, $5, $5)"
    )
    .bind(license_b_id)
    .bind(&key_hash_b)
    .bind(product.id)
    .bind(license_a.plan_id)
    .bind(now)
    .bind(now + Duration::days(365))
    .execute(&pool)
    .await
    .expect("seed license b sharing plan");
    let license_b_id_value = license_b_id;
    struct LicenseB {
        id: uuid::Uuid,
    }
    let license_b = LicenseB {
        id: license_b_id_value,
    };

    let key = test_master_key();

    // Stash plaintext for A.
    PendingLicenseKeyRepository::insert(
        &pool,
        license_a.id,
        "secret-for-A",
        Duration::days(1),
        &key,
    )
    .await
    .expect("insert");

    // Maliciously rewrite the row to point at B (drops the FK guard
    // by routing around the repository — only possible from raw SQL).
    sqlx::query("UPDATE pending_license_keys SET license_id = $1 WHERE license_id = $2")
        .bind(license_b.id)
        .bind(license_a.id)
        .execute(&pool)
        .await
        .expect("re-bind row");

    // surface() now looks up by B and decrypts with AAD=B; AES-GCM
    // tag check fails → repo returns the InternalError. We only
    // assert that the call doesn't surface the plaintext under B.
    let res = PendingLicenseKeyRepository::surface(&pool, license_b.id, &key).await;
    assert!(
        res.is_err(),
        "AAD mismatch must NOT silently surface plaintext"
    );

    db.teardown().await;
}

// ---------------------------------------------------------------------------
// Rotation. A pending key is stored for up to seven days, so a key rotation
// in between is ordinary: the key written before must still surface after.
// ---------------------------------------------------------------------------

async fn pending_license(pool: &sqlx::PgPool) -> uuid::Uuid {
    let product = insert_test_product(pool).await.expect("insert product");
    insert_test_license_active(pool, product.id)
        .await
        .expect("insert license")
        .id
}

#[tokio::test]
#[serial]
async fn a_rotated_keyring_surfaces_keys_written_before_and_after() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (k1, k2) = (raw_key(13), raw_key(29));
    let before = Keyring::from_keys(1, &[(1, k1)]).unwrap();
    let after = Keyring::from_keys(2, &[(1, k1), (2, k2)]).unwrap();
    let (old, new) = (pending_license(&pool).await, pending_license(&pool).await);

    PendingLicenseKeyRepository::insert(&pool, old, "written-under-v1", Duration::days(1), &before)
        .await
        .expect("insert old");
    PendingLicenseKeyRepository::insert(&pool, new, "written-under-v2", Duration::days(1), &after)
        .await
        .expect("insert new");

    let got_old = PendingLicenseKeyRepository::surface(&pool, old, &after)
        .await
        .expect("old");
    let got_new = PendingLicenseKeyRepository::surface(&pool, new, &after)
        .await
        .expect("new");
    assert_eq!(got_old.as_deref(), Some("written-under-v1"));
    assert_eq!(got_new.as_deref(), Some("written-under-v2"));

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn a_key_written_by_the_old_raw_path_after_a_rotation_still_surfaces() {
    // The raw `encrypt` stamped version 1 whatever key it used. A row written
    // with the current key v2 before this fix says 1.
    use base64::{engine::general_purpose::STANDARD, Engine};
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (k1, k2) = (raw_key(13), raw_key(29));
    let license = pending_license(&pool).await;
    let cipher =
        sawabona_core::crypto::encryption::encrypt(&k2, b"mislabelled", Some(license.as_bytes()))
            .unwrap();
    assert_eq!(cipher.key_version, 1);
    sqlx::query(
        "INSERT INTO pending_license_keys (license_id, plaintext_encrypted, expires_at, created_at) \
         VALUES ($1, $2, NOW() + INTERVAL '1 day', NOW())",
    )
    .bind(license)
    .bind(STANDARD.encode(serde_json::to_vec(&cipher).unwrap()))
    .execute(&pool)
    .await
    .expect("seed raw row");

    let keyring = Keyring::from_keys(2, &[(1, k1), (2, k2)]).unwrap();
    let got = PendingLicenseKeyRepository::surface(&pool, license, &keyring)
        .await
        .expect("surface");

    assert_eq!(got.as_deref(), Some("mislabelled"));
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn an_undecryptable_key_stays_claimable_until_the_keyring_is_repaired() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (k1, k2) = (raw_key(13), raw_key(29));
    let license = pending_license(&pool).await;
    let before = Keyring::from_keys(1, &[(1, k1)]).unwrap();
    PendingLicenseKeyRepository::insert(
        &pool,
        license,
        "the-customers-key",
        Duration::days(1),
        &before,
    )
    .await
    .expect("insert");

    // Rotated, and the old key left out of SAWABONA_ENCRYPTION_KEYS.
    let broken = Keyring::from_keys(2, &[(2, k2)]).unwrap();
    let failed = PendingLicenseKeyRepository::surface(&pool, license, &broken).await;
    assert!(failed.is_err(), "the key cannot be opened");
    let (_, surfaced_at) = PendingLicenseKeyRepository::peek(&pool, license)
        .await
        .expect("peek")
        .expect("row");
    assert!(
        surfaced_at.is_none(),
        "a failed attempt must not consume the key"
    );

    // The operator adds the old key back.
    let repaired = Keyring::from_keys(2, &[(1, k1), (2, k2)]).unwrap();
    let got = PendingLicenseKeyRepository::surface(&pool, license, &repaired)
        .await
        .expect("surface");
    assert_eq!(got.as_deref(), Some("the-customers-key"));
    let again = PendingLicenseKeyRepository::surface(&pool, license, &repaired)
        .await
        .expect("again");
    assert!(again.is_none(), "and still exactly once");

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn two_concurrent_retrievals_surface_the_key_once() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let keyring = test_master_key();
    let license = pending_license(&pool).await;
    PendingLicenseKeyRepository::insert(&pool, license, "once", Duration::days(1), &keyring)
        .await
        .expect("insert");

    let (a, b) = tokio::join!(
        PendingLicenseKeyRepository::surface(&pool, license, &keyring),
        PendingLicenseKeyRepository::surface(&pool, license, &keyring)
    );

    let delivered = [a.expect("a"), b.expect("b")].into_iter().flatten().count();
    assert_eq!(delivered, 1);
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn a_key_written_under_an_intermediate_key_surfaces_after_a_second_rotation() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let (k1, k2, k3) = (raw_key(13), raw_key(29), raw_key(47));
    let license = pending_license(&pool).await;
    // The raw path while key 2 was current: key 2, labelled version 1.
    let cipher = sawabona_core::crypto::encryption::encrypt(
        &k2,
        b"written-under-key-2",
        Some(license.as_bytes()),
    )
    .unwrap();
    assert_eq!(cipher.key_version, 1);
    sqlx::query(
        "INSERT INTO pending_license_keys (license_id, plaintext_encrypted, expires_at, created_at) \
         VALUES ($1, $2, NOW() + INTERVAL '1 day', NOW())",
    )
    .bind(license)
    .bind(STANDARD.encode(serde_json::to_vec(&cipher).unwrap()))
    .execute(&pool)
    .await
    .expect("seed raw row");

    let keyring = Keyring::from_keys(3, &[(1, k1), (2, k2), (3, k3)]).unwrap();
    let got = PendingLicenseKeyRepository::surface(&pool, license, &keyring)
        .await
        .expect("surface");

    assert_eq!(got.as_deref(), Some("written-under-key-2"));
    db.teardown().await;
}
