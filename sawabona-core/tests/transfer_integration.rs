//! Integration tests for `LicenseService::transfer`.
//!
//! Drives the service-level transfer entry point against a real
//! Postgres test DB, asserting:
//!   - source license flips to Revoked + tombstone is recorded,
//!   - destination license is created under the new tenant with
//!     fresh activations and matching product/plan,
//!   - the source plaintext can no longer validate (post-FU2 the
//!     hash is in `revoked_keys`),
//!   - bad-state guards (non-Active source, identical tenants).

mod common;

use common::db::TestDatabase;
use common::fixtures::*;
use sawabona_core::db::repositories::LicenseRepository;
use sawabona_core::models::LicenseStatus;
use sawabona_core::services::license::LicenseService;
use serial_test::serial;

const NEW_TENANT: &str = "destination-tenant";

fn key_config() -> sawabona_core::key_generation::LicenseKeyConfig {
    sawabona_core::config::Config::default().license
}

#[tokio::test]
#[serial]
async fn test_transfer_happy_path() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let product = insert_test_product(&pool).await.expect("insert product");
    let source = insert_test_license_active(&pool, product.id)
        .await
        .expect("insert source license");

    // Bump activations on the source so we can prove they reset.
    sqlx::query("UPDATE licenses SET current_activations = 2 WHERE id = $1")
        .bind(source.id)
        .execute(&pool)
        .await
        .expect("bump activations");

    let service = LicenseService::new(pool.clone());
    let outcome = service
        .transfer(source.id, NEW_TENANT, "test transfer", &key_config())
        .await
        .expect("transfer should succeed");
    let new_plaintext = outcome.new_plaintext_key.clone();

    // ── Source side
    let refreshed_source = LicenseRepository::get_by_id(&pool, source.id)
        .await
        .expect("re-fetch source")
        .expect("source still exists");
    assert_eq!(refreshed_source.status, LicenseStatus::Revoked);
    let tombstoned: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM revoked_keys WHERE key_hash = $1")
            .bind(&source.key_hash)
            .fetch_one(&pool)
            .await
            .expect("count tombstones");
    assert_eq!(
        tombstoned.0, 1,
        "source key_hash must be tombstoned exactly once"
    );

    // ── Destination side
    let new_license = outcome.new_license;
    assert_eq!(new_license.tenant_id, NEW_TENANT);
    assert_eq!(new_license.product_id, source.product_id);
    assert_eq!(new_license.plan_id, source.plan_id);
    assert_eq!(new_license.max_activations, source.max_activations);
    assert_eq!(new_license.current_activations, 0, "activations must reset");
    assert_ne!(new_license.id, source.id);
    assert_ne!(new_license.key_hash, source.key_hash);

    // The source plaintext must no longer validate.
    let result = service.validate(&source.key).await;
    assert!(!result.is_valid, "source plaintext must stop validating");

    // The new plaintext must validate.
    let result = service.validate(&new_plaintext).await;
    assert!(result.is_valid, "new plaintext must validate");
    assert_eq!(result.license_id, Some(new_license.id));

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_transfer_rejects_non_active_source() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let product = insert_test_product(&pool).await.expect("insert product");
    let source = insert_test_license_revoked(&pool, product.id)
        .await
        .expect("insert revoked license");

    let err = LicenseService::new(pool.clone())
        .transfer(source.id, NEW_TENANT, "should fail", &key_config())
        .await
        .expect_err("revoked source must reject");
    assert!(
        format!("{err}").contains("Cannot transfer license in status"),
        "unexpected error: {err}"
    );

    // No tombstone should have been written; source row unchanged.
    let still_revoked: (String,) = sqlx::query_as("SELECT status FROM licenses WHERE id = $1")
        .bind(source.id)
        .fetch_one(&pool)
        .await
        .expect("re-fetch source");
    assert_eq!(still_revoked.0, "revoked");

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_transfer_rejects_same_tenant() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let product = insert_test_product(&pool).await.expect("insert product");
    let source = insert_test_license_active(&pool, product.id)
        .await
        .expect("insert source license");

    let err = LicenseService::new(pool.clone())
        .transfer(source.id, &source.tenant_id, "noop", &key_config())
        .await
        .expect_err("identical tenant must reject");
    assert!(
        format!("{err}").contains("identical"),
        "unexpected error: {err}"
    );

    // Source must remain Active and untombstoned.
    let refreshed = LicenseRepository::get_by_id(&pool, source.id)
        .await
        .expect("re-fetch source")
        .expect("still exists");
    assert_eq!(refreshed.status, LicenseStatus::Active);
    let tombstoned: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM revoked_keys WHERE key_hash = $1")
            .bind(&source.key_hash)
            .fetch_one(&pool)
            .await
            .expect("count tombstones");
    assert_eq!(tombstoned.0, 0);

    db.teardown().await;
}

// ---------------------------------------------------------------------------
// What a transfer carries over: an expiry, exactly; an environment, the
// source's. And what it refuses: a licence past its expiry, whatever its
// status column says.
// ---------------------------------------------------------------------------

async fn active_source(pool: &sqlx::PgPool) -> uuid::Uuid {
    let product = insert_test_product(pool).await.expect("insert product");
    insert_test_license_active(pool, product.id)
        .await
        .expect("insert source license")
        .license
        .id
}

async fn set(pool: &sqlx::PgPool, id: uuid::Uuid, assignment: &str) {
    sqlx::query(&format!("UPDATE licenses SET {assignment} WHERE id = $1"))
        .bind(id)
        .execute(pool)
        .await
        .expect("update source");
}

async fn stored(pool: &sqlx::PgPool, id: uuid::Uuid) -> sawabona_core::models::License {
    LicenseRepository::get_by_id(pool, id)
        .await
        .expect("fetch")
        .expect("exists")
}

#[tokio::test]
#[serial]
async fn test_transfer_refuses_an_expired_licence_whose_status_still_says_active() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let source = active_source(&pool).await;
    set(&pool, source, "expires_at = NOW() - INTERVAL '2 days'").await;

    let err = LicenseService::new(pool.clone())
        .transfer(source, NEW_TENANT, "revive", &key_config())
        .await
        .expect_err("an expired licence must not be transferred");

    assert!(
        matches!(err, sawabona_core::Error::Conflict(_)),
        "unexpected error: {err}"
    );
    let unchanged = stored(&pool, source).await;
    assert_eq!(
        unchanged.status,
        LicenseStatus::Active,
        "the source is untouched"
    );
    let tombstoned: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM revoked_keys WHERE key_hash = $1")
            .bind(&unchanged.key_hash)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(tombstoned.0, 0);
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_transfer_keeps_a_sub_day_remaining_term() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let source = active_source(&pool).await;
    set(&pool, source, "expires_at = NOW() + INTERVAL '5 hours'").await;
    let before = stored(&pool, source).await.expires_at;

    let outcome = LicenseService::new(pool.clone())
        .transfer(source, NEW_TENANT, "five hours left", &key_config())
        .await
        .expect("transfer");

    let after = stored(&pool, outcome.new_license.id).await.expires_at;
    assert_eq!(after, before, "five hours stay five hours, not a day");
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_transfer_copies_a_non_integer_day_expiry_exactly() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let source = active_source(&pool).await;
    set(
        &pool,
        source,
        "expires_at = NOW() + INTERVAL '3 days 7 hours 13 minutes 21.654321 seconds'",
    )
    .await;
    let before = stored(&pool, source).await.expires_at;

    let outcome = LicenseService::new(pool.clone())
        .transfer(source, NEW_TENANT, "exact", &key_config())
        .await
        .expect("transfer");

    assert_eq!(outcome.new_license.expires_at, before);
    assert_eq!(
        stored(&pool, outcome.new_license.id).await.expires_at,
        before,
        "to the microsecond"
    );
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_transfer_keys_follow_the_source_environment() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    for environment in ["test", "live"] {
        let source = active_source(&pool).await;
        set(&pool, source, &format!("environment = '{environment}'")).await;

        let outcome = LicenseService::new(pool.clone())
            .transfer(
                source,
                &format!("{NEW_TENANT}-{environment}"),
                "env",
                &key_config(),
            )
            .await
            .expect("transfer");

        assert!(
            outcome
                .new_plaintext_key
                .contains(&format!("_{environment}_")),
            "a {environment} licence gets a {environment} key: {}",
            outcome.new_plaintext_key
        );
        assert_eq!(
            stored(&pool, outcome.new_license.id).await.environment,
            environment
        );
    }
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_transfer_keeps_a_hosted_licence_hosted() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let source = active_source(&pool).await;
    set(&pool, source, "device_capped = false").await;

    let outcome = LicenseService::new(pool.clone())
        .transfer(source, NEW_TENANT, "hosted", &key_config())
        .await
        .expect("transfer");

    assert!(!outcome.new_license.device_capped);
    assert!(
        !stored(&pool, outcome.new_license.id).await.device_capped,
        "a hosted licence stays hosted"
    );
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_transfer_refuses_a_malformed_destination_before_touching_anything() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let source = active_source(&pool).await;
    let key_hash = stored(&pool, source).await.key_hash;

    for bad in [
        "",
        "   ",
        "acme corp",
        "acme_corp",
        "Acme",
        "-acme",
        "acme!",
        "\tacme\n_x",
    ] {
        let err = LicenseService::new(pool.clone())
            .transfer(source, bad, "bad destination", &key_config())
            .await
            .err()
            .unwrap_or_else(|| panic!("{bad:?} must be refused"));
        assert!(
            matches!(err, sawabona_core::Error::ValidationError(_)),
            "{bad:?}: {err}"
        );
    }

    assert_eq!(stored(&pool, source).await.status, LicenseStatus::Active);
    let tombstoned: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM revoked_keys WHERE key_hash = $1")
            .bind(&key_hash)
            .fetch_one(&pool)
            .await
            .expect("count");
    assert_eq!(tombstoned.0, 0);
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_transfer_trims_a_slug_and_keeps_a_uuid_out_of_the_key() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();

    let source = active_source(&pool).await;
    let outcome = LicenseService::new(pool.clone())
        .transfer(source, "  trimmed-destination \n", "trim", &key_config())
        .await
        .expect("a padded slug is the slug");
    assert_eq!(outcome.new_license.tenant_id, "trimmed-destination");
    assert!(
        outcome.new_plaintext_key.contains("_trimmed-destination_"),
        "{}",
        outcome.new_plaintext_key
    );

    let source = active_source(&pool).await;
    let tenant_id = uuid::Uuid::new_v4().to_string();
    let outcome = LicenseService::new(pool.clone())
        .transfer(source, &tenant_id, "to a tenant id", &key_config())
        .await
        .expect("a tenant id is a destination");
    assert_eq!(outcome.new_license.tenant_id, tenant_id);
    assert!(
        !outcome.new_plaintext_key.contains(&tenant_id),
        "{}",
        outcome.new_plaintext_key
    );
    assert_eq!(
        outcome.new_plaintext_key.split('_').count(),
        6,
        "{}",
        outcome.new_plaintext_key
    );
    db.teardown().await;
}

/// A pool of `slots` connections to the test database that gives up quickly
/// on acquiring one, so a transfer that needs more than it holds fails fast.
async fn narrow_pool(db: &TestDatabase, slots: u32) -> sqlx::PgPool {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(slots)
        .acquire_timeout(std::time::Duration::from_secs(3))
        .connect(db.url())
        .await
        .expect("narrow pool")
}

#[tokio::test]
#[serial]
async fn test_transfer_completes_on_a_single_connection_pool() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let source = active_source(&pool).await;
    let one = narrow_pool(&db, 1).await;

    let outcome = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        LicenseService::new(one.clone()).transfer(
            source,
            NEW_TENANT,
            "one connection",
            &key_config(),
        ),
    )
    .await
    .expect("the transfer finished")
    .expect("the transfer needed no second connection");

    assert_eq!(
        stored(&pool, outcome.new_license.id).await.tenant_id,
        NEW_TENANT
    );
    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn test_as_many_concurrent_transfers_as_pool_slots_all_complete() {
    const SLOTS: u32 = 4;
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let mut sources = Vec::new();
    for _ in 0..SLOTS {
        sources.push(active_source(&pool).await);
    }
    let narrow = narrow_pool(&db, SLOTS).await;

    let transfers: Vec<_> = sources
        .into_iter()
        .enumerate()
        .map(|(i, source)| {
            let narrow = narrow.clone();
            tokio::spawn(async move {
                LicenseService::new(narrow)
                    .transfer(
                        source,
                        &format!("concurrent-destination-{i}"),
                        "concurrent",
                        &key_config(),
                    )
                    .await
            })
        })
        .collect();

    for transfer in transfers {
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(30), transfer)
            .await
            .expect("finished")
            .expect("joined");
        assert!(
            outcome.is_ok(),
            "no transfer may time out acquiring a connection: {:?}",
            outcome.err()
        );
    }
    db.teardown().await;
}
