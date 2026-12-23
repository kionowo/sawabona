//! Repository for the revoked_keys tombstone table.
//!
//! This table is **append-only**: once a key hash is inserted it must never be
//! removed.  It guards against accidental reissuance of a revoked or
//! rotated-away license key string.

use crate::crypto::primitives::sha256_hex;
use crate::error::Result;
use chrono::Utc;
use sqlx::{Pool, Postgres, Transaction};
use uuid::Uuid;

pub struct RevokedKeyRepository;

impl RevokedKeyRepository {
    /// Record a license key hash as permanently revoked.
    ///
    /// Accepts a SHA-256 hex hash directly. After the FU2 hash-only
    /// migration, callers no longer have the plaintext at revocation
    /// time — they pass `license.key_hash` here.
    pub async fn insert_by_hash(
        pool: &Pool<Postgres>,
        key_hash: &str,
        license_id: Option<Uuid>,
        reason: &str,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO revoked_keys (id, key_hash, original_license_id, reason, revoked_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (key_hash) DO NOTHING
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(key_hash)
        .bind(license_id)
        .bind(reason)
        .bind(Utc::now())
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Transaction-aware variant of [`insert_by_hash`].
    ///
    /// Used by orchestrations (e.g. `LicenseService::transfer`) that
    /// must atomically tombstone a key alongside other writes.
    pub async fn insert_by_hash_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        key_hash: &str,
        license_id: Option<Uuid>,
        reason: &str,
    ) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO revoked_keys (id, key_hash, original_license_id, reason, revoked_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (key_hash) DO NOTHING
            "#,
        )
        .bind(Uuid::new_v4())
        .bind(key_hash)
        .bind(license_id)
        .bind(reason)
        .bind(Utc::now())
        .execute(&mut **tx)
        .await?;

        Ok(())
    }

    /// Convenience wrapper: hash the plaintext, then insert.
    ///
    /// Kept for callers that still hold the plaintext briefly (e.g.
    /// the bootstrap path that revokes a key right after import) but
    /// not used by the standard revocation flow post-FU2.
    pub async fn insert(
        pool: &Pool<Postgres>,
        key: &str,
        license_id: Option<Uuid>,
        reason: &str,
    ) -> Result<()> {
        Self::insert_by_hash(pool, &sha256_hex(key.as_bytes()), license_id, reason).await
    }

    /// Check whether a key string has been revoked.
    pub async fn is_revoked(pool: &Pool<Postgres>, key: &str) -> Result<bool> {
        Self::is_revoked_by_hash(pool, &sha256_hex(key.as_bytes())).await
    }

    /// Check whether a key **hash** has been tombstoned.
    ///
    /// For callers that already hold the SHA-256 hex hash (e.g. a freshly
    /// constructed `License` exposes `key_hash`), this avoids re-hashing the
    /// plaintext a second time.
    pub async fn is_revoked_by_hash(pool: &Pool<Postgres>, key_hash: &str) -> Result<bool> {
        let row: Option<(i32,)> =
            sqlx::query_as("SELECT 1 AS found FROM revoked_keys WHERE key_hash = $1 LIMIT 1")
                .bind(key_hash)
                .fetch_optional(pool)
                .await?;

        Ok(row.is_some())
    }
}
