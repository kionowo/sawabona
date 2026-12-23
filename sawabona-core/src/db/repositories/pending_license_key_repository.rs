//! Repository for the `pending_license_keys` table.
//!
//! Holds the brief window during which the issuer still has a
//! customer's plaintext license key — between webhook-triggered
//! creation and the customer's first authenticated retrieval. After
//! retrieval (or past `expires_at`) the plaintext can no longer be
//! surfaced. Same FU2 posture as the create-response plaintext:
//! shown exactly once, never re-fetchable thereafter.
//!
//! Encryption-at-rest: AES-256-GCM through the [`Keyring`], like the
//! `*_config.secret_key_encrypted` columns, so the ciphertext records the key
//! version and a rotated key keeps opening it. AAD is the license UUID bytes,
//! so a ciphertext leaked from one row cannot be replayed under a different
//! `license_id`.

use crate::crypto::encryption::{Cipher, Keyring};
use crate::error::{Error, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Duration, Utc};
use sqlx::{Pool, Postgres};
use uuid::Uuid;

pub struct PendingLicenseKeyRepository;

impl PendingLicenseKeyRepository {
    /// Stash a freshly-issued plaintext for later one-time retrieval.
    ///
    /// Encrypts with master_key + AAD=license_id, base64-encodes the
    /// resulting `Cipher`, and stores it. `expires_at = NOW() + ttl`.
    /// Idempotent on `license_id` — a second insert for the same
    /// license id is a no-op (UPSERT does nothing) so a webhook
    /// replay never overwrites a previously-stashed plaintext.
    /// Generic over the executor so it can share the caller's fulfillment
    /// transaction (C1: license + pending-key committed atomically).
    pub async fn insert<'e, E>(
        executor: E,
        license_id: Uuid,
        plaintext: &str,
        ttl: Duration,
        keyring: &Keyring,
    ) -> Result<()>
    where
        E: sqlx::Executor<'e, Database = Postgres>,
    {
        // Sealed with the current key and its version. It was the raw
        // `encrypt`, which labels every ciphertext version 1: after a rotation
        // a key written before it could not be opened.
        let cipher = keyring
            .seal(plaintext.as_bytes(), Some(license_id.as_bytes()))
            .map_err(|e| Error::InternalError(format!("encrypt pending key: {e}")))?;
        let cipher_json = serde_json::to_vec(&cipher)
            .map_err(|e| Error::InternalError(format!("serialise cipher: {e}")))?;
        let encoded = STANDARD.encode(&cipher_json);

        let expires_at = Utc::now() + ttl;

        sqlx::query(
            r#"
            INSERT INTO pending_license_keys (license_id, plaintext_encrypted, expires_at, created_at)
            VALUES ($1, $2, $3, NOW())
            ON CONFLICT (license_id) DO NOTHING
            "#,
        )
        .bind(license_id)
        .bind(&encoded)
        .bind(expires_at)
        .execute(executor)
        .await?;

        Ok(())
    }

    /// Claim the pending plaintext for a license — exactly once, and only once
    /// it has been decrypted.
    ///
    /// One transaction: the eligible row (present, not surfaced, not expired)
    /// is selected and locked, decrypted, and only then marked `surfaced_at`
    /// and committed. It used to mark the row surfaced first and decrypt
    /// after, so a key the keyring could not open (a rotation with the old key
    /// left out) was consumed by the failed attempt, answered 404 to every
    /// later one and was purged within the hour. Any decode or decryption
    /// error now rolls back: the row stays claimable once the keyring is
    /// repaired.
    ///
    /// Concurrent calls wait on the row lock; when the first commits, the
    /// others re-read the row, find it surfaced and get `None`.
    ///
    /// Returns `Some(plaintext)` on success, `None` when the row is
    /// missing / already surfaced / expired (handler turns this into
    /// 404, no leakage of which case applies).
    pub async fn surface(
        pool: &Pool<Postgres>,
        license_id: Uuid,
        keyring: &Keyring,
    ) -> Result<Option<String>> {
        let mut tx = pool.begin().await?;
        let row: Option<(String,)> = sqlx::query_as(
            r#"
            SELECT plaintext_encrypted
            FROM pending_license_keys
            WHERE license_id = $1
              AND surfaced_at IS NULL
              AND expires_at > NOW()
            FOR UPDATE
            "#,
        )
        .bind(license_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((encoded,)) = row else {
            return Ok(None);
        };

        // An error here returns before the commit: dropping `tx` rolls back.
        let plaintext = open_pending(keyring, license_id, &encoded)?;

        let marked = sqlx::query(
            "UPDATE pending_license_keys SET surfaced_at = NOW() \
             WHERE license_id = $1 AND surfaced_at IS NULL",
        )
        .bind(license_id)
        .execute(&mut *tx)
        .await?;
        if marked.rows_affected() != 1 {
            return Ok(None);
        }
        tx.commit().await?;
        Ok(Some(plaintext))
    }

    /// Delete rows whose one-time delivery window is over: already surfaced
    /// (the customer has the plaintext; the ciphertext at rest is pure
    /// liability) or expired unsurfaced (`surface` can never return them —
    /// its WHERE requires `expires_at > NOW()`). Neither state is reachable
    /// again through any read path, so deletion changes no behaviour; it only
    /// stops customer key ciphertext from persisting indefinitely. Returns
    /// the number of rows purged.
    pub async fn purge_spent(pool: &Pool<Postgres>) -> Result<u64> {
        let res = sqlx::query(
            "DELETE FROM pending_license_keys
              WHERE surfaced_at IS NOT NULL OR expires_at < NOW()",
        )
        .execute(pool)
        .await?;
        Ok(res.rows_affected())
    }

    /// Inspect a pending row without surfacing it. Used by tests and
    /// by audit tooling. Returns `(expires_at, surfaced_at)`.
    pub async fn peek(
        pool: &Pool<Postgres>,
        license_id: Uuid,
    ) -> Result<Option<(DateTime<Utc>, Option<DateTime<Utc>>)>> {
        let row: Option<(DateTime<Utc>, Option<DateTime<Utc>>)> = sqlx::query_as(
            "SELECT expires_at, surfaced_at FROM pending_license_keys WHERE license_id = $1",
        )
        .bind(license_id)
        .fetch_optional(pool)
        .await?;
        Ok(row)
    }
}

/// Decode and decrypt one stored pending key.
fn open_pending(keyring: &Keyring, license_id: Uuid, encoded: &str) -> Result<String> {
    let cipher_json = STANDARD
        .decode(encoded)
        .map_err(|e| Error::InternalError(format!("base64 decode: {e}")))?;
    let cipher: Cipher = serde_json::from_slice(&cipher_json)
        .map_err(|e| Error::InternalError(format!("parse cipher: {e}")))?;
    let plaintext_bytes = keyring
        .open(&cipher, Some(license_id.as_bytes()))
        .map_err(|e| Error::InternalError(format!("decrypt: {e}")))?;
    String::from_utf8(plaintext_bytes).map_err(|e| Error::InternalError(format!("utf-8: {e}")))
}
