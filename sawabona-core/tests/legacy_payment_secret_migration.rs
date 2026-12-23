//! Regression test for the legacy-payment-secret migration step.
//!
//! Verifies that `run_migrations`:
//!   - deletes a row whose `*_encrypted` column is not in the canonical
//!     `base64(serde_json(Cipher))` format (legacy / pre-2026-05-13);
//!   - preserves a row whose secret is in the new format;
//!   - is idempotent on a second run.
//!
//! `stripe_config` is a SINGLETON table (a `UNIQUE INDEX ... ((true))` allows at
//! most one row), so the two cases are exercised one at a time. The test also
//! snapshots and restores any pre-existing config row, so running it against the
//! shared dev DB neither fails on a leftover row nor clobbers real config.

mod common;

use chrono::{DateTime, Utc};
use sawabona_core::crypto::{encode_encrypted_secret, Cipher};
use sawabona_core::db::run_migrations;
use serial_test::serial;
use uuid::Uuid;

type StripeConfigRow = (
    Uuid,
    bool,
    String,
    Option<String>,
    DateTime<Utc>,
    DateTime<Utc>,
);

async fn insert_stripe_config(pool: &sqlx::PgPool, id: Uuid, secret: &str, now: DateTime<Utc>) {
    sqlx::query(
        "INSERT INTO stripe_config (id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at) \
         VALUES ($1, true, $2, NULL, $3, $3)",
    )
    .bind(id)
    .bind(secret)
    .bind(now)
    .execute(pool)
    .await
    .expect("insert stripe_config row");
}

async fn stripe_config_has(pool: &sqlx::PgPool, id: Uuid) -> bool {
    let row: Option<(Uuid,)> = sqlx::query_as("SELECT id FROM stripe_config WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await
        .expect("select stripe_config by id");
    row.is_some()
}

// `#[serial]`, like the rest of the DB-touching suite.
//
// `TestDatabase::setup()` TRUNCATEs the schema, and `common/db.rs` compiles its
// own `#[serial]` self-tests into every binary that does `mod common;` — so an
// unguarded test here races those as well as its siblings.
//
// These passed for a long time by accident: `setup()` re-ran the whole
// migration set per test, and the delay serialised them. Making it run once per
// process removed the delay and left the race visible.
#[tokio::test]
#[serial]
async fn legacy_payment_secrets_are_cleared_on_migration() {
    let db = common::db::TestDatabase::setup().await;
    let pool = db.pool();

    // stripe_config is a singleton — take the single slot for this test, saving
    // whatever was there so we can put it back (dev/server config is preserved).
    let saved: Option<StripeConfigRow> = sqlx::query_as(
        "SELECT id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at \
         FROM stripe_config",
    )
    .fetch_optional(pool)
    .await
    .expect("snapshot existing stripe_config");
    sqlx::query("DELETE FROM stripe_config")
        .execute(pool)
        .await
        .expect("clear stripe_config for test");

    let now = Utc::now();

    // ── Case 1: a legacy-format SECRET is blanked; the ROW stays. ───────────
    //
    // Arbitrary text that is not a valid `base64(serde_json(Cipher))` — exactly
    // the shape the old write path produced.
    //
    // The row used to be DELETED, which took the tenant's identity with the
    // secret. Every later step that asks "whose account is this?" then reads
    // nothing and derives the ENGINE OWNER — so an ISV's own licence history
    // was attributed to us, silently and irreversibly, because no trace was
    // left that they ever had an account. Blanking refuses just as hard (an
    // empty secret cannot sign or charge) and keeps the answer.
    let legacy_id = Uuid::new_v4();
    insert_stripe_config(
        pool,
        legacy_id,
        "sk_test_plaintext_pretending_to_be_encrypted",
        now,
    )
    .await;
    run_migrations(pool)
        .await
        .expect("migrations (legacy sweep)");
    assert!(
        stripe_config_has(pool, legacy_id).await,
        "row {legacy_id} must be kept so the account it names is still known",
    );
    let secret: String =
        sqlx::query_scalar("SELECT secret_key_encrypted FROM stripe_config WHERE id = $1")
            .bind(legacy_id)
            .fetch_one(pool)
            .await
            .expect("read the blanked secret");
    assert!(
        secret.is_empty(),
        "the unreadable secret must be gone, not carried: {secret:?}",
    );

    // ── Case 2: a canonical-format row is PRESERVED (and the sweep is a no-op
    //           on a second run). ────────────────────────────────────────────
    //
    // The blanked row from case 1 is cleared first. It SURVIVES the migration
    // now, and the engine owner's slot is a singleton — one engine, one owner —
    // so leaving it in place makes this insert collide on
    // `idx_stripe_config_owner` rather than test anything.
    sqlx::query("DELETE FROM stripe_config")
        .execute(pool)
        .await
        .expect("free the owner slot for case 2");

    let valid_id = Uuid::new_v4();
    let cipher = Cipher {
        key_version: 1,
        nonce: vec![1u8; 12],
        ciphertext: vec![42u8; 24],
    };
    let canonical = encode_encrypted_secret(&cipher).expect("encode canonical secret");
    insert_stripe_config(pool, valid_id, &canonical, now).await;
    run_migrations(pool)
        .await
        .expect("migrations (preserve valid)");
    run_migrations(pool).await.expect("idempotent second run");
    assert!(
        stripe_config_has(pool, valid_id).await,
        "canonical-format row {valid_id} should have been preserved",
    );

    // ── Restore: clear our test row and put back the original config (if any).
    sqlx::query("DELETE FROM stripe_config")
        .execute(pool)
        .await
        .expect("clear test stripe_config row");
    if let Some((id, enabled, secret, webhook, created_at, updated_at)) = saved {
        sqlx::query(
            "INSERT INTO stripe_config (id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(id)
        .bind(enabled)
        .bind(secret)
        .bind(webhook)
        .bind(created_at)
        .bind(updated_at)
        .execute(pool)
        .await
        .expect("restore original stripe_config row");
    }

    db.teardown().await;
}
