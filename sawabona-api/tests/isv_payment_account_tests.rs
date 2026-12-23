//! An ISV's customers must pay the ISV, not us.
//!
//! **What was wrong.** The payment configuration was read with `SELECT … FROM
//! stripe_config LIMIT 1`, so every purchase made through this engine settled
//! into one account — ours. Right while we are the only vendor; wrong the
//! moment an ISV protects their own application with Sawabona, because their
//! customers' money would arrive in our account.
//!
//! **The trap that came with the fix.** The table was kept to exactly one row
//! by a unique index on `((true))`, AND every boot ran
//! `DELETE FROM t a USING t b WHERE a.ctid < b.ctid` to enforce it. Adding a
//! tenant column without touching those two would have made an ISV's row
//! disappear at the next restart, silently sending their customers' money back
//! to us. Both are pinned below.
//!
//! Runs against the PostgreSQL configured by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here, and needs
//! `SAWABONA_ENCRYPTION_KEY` — the fixtures store REAL ciphertext because a
//! migration sweeps away any provider row whose secret is not in the current
//! encrypted format.

use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{
    delete_tenant_provider_config, delete_tenant_stripe_config, get_flutterwave_config_for,
    get_mollie_config_for, get_stripe_config, get_stripe_config_for, list_tenant_provider_configs,
    upsert_tenant_provider_config, upsert_tenant_stripe_config,
};
use sawabona_core::services::PaymentProvider;
use sqlx::{Pool, Postgres};
use uuid::Uuid;

mod common;

/// A secret in the shape the engine stores.
///
/// Not a placeholder string: migrations sweep away provider rows whose secret
/// is not in the current encrypted format ("legacy-format payment-provider
/// config"), and a test that stored plain text watched its ISV row vanish on
/// the re-run and blamed the dedupe. That sweep is correct — an unreadable
/// secret is worse than none — so the fixture has to be real.
fn encrypted(plaintext: &str) -> String {
    use sawabona_core::crypto::encryption::{encode_encrypted_secret, encrypt_at_rest};
    let sealed = encrypt_at_rest(plaintext.as_bytes(), None).unwrap_or_else(|e| {
        // `.expect("encrypt")` pointed at this line and said nothing about the
        // cause, so six failures here read as a regression in the ISV payment
        // routing they cover. The usual cause is an unset key.
        panic!(
            "cannot build the fixture: {e}\n\
             These tests store REAL ciphertext, so they need a 32-byte \
             base64 key in SAWABONA_ENCRYPTION_KEY. For a local run:\n  \
             SAWABONA_ENCRYPTION_KEY=$(head -c 32 /dev/urandom | base64 -w0) \
             cargo test -p sawabona-api --test isv_payment_account_tests"
        )
    });
    encode_encrypted_secret(&sealed).expect("encode")
}

const MIGRATION_LOCK: i64 = 0x5A_11_10_C0;

/// Serialises migrations WITHIN this test binary.
///
/// Migrations are idempotent but not safe to race: concurrent
/// `CREATE INDEX IF NOT EXISTS` collide in the catalog, and the failure —
/// "duplicate key ... pg_class_relname_nsp_index" — reads exactly like the
/// data-loss bug these tests exist to catch.
///
/// A process-level mutex rather than only the Postgres advisory lock, because
/// `pg_advisory_lock` is SESSION-scoped and a pool hands the lock and the
/// unlock to different connections: the lock is then never released and the
/// next test waits forever. The advisory lock stays for the cross-binary case,
/// where a mutex cannot reach.
static MIGRATIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn migrate(pool: &Pool<Postgres>) {
    let _guard = MIGRATIONS.lock().await;
    let mut conn = pool.acquire().await.expect("connection");
    // Same connection for lock, migrate and unlock — see above.
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&mut *conn)
        .await
        .expect("take migration lock");
    let migrated = sawabona_core::db::migrations::run_migrations(pool).await;
    sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(MIGRATION_LOCK)
        .execute(&mut *conn)
        .await
        .expect("release migration lock");
    migrated.expect("migrations");
}

async fn pool() -> Pool<Postgres> {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    let pool = create_pool(&config.database)
        .await
        .expect("Failed to connect to the test database");

    migrate(&pool).await;
    pool
}

/// The owner row's stored ciphertext, re-read each time: encryption is
/// randomised, so two encodings of the same plaintext never match.
async fn ensure_owner_secret(pool: &Pool<Postgres>) -> String {
    get_stripe_config(pool)
        .await
        .expect("read owner")
        .expect("owner row")
        .secret_key_encrypted
}

fn decrypted(stored: &str) -> String {
    use sawabona_core::crypto::encryption::{decode_encrypted_secret, decrypt_at_rest};
    let cipher = decode_encrypted_secret(stored).expect("decode");
    String::from_utf8(decrypt_at_rest(&cipher, None).expect("decrypt")).expect("utf8")
}

fn tag() -> String {
    format!("isv-{}", &Uuid::new_v4().simple().to_string()[..10])
}

/// Make sure an owner-level row exists, so the fallback has something to find.
async fn ensure_owner_row(pool: &Pool<Postgres>) {
    sqlx::query(
        "INSERT INTO stripe_config \
             (id, tenant_id, enabled, secret_key_encrypted, webhook_secret, created_at, updated_at) \
         VALUES (gen_random_uuid(), NULL, true, $1, $2, NOW(), NOW()) \
         ON CONFLICT ((tenant_id IS NULL)) WHERE tenant_id IS NULL DO UPDATE SET \
             secret_key_encrypted = $1",
    )
    .bind(encrypted("owner-secret"))
    .bind(encrypted("owner-wh"))
    .execute(pool)
    .await
    .expect("seed owner row");
}

#[tokio::test]
async fn an_isv_with_no_account_of_their_own_falls_back_to_the_owners() {
    // What every single-vendor deployment does, and what adding this column had
    // to leave untouched.
    let pool = pool().await;
    ensure_owner_row(&pool).await;

    let found = get_stripe_config_for(&pool, Some(&tag()))
        .await
        .expect("read")
        .expect("a config");
    assert_eq!(found.secret_key_encrypted, ensure_owner_secret(&pool).await);
}

#[tokio::test]
async fn an_isv_with_their_own_account_gets_it_not_ours() {
    let pool = pool().await;
    ensure_owner_row(&pool).await;
    let isv = tag();

    upsert_tenant_stripe_config(&pool, &isv, true, &encrypted("isv-secret"), Some("isv-wh"))
        .await
        .expect("store");

    let found = get_stripe_config_for(&pool, Some(&isv))
        .await
        .expect("read")
        .expect("a config");
    assert_ne!(
        found.secret_key_encrypted,
        ensure_owner_secret(&pool).await,
        "their customers' money must settle with them, not with us"
    );

    // And nobody else is affected.
    assert_eq!(
        get_stripe_config(&pool)
            .await
            .unwrap()
            .unwrap()
            .secret_key_encrypted,
        ensure_owner_secret(&pool).await
    );
    delete_tenant_stripe_config(&pool, &isv).await.ok();
}

#[tokio::test]
async fn storing_an_isv_account_twice_updates_rather_than_duplicates() {
    let pool = pool().await;
    let isv = tag();

    upsert_tenant_stripe_config(&pool, &isv, true, &encrypted("first"), None)
        .await
        .expect("first");
    upsert_tenant_stripe_config(&pool, &isv, true, &encrypted("second"), None)
        .await
        .expect("second");

    let (count,): (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM stripe_config WHERE tenant_id = $1")
            .bind(&isv)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 1, "one configuration per tenant");
    assert_eq!(
        decrypted(
            &get_stripe_config_for(&pool, Some(&isv))
                .await
                .unwrap()
                .unwrap()
                .secret_key_encrypted
        ),
        "second"
    );
    delete_tenant_stripe_config(&pool, &isv).await.ok();
}

#[tokio::test]
async fn a_restart_does_not_delete_an_isvs_configuration() {
    // THE trap. Every boot deleted every row but one, to enforce a singleton
    // that no longer applies. An ISV's row vanishing at the next restart would
    // send their customers' money back to us without a line in any log.
    let pool = pool().await;
    ensure_owner_row(&pool).await;
    let isv = tag();
    upsert_tenant_stripe_config(&pool, &isv, true, &encrypted("isv-secret"), None)
        .await
        .expect("store");

    // Migrations are what runs on boot.
    migrate(&pool).await;

    let found = get_stripe_config_for(&pool, Some(&isv))
        .await
        .expect("read");
    assert!(
        found.is_some(),
        "the ISV's configuration must survive a restart"
    );
    assert_eq!(
        decrypted(&found.unwrap().secret_key_encrypted),
        "isv-secret"
    );
    assert!(
        get_stripe_config(&pool).await.unwrap().is_some(),
        "and so must the owner's"
    );
    delete_tenant_stripe_config(&pool, &isv).await.ok();
}

#[tokio::test]
async fn the_owner_row_is_still_a_singleton() {
    // One engine, one owner. Two owner-level rows would make `LIMIT 1` pick one
    // at random, which is the non-determinism the original index existed to
    // prevent — that reason did not go away, it just narrowed.
    let pool = pool().await;
    ensure_owner_row(&pool).await;

    let inserted = sqlx::query(
        "INSERT INTO stripe_config \
             (id, tenant_id, enabled, secret_key_encrypted, created_at, updated_at) \
         VALUES (gen_random_uuid(), NULL, true, $1, NOW(), NOW())",
    )
    .bind(encrypted("second-owner"))
    .execute(&pool)
    .await;
    assert!(
        inserted.is_err(),
        "a second owner-level row must be refused"
    );
}

#[tokio::test]
async fn forgetting_an_isv_returns_them_to_the_owners_account() {
    let pool = pool().await;
    ensure_owner_row(&pool).await;
    let isv = tag();
    upsert_tenant_stripe_config(&pool, &isv, true, &encrypted("isv-secret"), None)
        .await
        .unwrap();

    assert!(delete_tenant_stripe_config(&pool, &isv).await.unwrap());
    assert_eq!(
        decrypted(
            &get_stripe_config_for(&pool, Some(&isv))
                .await
                .unwrap()
                .unwrap()
                .secret_key_encrypted
        ),
        "owner-secret",
        "offboarding, not a cleanup: there is only one other account"
    );
    assert!(
        !delete_tenant_stripe_config(&pool, &isv).await.unwrap(),
        "already gone"
    );
}

// ── Every provider, not only Stripe ─────────────────────────────────────────
//
// The read side was generic from the start: all five config tables carry
// `tenant_id`, all five have a `get_*_config_for(pool, tenant)`, and the webhook
// intake is `/webhooks/{provider}/t/{tenant}`. Only the WRITE side was
// Stripe-only, so an ISV who brought their own Flutterwave or Mollie account had
// nowhere to put it — the engine could collect on their behalf and could not be
// told how.
//
// That is the scenario the product exists for: an ISV pays us with an
// international card, and sells to their own market through a rail we would
// never hold an account with.

#[tokio::test]
async fn an_isv_can_bring_a_provider_that_is_not_ours() {
    // The Nigerian ISV case. We collect nothing here; their customers pay them.
    let pool = pool().await;
    let isv = tag();

    upsert_tenant_provider_config(
        &pool,
        PaymentProvider::Flutterwave,
        &isv,
        true,
        &encrypted("their-flw-secret"),
        Some("their-flw-hash"),
        None,
    )
    .await
    .expect("store");

    let found = get_flutterwave_config_for(&pool, Some(&isv))
        .await
        .expect("read")
        .expect("a config");
    assert!(found.enabled);
    assert_eq!(
        found.secret_key_encrypted,
        encrypted_matches(&pool, &isv).await
    );

    delete_tenant_provider_config(&pool, PaymentProvider::Flutterwave, &isv)
        .await
        .ok();
}

#[tokio::test]
async fn a_provider_with_no_webhook_secret_stores_its_callback_url_instead() {
    // Mollie signs nothing and is told where to call back on every payment, so
    // its table has `notification_url` and no `webhook_secret` at all. A writer
    // that assumed one shape for all five would fail on this one.
    let pool = pool().await;
    let isv = tag();

    upsert_tenant_provider_config(
        &pool,
        PaymentProvider::Mollie,
        &isv,
        true,
        &encrypted("their-mollie-key"),
        // Offered and correctly ignored: there is no column for it.
        Some("ignored"),
        Some("https://their-engine.test/api/v1/webhooks/mollie/t/x"),
    )
    .await
    .expect("store");

    let found = get_mollie_config_for(&pool, Some(&isv))
        .await
        .expect("read")
        .expect("a config");
    assert_eq!(
        found.notification_url.as_deref(),
        Some("https://their-engine.test/api/v1/webhooks/mollie/t/x")
    );

    delete_tenant_provider_config(&pool, PaymentProvider::Mollie, &isv)
        .await
        .ok();
}

#[tokio::test]
async fn one_isv_can_hold_a_different_account_at_two_providers() {
    // Which is the point of per-provider rows rather than one credential per
    // tenant: an ISV sells cards through one rail and wallets through another.
    let pool = pool().await;
    let isv = tag();

    upsert_tenant_provider_config(
        &pool,
        PaymentProvider::Flutterwave,
        &isv,
        true,
        &encrypted("flw"),
        Some("flw-wh"),
        None,
    )
    .await
    .expect("flw");
    upsert_tenant_provider_config(
        &pool,
        PaymentProvider::PayPal,
        &isv,
        true,
        &encrypted("psk"),
        Some("psk-wh"),
        None,
    )
    .await
    .expect("psk");

    assert!(get_flutterwave_config_for(&pool, Some(&isv))
        .await
        .unwrap()
        .is_some());
    assert!(
        sawabona_core::db::repositories::get_paypal_config_for(&pool, Some(&isv))
            .await
            .unwrap()
            .is_some()
    );

    // Removing one leaves the other standing.
    assert!(
        delete_tenant_provider_config(&pool, PaymentProvider::Flutterwave, &isv)
            .await
            .unwrap()
    );
    assert!(get_flutterwave_config_for(&pool, Some(&isv))
        .await
        .unwrap()
        .is_none());
    assert!(
        sawabona_core::db::repositories::get_paypal_config_for(&pool, Some(&isv))
            .await
            .unwrap()
            .is_some(),
        "forgetting one rail must not forget the other"
    );

    delete_tenant_provider_config(&pool, PaymentProvider::PayPal, &isv)
        .await
        .ok();
}

#[tokio::test]
async fn an_isvs_rail_does_not_become_everybody_elses() {
    // The failure this whole area exists to prevent, checked on a provider the
    // engine owner has not configured at all: a tenant row must never answer
    // for the owner.
    let pool = pool().await;
    let isv = tag();

    upsert_tenant_provider_config(
        &pool,
        PaymentProvider::Flutterwave,
        &isv,
        true,
        &encrypted("theirs"),
        None,
        None,
    )
    .await
    .expect("store");

    let owner = get_flutterwave_config_for(&pool, None).await.expect("read");
    if let Some(owner) = owner {
        assert_ne!(
            owner.secret_key_encrypted,
            get_flutterwave_config_for(&pool, Some(&isv))
                .await
                .unwrap()
                .unwrap()
                .secret_key_encrypted,
            "the owner must not inherit an ISV's credentials"
        );
    }

    delete_tenant_provider_config(&pool, PaymentProvider::Flutterwave, &isv)
        .await
        .ok();
}

/// What the ISV's row actually holds, read back.
///
/// The ciphertext differs on every call — `encrypt_at_rest` is randomised — so
/// a test cannot compare against a freshly encrypted copy of the same
/// plaintext. Read what was stored instead.
async fn encrypted_matches(pool: &Pool<Postgres>, isv: &str) -> String {
    get_flutterwave_config_for(pool, Some(isv))
        .await
        .expect("read")
        .expect("a config")
        .secret_key_encrypted
}

// ── Reading back what is configured ─────────────────────────────────────────
//
// Every write path existed and no read did, so an ISV console could store a
// provider and had no way to show which ones were in use — and nothing could
// COUNT them, which is what a per-plan allowance needs. Added 2026-08-12.

#[tokio::test]
async fn an_isv_can_see_which_providers_they_have_set_up() {
    let pool = pool().await;
    let isv = tag();

    assert!(
        list_tenant_provider_configs(&pool, &isv)
            .await
            .unwrap()
            .is_empty(),
        "a tenant who has configured nothing has nothing to show"
    );

    upsert_tenant_provider_config(
        &pool,
        PaymentProvider::Stripe,
        &isv,
        true,
        &encrypted("isv-stripe"),
        Some(&encrypted("whsec")),
        None,
    )
    .await
    .unwrap();
    upsert_tenant_provider_config(
        &pool,
        PaymentProvider::Flutterwave,
        &isv,
        true,
        &encrypted("isv-flutterwave"),
        None,
        None,
    )
    .await
    .unwrap();

    let listed = list_tenant_provider_configs(&pool, &isv).await.unwrap();
    let names: Vec<&str> = listed.iter().map(|p| p.provider.as_str()).collect();
    assert!(names.contains(&"stripe"), "{names:?}");
    assert!(names.contains(&"flutterwave"), "{names:?}");
    assert_eq!(
        listed.len(),
        2,
        "only what this tenant configured: {names:?}"
    );

    let stripe = listed.iter().find(|p| p.provider == "stripe").unwrap();
    assert!(stripe.enabled);
    assert!(stripe.has_webhook_secret, "a signing secret was stored");
    let flutterwave = listed.iter().find(|p| p.provider == "flutterwave").unwrap();
    assert!(
        !flutterwave.has_webhook_secret,
        "none was stored, and saying so is the point"
    );

    // No secret leaves this function, in any shape. The summary is what a
    // caller allowed to ask "what is configured" may see, and a key is not.
    let rendered = serde_json::to_string(&listed).unwrap();
    assert!(!rendered.contains("isv-stripe"), "{rendered}");
    assert!(!rendered.contains("secret_key"), "{rendered}");

    delete_tenant_provider_config(&pool, PaymentProvider::Stripe, &isv)
        .await
        .ok();
    delete_tenant_provider_config(&pool, PaymentProvider::Flutterwave, &isv)
        .await
        .ok();
}

#[tokio::test]
async fn one_isvs_providers_are_not_anothers() {
    let pool = pool().await;
    let first = tag();
    let second = tag();

    upsert_tenant_provider_config(
        &pool,
        PaymentProvider::Stripe,
        &first,
        true,
        &encrypted("first-secret"),
        None,
        None,
    )
    .await
    .unwrap();

    assert!(
        list_tenant_provider_configs(&pool, &second)
            .await
            .unwrap()
            .is_empty(),
        "a count that saw another tenant's providers would refuse the wrong ISV"
    );

    delete_tenant_provider_config(&pool, PaymentProvider::Stripe, &first)
        .await
        .ok();
}

// ── Whose name is on the licence keys an ISV issues ─────────────────────────
//
// Every key an ISV issued began `saw_` — our brand, pasted into their product,
// by their customer. Added 2026-08-12 with the branding table.

#[tokio::test]
async fn an_isv_mints_under_their_own_prefix_once_they_have_one() {
    use sawabona_core::db::repositories::{
        clear_tenant_branding, get_tenant_branding, key_config_for_tenant, set_tenant_branding,
        TenantBranding,
    };
    use sawabona_core::key_generation::{generate_license_key, KeyEnvironment, LicenseKeyConfig};

    let pool = pool().await;
    let isv = tag();
    let base = LicenseKeyConfig::default();

    // Saying nothing is the normal state, and it must behave exactly as before
    // the table existed.
    assert!(get_tenant_branding(&pool, &isv).await.unwrap().is_empty());
    let before = key_config_for_tenant(&pool, &base, Some(&isv)).await;
    assert_eq!(before.prefix, base.prefix);

    set_tenant_branding(
        &pool,
        &isv,
        &TenantBranding {
            key_prefix: Some("acme".into()),
            display_name: Some("Acme Widgets".into()),
            support_email: Some("help@acme.example".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();

    let after = key_config_for_tenant(&pool, &base, Some(&isv)).await;
    let key = generate_license_key(&after, "wid", KeyEnvironment::Live, Some(&isv));
    assert!(key.starts_with("acme_"), "key = {key}");
    assert_eq!(
        key.split('_').count(),
        6,
        "still six segments, or every parser reads the wrong one: {key}"
    );

    // Another tenant is untouched — a prefix is one ISV's, not the engine's.
    let other = tag();
    assert_eq!(
        key_config_for_tenant(&pool, &base, Some(&other))
            .await
            .prefix,
        base.prefix
    );

    assert!(clear_tenant_branding(&pool, &isv).await.unwrap());
    assert_eq!(
        key_config_for_tenant(&pool, &base, Some(&isv)).await.prefix,
        base.prefix,
        "forgetting the branding returns them to the engine's own prefix"
    );
}

#[tokio::test]
async fn a_prefix_that_would_break_a_key_is_refused() {
    use sawabona_core::db::repositories::{set_tenant_branding, TenantBranding};

    let pool = pool().await;
    let isv = tag();
    let refused = set_tenant_branding(
        &pool,
        &isv,
        &TenantBranding {
            // Seven segments instead of six, and every parser counting six
            // would read the prefix's tail as the tenant.
            key_prefix: Some("acme_widgets".into()),
            ..Default::default()
        },
    )
    .await;
    assert!(
        refused.is_err(),
        "a prefix carrying '_' must not be storable"
    );
}
