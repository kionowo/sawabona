//! CLI integration tests for `sawabona license rotate-key` and
//! `sawabona license transfer`.
//!
//! Spawns the real binary as a subprocess and pipes stdin to dismiss
//! the confirmation prompts, then asserts on:
//!   - stdout (the new plaintext is printed exactly once)
//!   - exit code
//!   - the database side-effects (source key tombstoned, row mutated)
//!
//! `env!("CARGO_BIN_EXE_sawabona")` resolves to the freshly-built
//! debug binary path so we don't have to hard-code anything.

use std::io::Write;
use std::process::{Command, Stdio};

use chrono::{Duration, Utc};
use sawabona_core::models::License;
use serial_test::serial;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use uuid::Uuid;

const SAWABONA_BIN: &str = env!("CARGO_BIN_EXE_sawabona");

/// The database these tests are allowed to destroy.
///
/// The default must be a dedicated test database, never `sawabona` (the
/// DEVELOPMENT database): `seed_fixture` TRUNCATEs seven tables, so pointing
/// these tests at the dev database erases whatever the developer was working
/// with, silently. The e2e shell script next door does this properly: it
/// creates its own database and drops it again.
fn db_url() -> String {
    std::env::var("SAWABONA_DATABASE__URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .unwrap_or_else(|_| {
            "postgres://postgres:postgres@localhost:5432/sawabona_cli_test".to_string()
        })
}

/// Refuse to truncate a database that is not obviously a test one.
///
/// The default above is safe; an explicit `DATABASE_URL` is not, and the same
/// variable is how someone points a tool at staging or production. A guard on
/// the NAME is crude, but the failure it prevents — seven tables truncated in a
/// live database — has no undo.
fn assert_disposable(url: &str) {
    let name = url
        .rsplit('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    assert!(
        name.contains("test"),
        "refusing to TRUNCATE database {name:?}: these tests destroy every row \
         in seven tables, so they only run against a database whose name says \
         it is disposable. Set SAWABONA_DATABASE__URL to one, or leave it unset \
         to use the default."
    );
}

async fn pool() -> PgPool {
    PgPoolOptions::new()
        .max_connections(2)
        .connect(&db_url())
        .await
        .expect("DB connection failed")
}

/// Build a clean fixture: one product + one plan + one active
/// license. Returns `(product_id, plan_id, license_id, plaintext)`.
async fn seed_fixture(
    pool: &PgPool,
    tenant: &str,
    product_slug: &str,
) -> (Uuid, Uuid, Uuid, String) {
    assert_disposable(&db_url());
    sqlx::query(
        "TRUNCATE products, licenses, plans, devices, revoked_keys, \
         webhook_event_logs, stripe_product_mappings CASCADE",
    )
    .execute(pool)
    .await
    .expect("truncate failed");

    // Products and plans are GLOBAL — the catalog is the same for every tenant,
    // and a migration dropped `tenant_id` from both. Only the license below is
    // tenant-scoped.
    let product_id = Uuid::new_v4();
    // `key_slug` is stated, because it is mandatory: the segment a licence key
    // carries is a stored value, never derived from the slug behind the
    // caller's back.
    sqlx::query(
        "INSERT INTO products (id, name, description, slug, key_slug, is_active, version, require_gpv, created_at, updated_at) \
         VALUES ($1, 'cli-test', 'cli', $2, 'cli', true, '1.0', false, NOW(), NOW())",
    )
    .bind(product_id)
    .bind(product_slug)
    .execute(pool)
    .await
    .expect("seed product");

    // `slug` identifies the plan per product and is NOT NULL; `tier` is the
    // commercial level. Two distinct columns — neither derives from the other.
    let plan_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO plans (id, name, description, product_id, slug, tier, price_monthly, price_annual, max_devices, max_api_calls, is_active, created_at, updated_at) \
         VALUES ($1, 'CLI Plan', 'cli', $2, $3, 'tier2', 999, 9990, 5, 10000, true, NOW(), NOW())",
    )
    .bind(plan_id)
    .bind(product_id)
    .bind(format!("{product_slug}_cli"))
    .execute(pool)
    .await
    .expect("seed plan");

    let license_id = Uuid::new_v4();
    let plaintext = format!(
        "saw_{tenant}_{product_slug}_test_{}_abcd",
        Uuid::new_v4().simple()
    );
    let key_hash = License::hash_plaintext(&plaintext);
    let now = Utc::now();
    sqlx::query(
        "INSERT INTO licenses (id, tenant_id, key_hash, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at) \
         VALUES ($1, $2, $3, $4, $5, 'active', $6, $7, 5, 0, $6, $6)",
    )
    .bind(license_id)
    .bind(tenant)
    .bind(&key_hash)
    .bind(product_id)
    .bind(plan_id)
    .bind(now)
    .bind(now + Duration::days(365))
    .execute(pool)
    .await
    .expect("seed license");

    (product_id, plan_id, license_id, plaintext)
}

fn run_with_stdin(args: &[&str], stdin_input: &str) -> (i32, String, String) {
    run_with_env(args, stdin_input, &[])
}

fn run_with_env(
    args: &[&str],
    stdin_input: &str,
    extra_env: &[(&str, &str)],
) -> (i32, String, String) {
    let mut child = Command::new(SAWABONA_BIN)
        .args(args)
        .envs(extra_env.iter().copied())
        // Config::from_env reads `config/<ENVIRONMENT>.toml` RELATIVE TO THE
        // CWD, and cargo runs integration tests from the crate dir — where no
        // such file exists, so every required field the env does not supply
        // (max_connections, ...) makes the binary exit on a ConfigError before
        // it reaches the command. Run it from the workspace root, the way an
        // operator does.
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/.."))
        .env("SAWABONA_DATABASE__URL", db_url())
        // The binary's Config::from_env loads .env via dotenvy; an
        // unrelated stripe / oidc setup there shouldn't matter for
        // license commands, but keep the door explicit.
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sawabona binary");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        stdin
            .write_all(stdin_input.as_bytes())
            .expect("write stdin");
    }

    let out = child.wait_with_output().expect("wait child");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

// ── rotate-key ──────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn cli_rotate_key_happy_path() {
    let pool = pool().await;
    let (_product_id, _plan_id, license_id, old_plaintext) =
        seed_fixture(&pool, "deftnt", "cli").await;

    let (code, stdout, stderr) = run_with_stdin(
        &["license", "rotate-key", "--key", &old_plaintext, "--yes"],
        "",
    );
    assert_eq!(
        code, 0,
        "rotate-key must exit 0 (stderr={stderr}, stdout={stdout})"
    );
    assert!(
        stdout.contains("rotated successfully") || stdout.contains("New Key"),
        "stdout must announce the rotation. got:\n{stdout}"
    );

    // DB: old hash tombstoned.
    let old_hash = License::hash_plaintext(&old_plaintext);
    let tombstoned: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM revoked_keys WHERE key_hash = $1")
            .bind(&old_hash)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(tombstoned.0, 1, "old hash must be tombstoned");

    // DB: license now has a different key_hash.
    let row: (String,) = sqlx::query_as("SELECT key_hash FROM licenses WHERE id = $1")
        .bind(license_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_ne!(row.0, old_hash, "license.key_hash must have changed");

    // ...and the licence is STILL ACTIVE. A rotation that leaves the row
    // revoked has tombstoned the old key without giving the customer a working
    // one — both keys dead. This assertion exists because a refactor once
    // replaced the rotation with a revocation: every check above still passed
    // (the old hash WAS tombstoned, the key_hash DID change) and only the
    // status told the difference.
    let status: (String,) = sqlx::query_as("SELECT status::text FROM licenses WHERE id = $1")
        .bind(license_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        status.0.to_lowercase(),
        "active",
        "a rotated licence must stay active — a revoked one leaves the customer \
         with no working key"
    );
}

#[tokio::test]
#[serial]
async fn cli_rotate_key_preserves_tenant_in_new_key() {
    // Regression cover for the latent bug fixed in 7ca50e0: rotate
    // used to pass None for tenant_slug to generate_license_key,
    // silently coercing the new key's {tenant} segment to
    // config.license.default_tenant. After the fix, the new key
    // segment must match the row's actual tenant_id.
    let pool = pool().await;
    let tenant = "weird-tenant-not-default";
    let (_p, _pl, _lid, old_plaintext) = seed_fixture(&pool, tenant, "cli").await;

    let (code, stdout, _stderr) = run_with_stdin(
        &["license", "rotate-key", "--key", &old_plaintext, "--yes"],
        "",
    );
    assert_eq!(code, 0);

    // Pull the new key out of stdout.
    // It's printed on a "New Key: <plaintext>" line. Be lax about
    // colour codes since `owo_colors` may emit ANSI when the test
    // terminal supports them.
    let new_key_line = stdout
        .lines()
        .find(|l| l.contains("New Key"))
        .unwrap_or_else(|| panic!("no 'New Key' line in stdout:\n{stdout}"));
    let segments: Vec<&str> = new_key_line.split('_').collect();
    assert!(
        segments.iter().any(|s| s.contains(tenant)),
        "new key must embed the source tenant segment '{tenant}'. got: {new_key_line}"
    );
}

// ── transfer ────────────────────────────────────────────────────────────────

#[tokio::test]
#[serial]
async fn cli_transfer_via_from_id_happy_path() {
    let pool = pool().await;
    let (_p, _pl, license_id, _plain) = seed_fixture(&pool, "deftnt", "cli").await;
    let to_tenant = "destination-tenant-cli";

    let (code, stdout, stderr) = run_with_stdin(
        &[
            "license",
            "transfer",
            "--from-id",
            &license_id.to_string(),
            "--to-tenant",
            to_tenant,
            "--yes",
        ],
        "",
    );
    assert_eq!(
        code, 0,
        "transfer must exit 0 (stderr={stderr}, stdout={stdout})"
    );
    assert!(
        stdout.contains("transferred successfully") || stdout.contains("New Key"),
        "stdout must confirm transfer. got:\n{stdout}"
    );

    // DB: source flipped to revoked, new license materialised under
    // the destination tenant.
    let src_status: (String,) = sqlx::query_as("SELECT status::text FROM licenses WHERE id = $1")
        .bind(license_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(src_status.0, "revoked");

    let dst_count: (i64,) =
        sqlx::query_as("SELECT COUNT(*) FROM licenses WHERE tenant_id = $1 AND status = 'active'")
            .bind(to_tenant)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        dst_count.0, 1,
        "exactly one new active license under destination"
    );

    // The KEY must also carry the destination tenant, not just the row.
    // validate_license cross-checks the stored tenant_id against the `{tenant}`
    // segment embedded in the key, so a key minted under the SOURCE tenant
    // would produce a license that looks correct in the database and fails
    // every validation. The row assertion above cannot see that.
    assert!(
        stdout.contains(&format!("_{to_tenant}_")),
        "the new key must embed the destination tenant. stdout:\n{stdout}"
    );
}

#[tokio::test]
#[serial]
async fn cli_transfer_xor_from_key_and_from_id_rejected() {
    // clap's conflicts_with should make the binary exit non-zero
    // before any DB work happens.
    let pool = pool().await;
    let (_p, _pl, license_id, plaintext) = seed_fixture(&pool, "deftnt", "cli").await;

    let (code, stdout, stderr) = run_with_stdin(
        &[
            "license",
            "transfer",
            "--from-key",
            &plaintext,
            "--from-id",
            &license_id.to_string(),
            "--to-tenant",
            "x",
        ],
        "y\n",
    );
    assert_ne!(
        code, 0,
        "XOR violation must fail (stdout={stdout}, stderr={stderr})"
    );
    let combined = format!("{stdout}{stderr}");
    assert!(
        combined.to_lowercase().contains("cannot be used")
            || combined.to_lowercase().contains("conflicts")
            || combined.contains("--from-id"),
        "clap should explain the conflict. got: {combined}"
    );
}

#[tokio::test]
#[serial]
async fn cli_transfer_unknown_id_errors() {
    let pool = pool().await;
    seed_fixture(&pool, "deftnt", "cli").await;

    let bogus = Uuid::new_v4();
    let (code, _stdout, stderr) = run_with_stdin(
        &[
            "license",
            "transfer",
            "--from-id",
            &bogus.to_string(),
            "--to-tenant",
            "x",
        ],
        "y\n",
    );
    assert_ne!(code, 0, "unknown id must fail");
    assert!(
        stderr.to_lowercase().contains("not found") || stderr.contains(&bogus.to_string()),
        "error must mention the missing license. stderr:\n{stderr}"
    );
}

/// The key's environment is the SOURCE licence's, not the server's.
///
/// The command took it from `server.environment`: a live licence transferred
/// from a development configuration got a test key, and a test licence
/// transferred on the production configuration a live one. Driven here on the
/// development configuration, which starts without production secrets; the
/// core and route tests cover the source environment in both directions.
#[tokio::test]
#[serial]
async fn cli_transfer_keys_follow_the_source_licence_environment() {
    let pool = pool().await;
    for (environment, server) in [("test", "development"), ("live", "development")] {
        let (_p, _pl, license_id, _plain) = seed_fixture(&pool, "deftnt", "cli").await;
        sqlx::query("UPDATE licenses SET environment = $2 WHERE id = $1")
            .bind(license_id)
            .bind(environment)
            .execute(&pool)
            .await
            .unwrap();
        let to_tenant = format!("dest-{environment}");

        let (code, stdout, stderr) = run_with_env(
            &[
                "license",
                "transfer",
                "--from-id",
                &license_id.to_string(),
                "--to-tenant",
                &to_tenant,
                "--yes",
            ],
            "",
            &[("SAWABONA_SERVER__ENVIRONMENT", server)],
        );

        assert_eq!(code, 0, "stderr={stderr}\nstdout={stdout}");
        let key_line = stdout
            .lines()
            .find(|l| l.contains("New Key"))
            .unwrap_or_else(|| panic!("no New Key line:\n{stdout}"));
        assert!(
            key_line.contains(&format!("_{environment}_")),
            "a {environment} licence transferred under a {server} configuration: {key_line}"
        );
    }
}

/// A destination that cannot be a tenant is refused by the command, and the
/// licence is left active.
#[tokio::test]
#[serial]
async fn cli_transfer_refuses_a_malformed_destination() {
    let pool = pool().await;
    let (_p, _pl, license_id, _plain) = seed_fixture(&pool, "deftnt", "cli").await;

    for bad in ["acme_corp", "acme corp", "   "] {
        let (code, stdout, stderr) = run_with_stdin(
            &[
                "license",
                "transfer",
                "--from-id",
                &license_id.to_string(),
                "--to-tenant",
                bad,
                "--yes",
            ],
            "",
        );
        assert_ne!(
            code, 0,
            "{bad:?} must be refused. stdout={stdout} stderr={stderr}"
        );
    }
    let status: (String,) = sqlx::query_as("SELECT status::text FROM licenses WHERE id = $1")
        .bind(license_id)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(status.0, "active");
}
