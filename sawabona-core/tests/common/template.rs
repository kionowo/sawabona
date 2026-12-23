//! One migrated database, cloned for every test that needs a fresh schema.
//!
//! **Never run the migrations for each test.** A full schema build takes tens
//! of seconds; `schema_drift_refuses_startup` did one per case, 38 of them,
//! and spent a quarter of an hour building schemas for assertions that take
//! milliseconds. `CREATE DATABASE … TEMPLATE …` is a file copy.
//!
//! The template is named after the migrations it was built from — a digest of
//! `migrations.rs` and `schema_contract.txt` — so a change to them builds a new
//! one, and an unchanged tree reuses the last one, across runs and across test
//! binaries. Building is serialised on the server with an advisory lock and
//! published by a rename, so no test ever clones a half-built schema.
//!
//! Shared by `sawabona-core`'s harness (`common/db.rs`) and, through
//! `#[path]`, by `sawabona-api/tests/schema_drift_refuses_startup.rs`.
#![allow(dead_code)]

use sha2::{Digest, Sha256};
use sqlx::{Connection, Executor, PgConnection, PgPool};

/// Advisory-lock key for building a template ("sawtpl").
const LOCK_KEY: i64 = 0x7361_7774_706c;
/// Every template starts with this, which is what makes an old one findable.
const PREFIX: &str = "sawabona_test_tmpl_";

/// The template for the migrations in THIS tree.
pub fn template_name() -> String {
    let mut digest = Sha256::new();
    digest.update(include_str!("../../src/db/migrations.rs"));
    digest.update(include_str!("../../src/db/schema_contract.txt"));
    let hex: String = digest.finalize()[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("{PREFIX}{hex}")
}

/// `url` with its database name replaced, keeping user, host, port and query.
pub fn sibling_url(url: &str, name: &str) -> String {
    let cut = url.rfind('/').map(|i| i + 1).unwrap_or(0);
    let (prefix, rest) = url.split_at(cut);
    let query = rest.find('?').map(|q| &rest[q..]).unwrap_or("");
    format!("{prefix}{name}{query}")
}

/// The template's name, built once per process if the server lacks it.
///
/// `admin_url` is any database on the server the tests may connect to — the
/// configured test database.
pub async fn ensure_template(admin_url: &str) -> Result<String, String> {
    static READY: tokio::sync::OnceCell<String> = tokio::sync::OnceCell::const_new();
    READY.get_or_try_init(|| build(admin_url)).await.cloned()
}

async fn build(admin_url: &str) -> Result<String, String> {
    let name = template_name();
    let mut conn = PgConnection::connect(admin_url)
        .await
        .map_err(|e| format!("template: cannot reach {admin_url}: {e}"))?;
    sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(LOCK_KEY)
        .execute(&mut conn)
        .await
        .map_err(|e| format!("template: lock: {e}"))?;

    let built = build_locked(&mut conn, admin_url, &name).await;

    let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
        .bind(LOCK_KEY)
        .execute(&mut conn)
        .await;
    built.map(|()| name)
}

async fn build_locked(conn: &mut PgConnection, admin_url: &str, name: &str) -> Result<(), String> {
    let exists: Option<(i32,)> = sqlx::query_as("SELECT 1 FROM pg_database WHERE datname = $1")
        .bind(name)
        .fetch_optional(&mut *conn)
        .await
        .map_err(|e| format!("template: read pg_database: {e}"))?;
    if exists.is_some() {
        return Ok(());
    }

    // Built under another name and renamed when complete: a clone can never
    // copy a schema the migrations are still writing.
    let building = format!("{name}_new");
    let _ = conn
        .execute(format!(r#"DROP DATABASE IF EXISTS "{building}" WITH (FORCE)"#).as_str())
        .await;
    conn.execute(format!(r#"CREATE DATABASE "{building}""#).as_str())
        .await
        .map_err(|e| format!("template: create {building}: {e}"))?;
    let pool = PgPool::connect(&sibling_url(admin_url, &building))
        .await
        .map_err(|e| format!("template: connect {building}: {e}"))?;
    let migrated = sawabona_core::db::run_migrations(&pool).await;
    pool.close().await;
    migrated.map_err(|e| format!("template: migrate {building}: {e}"))?;
    conn.execute(format!(r#"ALTER DATABASE "{building}" RENAME TO "{name}""#).as_str())
        .await
        .map_err(|e| format!("template: publish {name}: {e}"))?;

    // Templates of older migrations are of no use to this tree. No `FORCE`: a
    // checkout still on those migrations may be cloning one right now, and the
    // drop then simply fails and is left for later.
    let stale: Vec<(String,)> = sqlx::query_as(
        "SELECT datname FROM pg_database WHERE starts_with(datname, $1) AND datname <> $2",
    )
    .bind(PREFIX)
    .bind(name)
    .fetch_all(&mut *conn)
    .await
    .unwrap_or_default();
    for (old,) in stale {
        let _ = conn
            .execute(format!(r#"DROP DATABASE IF EXISTS "{old}""#).as_str())
            .await;
    }
    Ok(())
}

/// Create database `name` as a copy of the migrated template.
pub async fn clone_into(admin_url: &str, name: &str) -> Result<(), String> {
    let template = ensure_template(admin_url).await?;
    // PostgreSQL refuses a clone while another session is connected to the
    // template. Clones in this process take turns; one from another process
    // is retried for a few seconds.
    static CLONING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _turn = CLONING.lock().await;
    let mut conn = PgConnection::connect(admin_url)
        .await
        .map_err(|e| format!("clone: cannot reach {admin_url}: {e}"))?;
    let sql = format!(r#"CREATE DATABASE "{name}" TEMPLATE "{template}""#);
    for attempt in 1..=40 {
        match conn.execute(sql.as_str()).await {
            Ok(_) => return Ok(()),
            Err(e) if attempt < 40 && e.to_string().contains("being accessed by other users") => {
                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
            }
            Err(e) => return Err(format!("clone {name} from {template}: {e}")),
        }
    }
    unreachable!("the loop returns on its last attempt")
}
