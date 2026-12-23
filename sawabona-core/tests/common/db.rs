//! Database test utilities with testcontainers support
//!
//! This module provides utilities for setting up and tearing down test databases.
//! Supports both environment-based configuration and testcontainers for isolation.
#![allow(dead_code)]

use sawabona_core::db::run_migrations;
use sqlx::{postgres::PgPoolOptions, PgPool};
use std::sync::Arc;

/// Test database wrapper for isolated database tests
pub struct TestDatabase {
    pool: Arc<PgPool>,
    connection_string: String,
}

/// Refuse to run against a database whose name does not say it is disposable.
///
/// `setup()` truncates every table in the schema. The default pointed at
/// `sawabona` — the development database — and `db` resolves to the same
/// PostgreSQL as `localhost`, so a plain `cargo test` emptied it: licences,
/// products, audit trail, all of it, with nothing asked and nothing warned.
///
/// The name is the only signal available here. A connection string says
/// nothing about whether the data behind it matters, so the convention has to
/// carry it: a database these tests may destroy has "test" in its name.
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
        "refusing to TRUNCATE every table of database {name:?}: these tests \
         destroy the whole schema, so they only run against a database whose \
         name says it is disposable. Create one (`createdb sawabona_test`) and \
         point SAWABONA_DATABASE__URL at it, or leave it unset for the default."
    );
}

/// Split a connection string into everything before the database name, the
/// name itself, and any `?query` that followed it.
fn split_url(url: &str) -> (&str, &str, &str) {
    let cut = url.rfind('/').map(|i| i + 1).unwrap_or(0);
    let (prefix, rest) = url.split_at(cut);
    match rest.find('?') {
        Some(q) => (prefix, &rest[..q], &rest[q..]),
        None => (prefix, rest, ""),
    }
}

/// The database THIS TEST BINARY may use, derived from the configured one.
///
/// Cargo runs test binaries concurrently and these tests `TRUNCATE` every
/// table, so pointing them all at one database makes them empty it under each
/// other. The failures name a foreign key or a count and the cause is two
/// binaries sharing a database — a red that describes nothing, which teaches
/// people to rerun rather than read.
///
/// `#[serial]` cannot fix it: it serialises within one binary, and this is
/// across them. Naming a database per checkout (see CONTRIBUTING.md) cannot
/// either: that separates two *runs*, and this is one run with forty binaries
/// in it. The two compose —
///
///   sawabona_test_alice                             per checkout
///   sawabona_test_alice_license_validation_integr…  per binary, from here
///
/// so a name set by hand keeps working and gains isolation inside the run.
fn per_binary_name(base_name: &str) -> String {
    // "license_validation_integration-84335ee7e05d04fa" → the part before the
    // hash cargo appends, so the database name is stable across rebuilds.
    let stem = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "unknown".to_string());
    let binary = stem.rsplit_once('-').map(|(head, _)| head).unwrap_or(&stem);
    let binary: String = binary
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();

    let name = format!("{base_name}_{binary}");
    // PostgreSQL truncates identifiers at 63 bytes, which would silently merge
    // two long binary names into one database — the very collision this
    // function exists to prevent. Fold the tail into a short digest instead.
    if name.len() <= 63 {
        return name;
    }
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    name.hash(&mut h);
    let digest = format!("{:x}", h.finish());
    format!("{}_{}", &name[..63 - 1 - digest.len()], digest)
}

/// Create the database if it is not there yet.
///
/// Returns false when it could not be created — the caller then falls back to
/// the shared database, and says so on stderr. A silent fallback would put the
/// binaries back on one database while the code claimed they were separated,
/// which is worse than never having tried.
async fn ensure_database(admin_url: &str, name: &str) -> bool {
    let admin = match PgPoolOptions::new()
        .max_connections(1)
        .connect(admin_url)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            eprintln!("per-binary database: cannot reach {admin_url}: {e}");
            return false;
        }
    };
    let exists: Result<Option<(i32,)>, _> =
        sqlx::query_as("SELECT 1 FROM pg_database WHERE datname = $1")
            .bind(name)
            .fetch_optional(&admin)
            .await;
    match exists {
        Ok(Some(_)) => return true,
        Ok(None) => {}
        Err(e) => {
            eprintln!("per-binary database: cannot read pg_database: {e}");
            return false;
        }
    }
    // A clone of the migrated template, so `setup()`'s migration finds the
    // schema already built instead of building it — tens of seconds per binary,
    // fifty binaries, on every fresh server (CI's, a disposable one).
    match super::template::clone_into(admin_url, name).await {
        Ok(()) => return true,
        Err(e) => eprintln!("per-binary database: {e}; creating it empty instead"),
    }
    // CREATE DATABASE takes no parameters, and the name is derived from this
    // binary's own filename — not from anything a caller supplies.
    if let Err(e) = sqlx::query(&format!(r#"CREATE DATABASE "{name}""#))
        .execute(&admin)
        .await
    {
        eprintln!(
            "per-binary database: could not create {name:?} ({e}); \
             falling back to the shared database, so this binary can be \
             emptied mid-test by another one"
        );
        return false;
    }
    true
}

/// Migrations run once per process, not once per test.
///
/// `setup()` is called by every test, and used to re-run the whole migration
/// set each time: 29 `CREATE TABLE IF NOT EXISTS` and their indexes, fourteen
/// times over in one binary. `license_validation_integration` spent 23 minutes
/// preparing its database for 24 assertions.
static MIGRATED: tokio::sync::OnceCell<()> = tokio::sync::OnceCell::const_new();

impl TestDatabase {
    /// Create a new test database instance
    ///
    /// Reads DATABASE_URL from environment, falls back to default test database.
    /// Runs migrations automatically on setup.
    pub async fn setup() -> Self {
        // Read connection string from environment or use default
        // Check SAWABONA_DATABASE__URL first (from .env), then DATABASE_URL, then default
        let configured = std::env::var("SAWABONA_DATABASE__URL")
            .or_else(|_| std::env::var("DATABASE_URL"))
            .unwrap_or_else(|_| "postgres://postgres:postgres@db:5432/sawabona_test".to_string());

        assert_disposable(&configured);

        let (prefix, base_name, query) = split_url(&configured);
        let own_name = per_binary_name(base_name);
        let connection_string = if ensure_database(&configured, &own_name).await {
            format!("{prefix}{own_name}{query}")
        } else {
            configured.clone()
        };
        // The derived name still carries the base name, so it still says
        // "test" — but the guard is cheap and the fallback path is not the one
        // that was checked above.
        assert_disposable(&connection_string);

        // Create connection pool with reasonable defaults for testing
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(&connection_string)
            .await
            .expect("Failed to connect to test database. Ensure PostgreSQL is running or set DATABASE_URL.");

        MIGRATED
            .get_or_init(|| async {
                // **Not `let _ =`.** It was, and a migration that failed left
                // a half-built schema behind with nothing said: tests that
                // touched the tables which HAD been created passed, and a
                // function reading one that had not failed with "relation
                // does not exist" — read as a bug in the test, not in the
                // schema it was given.
                //
                // A test database that is not the schema is worse than no
                // test database. Found on 2026-08-27, when the first test
                // ever written for the IP-retention sweep could not run.
                if let Err(err) = Self::run_migrations_internal(&pool).await {
                    panic!(
                        "the test database could not be migrated, so every \
                         test in this binary would run against a schema that \
                         is not ours: {err}"
                    );
                }
            })
            .await;

        let db = Self {
            pool: Arc::new(pool),
            connection_string,
        };

        // Clean up data from previous test runs for isolation
        let _ = db.truncate_all().await;

        db
    }

    /// Get a reference to the connection pool
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// The connection string this database is reachable at.
    ///
    /// For the tests that need a pool of their own — a one-connection pool, say
    /// — rather than the shared one.
    pub fn url(&self) -> &str {
        &self.connection_string
    }

    /// Tear down the test database (close connections cleanly)
    pub async fn teardown(&self) {
        self.pool.close().await;
    }

    /// Run migrations on the test database
    pub async fn run_migrations(&self) -> Result<(), sqlx::Error> {
        Self::run_migrations_internal(&self.pool)
            .await
            .map_err(|e| sqlx::Error::Configuration(format!("Migration error: {:?}", e).into()))
    }

    /// Internal migration runner
    async fn run_migrations_internal(pool: &PgPool) -> Result<(), Box<dyn std::error::Error>> {
        // Run manual migrations from sawabona_core::db::migrations
        match run_migrations(pool).await {
            Ok(_) => {
                tracing::info!("Migrations completed successfully");
                Ok(())
            }
            Err(e) => {
                tracing::warn!("Migration error: {:?}", e);
                Err(Box::new(e))
            }
        }
    }

    /// Clean up all data from the test database (truncate all tables)
    pub async fn cleanup(&self) -> Result<(), sqlx::Error> {
        self.truncate_all().await
    }

    /// Truncate all tables for test isolation.
    ///
    /// Excludes provider configuration tables (`*_config`) since those hold
    /// server-level config seeded on startup, not per-test data.
    pub async fn truncate_all(&self) -> Result<(), sqlx::Error> {
        let pool = self.pool();

        // Tables that hold server configuration — never truncate these.
        //
        // Because they survive, they carry state between runs, and their
        // secrets are ciphertext bound to whatever `SAWABONA_ENCRYPTION_KEY`
        // was set when the row was written. Run once with one key and again
        // with another — which any run that generates a random key does — and
        // the row stays, in the right *format*, undecryptable. The engine then
        // answers 500 to every webhook with
        // `Failed to decrypt webhook secret: aead::Error`, and the tests that
        // assert 401 fail for a reason nothing in them mentions.
        //
        // If that happens: `DELETE FROM stripe_config;` and restart the engine,
        // which reseeds from the current key.
        let config_tables: &[&str] = &[
            "stripe_config",
            "flutterwave_config",
            "paypal_config",
            "paddle_config",
            "mollie_config",
        ];

        // Get all table names from public schema
        let tables: Vec<(String,)> = sqlx::query_as(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename",
        )
        .fetch_all(pool)
        .await?;

        // **`DELETE`, not `TRUNCATE`.**
        //
        // Measured on this container: `TRUNCATE` of the 34 tables took 22
        // SECONDS, and truncating a single one with `CASCADE` took 11 — it
        // pulls in every table with a foreign key to it, and each one costs a
        // new relation file and a sync. Multiplied by one call per test, that
        // was the whole cost of the suite: 39 tests in fourteen minutes, of
        // which fourteen minutes was emptying tables that were already empty.
        //
        // The same reset with `DELETE` takes 84 MILLISECONDS. Rows are what
        // these tests leave behind, and there are never many; deleting them is
        // cheap, and nothing about the files changes.
        //
        // Foreign keys are switched off for the session rather than deleting in
        // dependency order — the order is what a topological sort of
        // `pg_constraint` would have to compute, and getting it wrong leaves
        // rows behind silently. It needs a privileged role; where the tests run
        // as one that cannot, the old wholesale `TRUNCATE` still works, slowly.
        let targets: Vec<String> = tables
            .into_iter()
            .map(|(t,)| t)
            .filter(|t| !config_tables.contains(&t.as_str()))
            .map(|t| format!("\"{t}\""))
            .collect();

        if targets.is_empty() {
            return Ok(());
        }

        let deletes = targets
            .iter()
            .map(|t| format!("DELETE FROM {t};"))
            .collect::<Vec<_>>()
            .join(" ");
        let fast = sqlx::raw_sql(&format!(
            "SET session_replication_role = replica; {deletes} \
             SET session_replication_role = origin;"
        ))
        .execute(pool)
        .await;
        if fast.is_ok() {
            return Ok(());
        }

        sqlx::query(&format!("TRUNCATE TABLE {} CASCADE", targets.join(", ")))
            .execute(pool)
            .await?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serial_test::serial;

    // These self-tests run migrations + `truncate_all` on the SHARED test DB.
    // Every integration-test binary that does `mod common;` compiles them in, so
    // without `#[serial]` they race the binary's own `#[serial]` DB tests —
    // truncating tables or DDL-altering mid-query (FK violations / deadlocks).
    // Serialize them with the rest.
    #[tokio::test]
    #[serial]
    async fn test_database_setup() {
        let db = TestDatabase::setup().await;
        assert!(db.pool().acquire().await.is_ok());
        db.teardown().await;
    }

    #[tokio::test]
    #[serial]
    async fn test_database_cleanup() {
        let db = TestDatabase::setup().await;
        // Cleanup should succeed even if tables don't exist
        let result = db.cleanup().await;
        assert!(result.is_ok());
        db.teardown().await;
    }
}
