//! A build that cannot serve its own routes must not become the running one.
//!
//! With `auto_migrate=false` the server assumes the schema is already current
//! and checks the assumption. Until 2026-09-18 the check only wrote a log line:
//! `init` carried on, the process listened, `/health` answered 200, and the
//! platform retired the previous image. That is how eight missing tables and a
//! missing column reached production and stayed there — nothing was down, and
//! every route that touched them answered 500.
//!
//! These drive the real `init`, because the decision lives there and a
//! predicate that is right does not prove a caller acts on it.
//!
//! Runs against the PostgreSQL named by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here. The
//! "behind" case needs a schema nobody has migrated, so it creates a scratch
//! database of its own and drops it again.

mod common;
// One migrated template per migration set, cloned for each case: see the file.
#[path = "../../sawabona-core/tests/common/template.rs"]
mod template;

use sawabona_api::init;
use sawabona_core::config::Config;
use sqlx::{Connection, Executor, PgConnection, PgPool};

/// The configured database, with migrations left to `sawabona db migrate` —
/// the production posture, and the only one where the check runs at all.
fn config_for(url: &str) -> Config {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    config.database.url = url.to_string();
    config.database.auto_migrate = false;
    // Two seconds, not thirty: the unreachable case is meant to fail fast.
    config.database.connection_timeout = 2;
    config
}

fn configured_url() -> String {
    let config = Config::from_env().unwrap_or_else(|_| Config::default());
    let url = std::env::var("DATABASE_URL")
        .or_else(|_| std::env::var("SAWABONA_DATABASE__URL"))
        .unwrap_or(config.database.url);
    common::assert_disposable(&url);
    url
}

/// `<configured database>` with its name replaced, keeping user, host and port.
fn sibling_url(base: &str, name: &str) -> String {
    let (prefix, _) = base.rsplit_once('/').expect("a url with a database name");
    format!("{prefix}/{name}")
}

#[tokio::test]
async fn a_current_schema_starts() {
    let url = configured_url();
    // The configured test database is migrated by the rest of the suite; if it
    // were not, every other test here would already be failing.
    let state = init(config_for(&url)).await;
    assert!(
        state.is_ok(),
        "a current schema was refused: {:?}",
        state.err().map(|e| e.to_string())
    );
}

#[tokio::test]
async fn a_schema_behind_the_build_refuses_to_start() {
    let url = configured_url();
    let scratch = format!("sawabona_test_drift_{}", uuid::Uuid::new_v4().simple());

    // An empty database: every required object is absent, which is the
    // extreme of the same condition as one missing column.
    let mut admin = PgConnection::connect(&url).await.expect("connect");
    admin
        .execute(format!(r#"CREATE DATABASE "{scratch}""#).as_str())
        .await
        .expect("create scratch database");

    let scratch_url = sibling_url(&url, &scratch);
    let outcome = init(config_for(&scratch_url)).await;

    // Drop it before asserting, so a failed assertion does not leave the
    // database behind. `WITH (FORCE)` because `init` may hold a pool open on
    // the success path.
    let _ = admin
        .execute(format!(r#"DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)"#).as_str())
        .await;

    let err = match outcome {
        Ok(_) => panic!(
            "a database with none of this build's tables produced a running \
             AppState — the health check would then answer 200 and the \
             platform would retire the image that worked"
        ),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("behind this build"),
        "the refusal does not say what is wrong: {err}"
    );
    // An EMPTY database is missing every table, so the refusal names the first
    // twenty and counts the rest — forty names is a wall rather than a message,
    // and the answer here is "run every migration" whichever one you read.
    // Naming a SPECIFIC missing object is what the two targeted tests below
    // assert, where it is the thing that matters.
    assert!(
        err.contains("public."),
        "the refusal names no object at all: {err}"
    );
    assert!(
        err.contains("and ") && err.contains("more"),
        "the refusal does not say how many it left out, so a reader cannot tell \
         a truncated list from a complete one: {err}"
    );
    assert!(
        err.contains("sawabona db migrate"),
        "the refusal does not say how to fix it: {err}"
    );
}

#[tokio::test]
async fn an_unreachable_database_refuses_to_start() {
    // A port nothing listens on, on the loopback: no DNS, no waiting for a
    // remote timeout.
    let outcome = init(config_for(
        "postgres://postgres:postgres@127.0.0.1:1/sawabona_test_nothing_here",
    ))
    .await;
    assert!(
        outcome.is_err(),
        "an unreachable database produced a running AppState"
    );
}

/// There is no `AppState` to serve `/health` from once the schema is behind,
/// and that is the whole point.
///
/// `/health` reads `state.config` and a live database handle. A readiness
/// endpoint cannot be the thing that catches a schema mismatch, because by the
/// time anything can call it the process is already the running version and the
/// image that worked has been retired. The refusal has to come from `init`, and
/// this asserts the shape that makes it impossible to get one without the
/// other: `init` returns `AppState` or an error, never a degraded state.
#[tokio::test]
async fn a_refused_start_yields_no_state_to_serve_health_from() {
    let outcome = init(config_for(
        "postgres://postgres:postgres@127.0.0.1:1/sawabona_test_nothing_here",
    ))
    .await;
    assert!(
        outcome.is_err(),
        "init handed back a state after refusing — /health would answer 200"
    );
}

// ── The contract, and that it is complete ───────────────────────────────
//
// The probe used to check eight objects somebody had picked out of one
// release's work — so a migration that added a ninth was not covered, and the
// deploy that shipped it went green. And each check ended in
// `.unwrap_or(true)`: a query that could not run reported the object as
// PRESENT, so a probe refused by permissions answered "the schema is fine".

/// The contract file, as a set of lines.
fn contract_lines() -> std::collections::BTreeSet<String> {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../sawabona-core/src/db/schema_contract.txt"
    ))
    .expect("read the contract")
    .lines()
    .map(str::trim)
    .filter(|l| !l.is_empty() && !l.starts_with('#'))
    .map(str::to_string)
    .collect()
}

/// A migrated database of this test's own, dropped when the guard is dropped.
///
/// A clone of the migrated template, not a fresh migration: running every
/// migration for each of these cases spent a quarter of an hour on schema
/// builds. Each case still gets a database of its own to break.
///
/// At most [`LIVE_SCRATCHES`] at a time. Each case starts a real engine, whose
/// pool takes up to ten connections, and PostgreSQL accepts a hundred by
/// default. While every case spent half a minute migrating, few overlapped; a
/// clone takes a moment, so all of them did, and a case could be refused with
/// "too many clients" instead of the refusal it asserts.
struct Scratch {
    admin: PgConnection,
    name: String,
    url: String,
    _slot: tokio::sync::SemaphorePermit<'static>,
}

const LIVE_SCRATCHES: usize = 4;
static SCRATCH_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(LIVE_SCRATCHES);

impl Scratch {
    async fn migrated() -> Scratch {
        let slot = SCRATCH_SLOTS
            .acquire()
            .await
            .expect("the semaphore is never closed");
        let base = configured_url();
        let name = format!("sawabona_test_contract_{}", uuid::Uuid::new_v4().simple());
        template::clone_into(&base, &name)
            .await
            .expect("clone the migrated template");
        let admin = PgConnection::connect(&base).await.expect("connect");
        let url = sibling_url(&base, &name);
        Scratch {
            admin,
            name,
            url,
            _slot: slot,
        }
    }

    async fn pool(&self) -> PgPool {
        PgPool::connect(&self.url).await.expect("scratch pool")
    }

    async fn execute(&self, sql: &str) {
        let pool = self.pool().await;
        sqlx::query(sql).execute(&pool).await.expect("scratch ddl");
        pool.close().await;
    }

    async fn drop_it(mut self) {
        let name = self.name.clone();
        let _ = self
            .admin
            .execute(format!(r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#).as_str())
            .await;
    }
}

/// The file says exactly what the migrations build — both directions, every
/// class.
///
/// An object listed that the migrations do not create would make every install
/// refuse to start. An object they create that is NOT listed is the hole this
/// replaces: unchecked, so a deploy shipping it goes green against a database
/// that never got it. It was columns only for a release — a dropped unique
/// index, a dropped audit trigger and a column whose type had changed
/// underneath all started cleanly.
#[tokio::test]
async fn schema_contract_is_complete() {
    let scratch = Scratch::migrated().await;
    let pool = scratch.pool().await;
    let built: std::collections::BTreeSet<String> =
        sawabona_core::db::migrations::schema_inventory(&pool)
            .await
            .expect("read the scratch schema")
            .into_iter()
            .collect();
    pool.close().await;
    scratch.drop_it().await;

    let contract = contract_lines();

    let unbuilt: Vec<&String> = contract.difference(&built).collect();
    assert!(
        unbuilt.is_empty(),
        "the contract lists {} object(s) the migrations do not create, so every \
         install would refuse to start: {:?}",
        unbuilt.len(),
        unbuilt
    );
    let unlisted: Vec<&String> = built.difference(&contract).collect();
    assert!(
        unlisted.is_empty(),
        "the migrations create {} object(s) the contract does not list, so a \
         deploy shipping them would go green against a database that never got \
         them. Regenerate the file — the command is in its header: {:?}",
        unlisted.len(),
        unlisted
    );
}

/// Every class is actually represented, so "both directions" is not a
/// comparison of two empty halves.
#[tokio::test]
async fn the_contract_covers_every_object_class() {
    let contract = contract_lines();
    for class in ["column ", "constraint ", "index ", "trigger ", "function "] {
        let n = contract.iter().filter(|l| l.starts_with(class)).count();
        assert!(
            n > 0,
            "the contract holds no {class:?}lines, so nothing of that kind is \
             checked at boot"
        );
    }
}

/// An object the old eight-item list never mentioned, removed on purpose.
///
/// `licenses.status` is as central as a column gets, and the previous probe
/// would have started happily without it. The refusal has to name it.
#[tokio::test]
async fn a_column_outside_the_old_short_list_is_still_caught() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("ALTER TABLE licenses DROP COLUMN status CASCADE")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    let url = scratch.url.clone();
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("a database missing licenses.status started: {url}"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("public.licenses.status"),
        "the refusal does not name the column that is gone: {err}"
    );
}

/// A whole table, reported once by name rather than forty times by column.
#[tokio::test]
async fn a_missing_table_is_named_once() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("DROP TABLE IF EXISTS webhook_event_logs CASCADE")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("a database missing a whole table started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("public.webhook_event_logs"),
        "the refusal does not name the table: {err}"
    );
    assert_eq!(
        err.matches("public.webhook_event_logs").count(),
        1,
        "a missing table was listed once per column, which nobody can read: {err}"
    );
}

/// A probe that cannot run is not a probe that passed.
///
/// Every check used to end in `.unwrap_or(true)`, so an introspection query
/// that failed reported the object as present. Here the connection is closed
/// under the probe, which is what a dropped connection or a revoked permission
/// looks like from inside it.
#[tokio::test]
async fn a_probe_that_cannot_run_is_not_a_pass() {
    let scratch = Scratch::migrated().await;
    let pool = scratch.pool().await;
    pool.close().await;

    let outcome = sawabona_core::db::migrations::report_missing_schema(&pool).await;
    scratch.drop_it().await;

    assert!(
        outcome.is_err(),
        "a probe that could not query anything reported a healthy schema"
    );
}

// ── The classes beyond columns ──────────────────────────────────────────
//
// For a release the contract was columns only, so all three of these started
// cleanly: the uniqueness that stops a tenant holding two rights for one
// product, the trigger that writes the database's own audit trail, and a
// column whose type had changed underneath the code reading it.

/// Drop the unique index and the engine must not serve.
///
/// `idx_usage_rights_holder` is what makes one right per
/// (tenant, product, environment) true — `grant_or_extend_in_tx` upserts on it.
/// Without it a second grant inserts a second row, and every later read picks
/// one of the two arbitrarily.
#[tokio::test]
async fn a_missing_unique_index_refuses_startup() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("DROP INDEX public.idx_usage_rights_holder")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("a database without idx_usage_rights_holder started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("idx_usage_rights_holder"),
        "the refusal does not name the index: {err}"
    );
}

/// Drop the audit trigger and the engine must not serve.
///
/// `trg_audit_license_change` is the database writing its own record of what
/// happened to a licence. Gone, every write still succeeds and leaves no trace
/// — which is precisely the state the trail exists to make impossible, and it
/// would have been invisible.
#[tokio::test]
async fn a_missing_audit_trigger_refuses_startup() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("DROP TRIGGER trg_audit_license_change ON public.licenses")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("a database without the audit trigger started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("trg_audit_license_change"),
        "the refusal does not name the trigger: {err}"
    );
}

/// Change a column's type and the engine must not serve.
///
/// The column is still there and still named the same, so a contract that held
/// only names would have passed. `usage_rights.environment` widened from
/// `character varying` to `text` is a column the code reads with a different
/// shape than the one it was written against.
#[tokio::test]
async fn an_incompatible_column_definition_refuses_startup() {
    let scratch = Scratch::migrated().await;
    // Not a column of `licenses`: the audit trigger names every one of them, so
    // Postgres refuses to alter any — which is itself the trail doing its job.
    scratch
        .execute(
            "ALTER TABLE public.usage_rights \
             ALTER COLUMN environment TYPE text USING environment::text",
        )
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("a database whose column type had changed started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("usage_rights.environment"),
        "the refusal does not name the column: {err}"
    );
}

/// Dropping a NOT NULL is drift too: the code reads the column as present.
#[tokio::test]
async fn a_relaxed_not_null_refuses_startup() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("ALTER TABLE public.licenses ALTER COLUMN status DROP NOT NULL")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    assert!(
        outcome.is_err(),
        "a database whose NOT NULL had been dropped started"
    );
}

// ── The audit schema, which the runtime role may not read ───────────────
//
// `scripts/sql/01_app_role.sql` gives `sawabona_app` no USAGE on `audit` — that
// is what makes the trail a trail. The first version of this probe read
// `information_schema`, saw nothing there, and reported the whole audit schema
// missing: the engine refused to start on a database that was perfectly
// current, under the exact role the documentation tells an operator to use.

const APP_ROLE: &str = "sawabona_app";
const APP_PASSWORD: &str = "restricted-role-probe-password";

/// `scripts/sql/01_app_role.sql`, applied to a scratch database.
async fn install_restricted_role(scratch: &Scratch) {
    let script = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../scripts/sql/01_app_role.sql"
    ))
    .expect("read 01_app_role.sql");

    // The script is psql's, not a driver's: `\set`, `:DBNAME`, `:app_password`
    // and the closing SELECTs. Substituting the two variables and dropping the
    // meta-commands leaves exactly the grants, which is what is being tested.
    let db = scratch.name.clone();
    let sql = script
        .lines()
        .filter(|l| !l.trim_start().starts_with('\\'))
        .collect::<Vec<_>>()
        .join("\n")
        .replace(":\"DBNAME\"", &format!("\"{db}\""))
        .replace(":app_password", &format!("'{APP_PASSWORD}'"));

    // **One connection, one batch.** A pool put the script's `BEGIN` on one
    // connection and the next statement on another, which then waited forever
    // on the role lock the first was holding — the test hung rather than
    // failed. `execute` on a connection with a multi-statement string uses the
    // simple query protocol, which is what psql does with this file too.
    let mut conn = PgConnection::connect(&scratch.url)
        .await
        .expect("connect to the scratch database");
    conn.execute(sql.as_str()).await.expect("01_app_role.sql");
    conn.close().await.ok();
}

fn as_the_app_role(url: &str) -> String {
    // postgres://user:pass@host/db → the same host and database, other role.
    let after = url.split("://").nth(1).expect("a url");
    let host_and_db = after.split('@').next_back().expect("host");
    format!("postgres://{APP_ROLE}:{APP_PASSWORD}@{host_and_db}")
}

#[tokio::test]
async fn the_documented_restricted_role_starts_on_a_current_schema() {
    let scratch = Scratch::migrated().await;
    install_restricted_role(&scratch).await;
    let app_url = as_the_app_role(&scratch.url);

    // It really cannot look into `audit` — otherwise this test would prove
    // nothing about the path that exists for it.
    let app_pool = sqlx::PgPool::connect(&app_url)
        .await
        .expect("connect as app role");
    let peeked: std::result::Result<(i64,), _> =
        sqlx::query_as("SELECT count(*) FROM audit.license_db_audit")
            .fetch_one(&app_pool)
            .await;
    assert!(
        peeked.is_err(),
        "the restricted role can read the audit table, so the whole posture is \
         gone and this test measures nothing"
    );
    app_pool.close().await;

    let outcome = init(config_for(&app_url)).await;
    scratch.drop_it().await;

    assert!(
        outcome.is_ok(),
        "the engine refused to start under the role its own documentation tells \
         an operator to use: {:?}",
        outcome.err().map(|e| e.to_string())
    );
}

/// And the protected schema is still checked — not merely skipped for a role
/// that cannot see it.
#[tokio::test]
async fn an_absent_audit_object_is_detected_even_by_the_restricted_role() {
    let scratch = Scratch::migrated().await;
    install_restricted_role(&scratch).await;
    // Dropped by the OWNER, which is the only role that could.
    scratch
        .execute("DROP INDEX audit.idx_license_db_audit_time")
        .await;

    let app_url = as_the_app_role(&scratch.url);
    let outcome = init(config_for(&app_url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!(
            "an audit index was gone and the engine started — the exemption for \
             a schema the role cannot read had become a hole"
        ),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("audit"),
        "the refusal does not mention the audit schema: {err}"
    );
    // And it says only that. Which object is missing is not the application
    // role's business, and the message must not become a way to find out.
    assert!(
        !err.contains("idx_license_db_audit_time"),
        "the refusal names an object in a schema the caller may not read: {err}"
    );
}

/// The check itself missing is a schema that is behind, said by name.
#[tokio::test]
async fn an_uninstalled_audit_check_is_reported_rather_than_assumed_ok() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("DROP FUNCTION public.sawabona_audit_schema_ok()")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("the audit check was gone and the engine started anyway"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("sawabona_audit_schema_ok"),
        "the refusal does not name the missing check: {err}"
    );
}

/// The two schemas partition the contract, with nothing in both and nothing in
/// neither.
///
/// `line_is_in` matches on the qualified name, which is the only position every
/// class shares — `column public.t.c`, `index CREATE … ON public.t …`. It reads
/// as fragile, so it is measured: a line that landed in both buckets would be
/// checked twice, and one in neither would be checked never.
#[test]
fn the_contract_splits_cleanly_between_the_two_schemas() {
    let mut both = Vec::new();
    let mut neither = Vec::new();
    for line in contract_lines() {
        match (line.contains("public."), line.contains("audit.")) {
            (true, true) => both.push(line),
            (false, false) => neither.push(line),
            _ => {}
        }
    }
    assert!(both.is_empty(), "checked by both paths: {both:?}");
    assert!(
        neither.is_empty(),
        "checked by no path at all, so absent from a live database goes \
         unnoticed: {neither:?}"
    );
}

// ── Defaults, trigger state, and what a function actually does ──────────
//
// Measured 2026-09-19, before this: disabling the audit trigger, dropping an
// audit column's default and replacing the audit function's body with
// `RETURN NEW` produced a BYTE-IDENTICAL inventory. Every name was still there,
// every type was still right, and the trail recorded nothing while every write
// went on succeeding.

/// An audit column that loses its default.
///
/// `occurred_at` is `DEFAULT now()`, and the trigger inserts without naming it.
/// Drop the default and the column is still there, still `NOT NULL`, still
/// `timestamptz` — and the first audited write fails on a null. The refusal
/// comes from the boolean path, so it says the audit schema and not which
/// column: the application role may not enumerate that schema.
#[tokio::test]
async fn a_removed_audit_column_default_refuses_startup() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("ALTER TABLE audit.license_db_audit ALTER COLUMN occurred_at DROP DEFAULT")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("an audit column lost its default and the engine started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("audit"),
        "the refusal does not mention the audit schema: {err}"
    );
}

/// The same, on a column the runtime role CAN see — so the refusal names it.
#[tokio::test]
async fn a_removed_public_column_default_is_named() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("ALTER TABLE public.usage_rights ALTER COLUMN granted_at DROP DEFAULT")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("a column lost its default and the engine started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("usage_rights.granted_at"),
        "the refusal does not name the column: {err}"
    );
}

/// A trigger that is still there and no longer runs.
///
/// `DISABLE TRIGGER` leaves `pg_trigger` untouched and flips `tgenabled` to
/// 'D'. Nothing errors, nothing is logged, and the database stops writing its
/// own record of what happened to a licence — which is the one thing the trail
/// exists to prevent, arriving in the quietest possible way.
#[tokio::test]
async fn a_disabled_audit_trigger_refuses_startup() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("ALTER TABLE public.licenses DISABLE TRIGGER trg_audit_license_change")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("the audit trigger was disabled and the engine started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("trg_audit_license_change"),
        "the refusal does not name the trigger: {err}"
    );
    assert!(
        err.contains("enabled="),
        "the refusal does not say the state is what differs, so it reads as a \
         missing trigger rather than a silenced one: {err}"
    );
}

/// A trigger rebuilt under the same name, firing on less.
///
/// Same name, same table, same function — but only on INSERT, so every UPDATE
/// and DELETE goes unrecorded. A contract that held names would have passed it.
#[tokio::test]
async fn a_narrowed_audit_trigger_refuses_startup() {
    let scratch = Scratch::migrated().await;
    // Two calls: `execute` sends one statement over the extended protocol,
    // which refuses a batch.
    scratch
        .execute("DROP TRIGGER trg_audit_license_change ON public.licenses")
        .await;
    scratch
        .execute(
            "CREATE TRIGGER trg_audit_license_change AFTER INSERT ON public.licenses \
             FOR EACH ROW EXECUTE FUNCTION sawabona_audit_license_change()",
        )
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("the audit trigger was narrowed to INSERT and the engine started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("trg_audit_license_change"),
        "the refusal does not name the trigger: {err}"
    );
}

/// The function a trigger calls, gutted.
///
/// The trigger is intact and enabled, the function has the same name and the
/// same signature, and its body is `RETURN NEW`. Every write succeeds and
/// nothing is written to the trail.
#[tokio::test]
async fn a_replaced_audit_function_body_refuses_startup() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute(
            "CREATE OR REPLACE FUNCTION public.sawabona_audit_license_change() \
             RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER \
             SET search_path = public, audit, pg_temp \
             AS $gutted$ BEGIN RETURN NEW; END $gutted$",
        )
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("the audit function was emptied and the engine started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("sawabona_audit_license_change"),
        "the refusal does not name the function: {err}"
    );
}

/// A function that stops running as its owner.
///
/// `sawabona_audit_license_change` writes into a schema the caller may not
/// reach. As SECURITY INVOKER it runs as the application role, which has no
/// USAGE on `audit` — so every audited write starts failing outright.
#[tokio::test]
async fn a_function_that_loses_security_definer_refuses_startup() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("ALTER FUNCTION public.sawabona_audit_license_change() SECURITY INVOKER")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("the audit function became SECURITY INVOKER and the engine started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("security=definer"),
        "the refusal does not say which property differs: {err}"
    );
}

/// The check that answers for `audit`, stamped for a different contract.
///
/// Not the body — that is generated from the file the probe reads, and
/// recording it would make the file describe itself. The stamp is a digest of
/// the audit lines the function was built from, so a database whose function
/// predates a change to those lines is caught still answering for the old one.
#[tokio::test]
async fn an_audit_check_stamped_for_another_contract_refuses_startup() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute(
            "COMMENT ON FUNCTION public.sawabona_audit_schema_ok() IS \
             'audit-contract-0000000000000'",
        )
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!(
            "the audit check was built for another contract and the engine \
             started — it would answer true for a schema this build never \
             expected"
        ),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("sawabona_audit_schema_ok"),
        "the refusal does not name the check: {err}"
    );
}

/// The checker replaced with `RETURN true`, everything else preserved.
///
/// This is the bypass the stamp could not see. `CREATE OR REPLACE FUNCTION`
/// keeps the comment, and the replacement declares the same SECURITY DEFINER
/// mode and the same pinned `search_path` — which is everything the contract
/// line records about it. Measured 2026-09-19 before the fix: an audit index
/// dropped, the body replaced, the stamp preserved, and the contract line came
/// back unchanged while the checker answered `true`.
///
/// So the body is compared against the one this build generates, before the
/// answer is read at all.
#[tokio::test]
async fn a_checker_replaced_with_unconditional_success_refuses_startup() {
    let scratch = Scratch::migrated().await;

    // Something real is wrong underneath, so a checker doing its job would say
    // so — the test would pass for the wrong reason without this.
    scratch
        .execute("DROP INDEX audit.idx_license_db_audit_time")
        .await;

    // The stamp, taken from the live function so it is preserved exactly.
    let pool = scratch.pool().await;
    let stamp: String = sqlx::query_scalar(
        "SELECT obj_description(p.oid, 'pg_proc') FROM pg_proc p \
         JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'public' AND p.proname = 'sawabona_audit_schema_ok'",
    )
    .fetch_one(&pool)
    .await
    .expect("read the stamp");
    pool.close().await;

    scratch
        .execute(
            "CREATE OR REPLACE FUNCTION public.sawabona_audit_schema_ok() RETURNS boolean \
             LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp \
             AS $bypass$ BEGIN RETURN true; END $bypass$",
        )
        .await;
    scratch
        .execute(&format!(
            "COMMENT ON FUNCTION public.sawabona_audit_schema_ok() IS $stamp${stamp}$stamp$"
        ))
        .await;

    // Everything the contract line records still matches.
    let pool = scratch.pool().await;
    let (secdef, config, still_stamped): (bool, Option<Vec<String>>, String) = sqlx::query_as(
        "SELECT p.prosecdef, p.proconfig, obj_description(p.oid, 'pg_proc') FROM pg_proc p \
         JOIN pg_namespace n ON n.oid = p.pronamespace \
         WHERE n.nspname = 'public' AND p.proname = 'sawabona_audit_schema_ok'",
    )
    .fetch_one(&pool)
    .await
    .expect("read the replacement");
    let answers: bool = sqlx::query_scalar("SELECT public.sawabona_audit_schema_ok()")
        .fetch_one(&pool)
        .await
        .expect("call the replacement");
    pool.close().await;

    assert!(
        secdef,
        "the replacement is not SECURITY DEFINER; rewrite the test"
    );
    assert_eq!(
        config.unwrap_or_default().join(" "),
        "search_path=pg_catalog, pg_temp",
        "the replacement has another search_path; rewrite the test"
    );
    assert_eq!(
        still_stamped, stamp,
        "the stamp was not preserved; rewrite the test"
    );
    assert!(
        answers,
        "the replacement does not answer true, so it is not the bypass being tested"
    );

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!(
            "the checker was replaced with `RETURN true` and the engine started — \
             the audit schema is unverified and an index really is missing from it"
        ),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("sawabona_audit_schema_ok"),
        "the refusal does not name the checker: {err}"
    );
    assert!(
        err.contains("not the checker this build generates"),
        "the refusal does not say the BODY is what differs, which is the one \
         thing an operator needs to know here: {err}"
    );
    // And still not a word about which audit object is absent: the caller may
    // not enumerate that schema, and a refusal must not become the way to.
    assert!(
        !err.contains("idx_license_db_audit_time"),
        "the refusal names an object in a schema the caller may not read: {err}"
    );
}

/// The same door from the other side: a checker that stops running as its owner.
#[tokio::test]
async fn a_checker_that_loses_security_definer_refuses_startup() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("ALTER FUNCTION public.sawabona_audit_schema_ok() SECURITY INVOKER")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("the checker became SECURITY INVOKER and the engine started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("SECURITY DEFINER"),
        "the refusal does not say what changed: {err}"
    );
}

/// An unpinned `search_path` on a definer function is a name the caller chooses.
#[tokio::test]
async fn a_checker_with_an_unpinned_search_path_refuses_startup() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("ALTER FUNCTION public.sawabona_audit_schema_ok() RESET search_path")
        .await;

    let outcome = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    let err = match outcome {
        Ok(_) => panic!("the checker lost its pinned search_path and the engine started"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("search_path"),
        "the refusal does not say what changed: {err}"
    );
}

/// The foreign keys production lost (2026-10-06), in `restore_lost_foreign_keys`.
const LOST_KEYS: &[(&str, &str)] = &[
    (
        "flutterwave_product_mappings",
        "flutterwave_product_mappings_product_id_fkey",
    ),
    ("license_purchases", "license_purchases_license_id_fkey"),
    (
        "license_subscriptions",
        "license_subscriptions_license_id_fkey",
    ),
    (
        "mollie_product_mappings",
        "mollie_product_mappings_product_id_fkey",
    ),
    (
        "paddle_product_mappings",
        "paddle_product_mappings_product_id_fkey",
    ),
    (
        "pending_license_keys",
        "pending_license_keys_license_id_fkey",
    ),
    ("plan_revisions", "plan_revisions_plan_id_fkey"),
    (
        "product_plan_schemas",
        "product_plan_schemas_product_id_fkey",
    ),
    (
        "quota_consumption_events",
        "quota_consumption_events_license_id_fkey",
    ),
    (
        "quota_consumption_events",
        "quota_consumption_events_plan_id_fkey",
    ),
    (
        "stripe_product_mappings",
        "stripe_product_mappings_product_id_fkey",
    ),
    (
        "unattributed_licenses",
        "unattributed_licenses_license_id_fkey",
    ),
    ("webhook_endpoints", "webhook_endpoints_product_id_fkey"),
];

/// A database whose tables outlived their foreign keys is brought back to the
/// contract by `db migrate`, and an orphan the cascade would have removed goes.
///
/// Production had every one of these tables and none of these keys. Each key
/// was declared only inline in `CREATE TABLE IF NOT EXISTS`, so no migration
/// could restore it, and every build after the boot probe refused to start.
#[tokio::test]
async fn migrating_restores_foreign_keys_a_database_lost() {
    let scratch = Scratch::migrated().await;
    for (table, key) in LOST_KEYS {
        scratch
            .execute(&format!("ALTER TABLE public.{table} DROP CONSTRAINT {key}"))
            .await;
    }
    // A schema row for a product that no longer exists: the cascade the key
    // declares would have taken it with its product.
    scratch
        .execute(
            "INSERT INTO product_plan_schemas (product_id, schema_version, schema_json) \
             VALUES (gen_random_uuid(), 1, '{}'::jsonb)",
        )
        .await;

    let pool = scratch.pool().await;
    let before: std::collections::BTreeSet<String> =
        sawabona_core::db::migrations::schema_inventory(&pool)
            .await
            .expect("read")
            .into_iter()
            .collect();
    assert!(
        LOST_KEYS
            .iter()
            .all(|(_, key)| !before.iter().any(|line| line.contains(key))),
        "the keys were not dropped, so this test proves nothing"
    );

    let migrated = sawabona_core::db::run_migrations(&pool).await;
    let after: std::collections::BTreeSet<String> =
        sawabona_core::db::migrations::schema_inventory(&pool)
            .await
            .expect("read")
            .into_iter()
            .collect();
    let orphans: i64 = sqlx::query_scalar("SELECT count(*) FROM product_plan_schemas")
        .fetch_one(&pool)
        .await
        .expect("count");
    pool.close().await;
    let starts = init(config_for(&scratch.url)).await;
    scratch.drop_it().await;

    migrated.expect("migrating a database that lost its keys");
    let contract = contract_lines();
    let missing: Vec<&String> = contract.difference(&after).collect();
    assert!(
        missing.is_empty(),
        "still missing after migrate: {missing:?}"
    );
    assert_eq!(orphans, 0, "the orphan schema row was kept");
    assert!(
        starts.is_ok(),
        "the engine still refuses to start: {:?}",
        starts.err().map(|e| e.to_string())
    );
}

/// An orphan the key does NOT cascade over stops the migration, named.
///
/// A webhook endpoint whose product is gone is somebody's configuration;
/// deleting it to make a key fit is not a migration's decision.
#[tokio::test]
async fn an_orphan_a_key_does_not_cascade_over_stops_the_migration() {
    let scratch = Scratch::migrated().await;
    scratch
        .execute("ALTER TABLE public.webhook_endpoints DROP CONSTRAINT webhook_endpoints_product_id_fkey")
        .await;
    scratch
        .execute(
            "INSERT INTO webhook_endpoints (id, product_id, url, secret_encrypted, created_at, updated_at) \
             VALUES (gen_random_uuid(), gen_random_uuid(), 'https://example.invalid/hook', 'x', now(), now())",
        )
        .await;

    let pool = scratch.pool().await;
    let outcome = sawabona_core::db::run_migrations(&pool).await;
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM webhook_endpoints")
        .fetch_one(&pool)
        .await
        .expect("count");
    pool.close().await;
    scratch.drop_it().await;

    let err = outcome.expect_err("a key was forced over an orphan it does not cascade over");
    let text = err.to_string();
    assert!(
        text.contains("webhook_endpoints") && text.contains("webhook_endpoints_product_id_fkey"),
        "the refusal does not name the table and the key: {text}"
    );
    assert_eq!(kept, 1, "the orphan endpoint was deleted");
}
