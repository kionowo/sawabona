//! The retention sweep prunes the audit log through the one DELETE it allows.
//!
//! In production the engine connects as `sawabona_app`, which
//! `scripts/sql/01_app_role.sql` denies UPDATE and DELETE on
//! `license_audit_log`. The sweep was a plain DELETE, so every six hours it was
//! refused with `permission denied for table license_audit_log` and nothing was
//! ever pruned. It now calls `public.sawabona_purge_audit_log(cutoff, max_rows)`,
//! a SECURITY DEFINER function the migrations install.
//!
//! These tests run as a role granted exactly what `01_app_role.sql` grants on
//! that table — SELECT, INSERT, and EXECUTE on the function — so they prove the
//! application role can prune through the function and still cannot DELETE.

mod common;

use chrono::{Duration, Utc};
use common::db::TestDatabase;
use serial_test::serial;
use sqlx::{PgPool, Postgres};
use uuid::Uuid;

use sawabona_core::db::repositories::purge_license_audit_log;

/// A role shaped like `sawabona_app` on the audit log.
const APP_ROLE: &str = "sawabona_app_audit_purge_test";

/// Grant the role what `01_app_role.sql` grants, and nothing more.
async fn restricted_role(pool: &PgPool) {
    for sql in [
        format!(
            "DO $$ BEGIN CREATE ROLE {APP_ROLE} NOLOGIN; \
             EXCEPTION WHEN duplicate_object THEN NULL; END $$"
        ),
        format!("GRANT USAGE ON SCHEMA public TO {APP_ROLE}"),
        format!("REVOKE UPDATE, DELETE ON license_audit_log FROM {APP_ROLE}"),
        format!("GRANT SELECT, INSERT ON license_audit_log TO {APP_ROLE}"),
        format!(
            "GRANT EXECUTE ON FUNCTION public.sawabona_purge_audit_log(TIMESTAMPTZ, INTEGER) \
             TO {APP_ROLE}"
        ),
    ] {
        sqlx::query(&sql).execute(pool).await.expect(&sql);
    }
}

/// A connection acting as the application role.
async fn as_app(pool: &PgPool) -> sqlx::pool::PoolConnection<Postgres> {
    let mut conn = pool.acquire().await.expect("connection");
    sqlx::query(&format!("SET ROLE {APP_ROLE}"))
        .execute(&mut *conn)
        .await
        .expect("set role");
    conn
}

/// A pool whose every connection acts as the application role — what the
/// engine's own pool is in production.
async fn app_pool(db: &TestDatabase) -> PgPool {
    let url = db.url().to_string();
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(|conn, _| {
            Box::pin(async move {
                sqlx::query(&format!("SET ROLE {APP_ROLE}"))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("app pool")
}

async fn audit_row(pool: &PgPool, tag: &str, age_days: i64) -> Uuid {
    let id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO license_audit_log (id, tenant_id, license_id, succeeded, occurred_at, event, actor)
         VALUES ($1, $2, NULL, true, $3, 'validate', 'test')",
    )
    .bind(id)
    .bind(tag)
    .bind(Utc::now() - Duration::days(age_days))
    .execute(pool)
    .await
    .expect("audit row");
    id
}

async fn remaining(pool: &PgPool, tag: &str) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM license_audit_log WHERE tenant_id = $1")
        .bind(tag)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn exists(pool: &PgPool, id: Uuid) -> bool {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM license_audit_log WHERE id = $1)")
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("exists")
}

fn tag() -> String {
    format!("purge-{}", Uuid::new_v4().simple())
}

#[tokio::test]
#[serial]
async fn the_app_role_prunes_old_rows_through_the_function() {
    let db = TestDatabase::setup().await;
    let owner = db.pool().clone();
    restricted_role(&owner).await;
    let t = tag();
    let old = audit_row(&owner, &t, 400).await;
    let recent = audit_row(&owner, &t, 200).await;

    let app = app_pool(&db).await;
    let purged = purge_license_audit_log(&app, 365, 1000, 0)
        .await
        .expect("the app role may prune");
    assert!(purged >= 1);
    assert!(!exists(&owner, old).await, "older than the window: gone");
    assert!(exists(&owner, recent).await, "inside the window: kept");
}

#[tokio::test]
#[serial]
async fn nothing_younger_than_ninety_days_goes_whatever_the_retention_says() {
    let db = TestDatabase::setup().await;
    let owner = db.pool().clone();
    restricted_role(&owner).await;
    let t = tag();
    let young = audit_row(&owner, &t, 30).await;
    let almost = audit_row(&owner, &t, 89).await;
    let old = audit_row(&owner, &t, 120).await;

    let app = app_pool(&db).await;
    purge_license_audit_log(&app, 1, 1000, 0)
        .await
        .expect("prune");
    assert!(exists(&owner, young).await);
    assert!(exists(&owner, almost).await, "89 days is inside the floor");
    assert!(!exists(&owner, old).await);

    // The floor is the function's, not the engine's: a caller handing it
    // `now()` directly still deletes nothing younger than 90 days.
    let mut conn = as_app(&owner).await;
    let deleted: i64 = sqlx::query_scalar("SELECT public.sawabona_purge_audit_log(now(), 1000)")
        .fetch_one(&mut *conn)
        .await
        .expect("call");
    assert_eq!(deleted, 0);
    assert_eq!(remaining(&owner, &t).await, 2);
}

#[tokio::test]
#[serial]
async fn a_retention_of_zero_deletes_nothing_and_asks_nothing() {
    let db = TestDatabase::setup().await;
    let owner = db.pool().clone();
    restricted_role(&owner).await;
    let t = tag();
    audit_row(&owner, &t, 4000).await;

    // A pool on a database that does not exist: any call at all would fail.
    let nowhere = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_secs(1))
        .connect_lazy("postgres://nobody:nothing@127.0.0.1:1/none")
        .expect("lazy pool");
    assert_eq!(
        purge_license_audit_log(&nowhere, 0, 1000, 0).await.unwrap(),
        0
    );
    assert_eq!(
        purge_license_audit_log(&nowhere, -5, 1000, 0)
            .await
            .unwrap(),
        0
    );

    // And the function's own guard: no cutoff, no deletion; no count, no
    // deletion.
    let mut conn = as_app(&owner).await;
    for sql in [
        "SELECT public.sawabona_purge_audit_log(NULL, 1000)",
        "SELECT public.sawabona_purge_audit_log(now() - interval '10 years', 0)",
        "SELECT public.sawabona_purge_audit_log(now() - interval '10 years', -3)",
        "SELECT public.sawabona_purge_audit_log(now() - interval '10 years', NULL)",
    ] {
        let deleted: i64 = sqlx::query_scalar(sql)
            .fetch_one(&mut *conn)
            .await
            .expect(sql);
        assert_eq!(deleted, 0, "{sql}");
    }
    assert_eq!(remaining(&owner, &t).await, 1);
}

#[tokio::test]
#[serial]
async fn a_sweep_respects_its_batch_and_its_cap() {
    let db = TestDatabase::setup().await;
    let owner = db.pool().clone();
    restricted_role(&owner).await;
    sqlx::query("DELETE FROM license_audit_log")
        .execute(&owner)
        .await
        .expect("a clean slate");
    let t = tag();
    for _ in 0..7 {
        audit_row(&owner, &t, 200).await;
    }
    let app = app_pool(&db).await;

    // Batches of 2, at most 5 rows a sweep.
    assert_eq!(purge_license_audit_log(&app, 100, 2, 5).await.unwrap(), 5);
    assert_eq!(remaining(&owner, &t).await, 2);
    assert_eq!(purge_license_audit_log(&app, 100, 2, 5).await.unwrap(), 2);
    assert_eq!(remaining(&owner, &t).await, 0);

    // One call never deletes more than it is asked to.
    for _ in 0..3 {
        audit_row(&owner, &t, 200).await;
    }
    let mut conn = as_app(&owner).await;
    let deleted: i64 = sqlx::query_scalar(
        "SELECT public.sawabona_purge_audit_log(now() - interval '100 days', 2)",
    )
    .fetch_one(&mut *conn)
    .await
    .expect("call");
    assert_eq!(deleted, 2);
}

#[tokio::test]
#[serial]
async fn the_app_role_still_cannot_delete_directly() {
    let db = TestDatabase::setup().await;
    let owner = db.pool().clone();
    restricted_role(&owner).await;
    let t = tag();
    audit_row(&owner, &t, 400).await;

    let mut conn = as_app(&owner).await;
    let err = sqlx::query("DELETE FROM license_audit_log WHERE tenant_id = $1")
        .bind(&t)
        .execute(&mut *conn)
        .await
        .expect_err("a direct DELETE must be refused");
    assert!(err.to_string().contains("permission denied"), "{err}");
    let err = sqlx::query("UPDATE license_audit_log SET actor = 'x' WHERE tenant_id = $1")
        .bind(&t)
        .execute(&mut *conn)
        .await
        .expect_err("a direct UPDATE must be refused");
    assert!(err.to_string().contains("permission denied"), "{err}");
    assert_eq!(remaining(&owner, &t).await, 1);
}
