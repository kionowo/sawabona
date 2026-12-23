//! What the retention sweep deletes, and what it must never touch.
//!
//! These two tables are the only part of the engine that grows with USE
//! rather than with what customers bought: a row per validation, a row per
//! consumption. Four dogfood licences produced 215 000 of each in six days,
//! and nothing had ever deleted one.
//!
//! The rule that needs holding down is the quota one. The live total is a SUM
//! over the rows of the open period and the replay dedupe reads the same rows,
//! so a sweep that judged them on age would hand a customer their quota back
//! mid-month — and an annual plan keeps a period open for a year. They are
//! judged on `period_end`, and this proves it.
//!
//! Runs against the PostgreSQL named by `DATABASE_URL` /
//! `SAWABONA_DATABASE__URL`, like the other real-database tests here.

use chrono::{Duration, Utc};
use sawabona_core::config::Config;
use sawabona_core::db::create_pool;
use sawabona_core::db::repositories::{
    count_rows, purge_license_audit_log, purge_quota_consumption_events, LicenseRepository,
    PlanRepository, ProductRepository,
};
use sawabona_core::models::{License, Plan, Product};
use sqlx::{Pool, Postgres};
use uuid::Uuid;

mod common;

async fn pool() -> Pool<Postgres> {
    let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
    // The shared test database keeps every product every run created, so the
    // per-tenant cap fills up over time; it is not what these tests check.
    config.catalog.max_products_per_tenant = Some(usize::MAX);
    if let Ok(url) = std::env::var("DATABASE_URL") {
        config.database.url = url;
    }
    common::assert_disposable(&config.database.url);
    create_pool(&config.database).await.expect("pool")
}

fn short() -> String {
    Uuid::new_v4()
        .to_string()
        .split('-')
        .next()
        .unwrap()
        .to_string()
}

/// A licence to hang the rows on, with its product and plan.
async fn seed(pool: &Pool<Postgres>) -> (License, Plan) {
    let slug = format!("ret-{}", short());
    let mut product = Product::new(slug.clone(), slug.clone(), "1.0.0".to_string());
    product.key_slug = short()[..6].to_string();
    ProductRepository::create(pool, &product)
        .await
        .expect("product");
    let plan = Plan::new("Premium".to_string(), product.id, "premium", 999);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let licence = License::with_tenant(
        format!("t-{}", short()),
        &format!("saw_k_{}", short()),
        product.id,
        plan.id,
        1,
        365,
    );
    LicenseRepository::create(pool, &licence)
        .await
        .expect("licence");
    (licence, plan)
}

async fn audit_row(pool: &Pool<Postgres>, licence: &License, age_days: i64) {
    sqlx::query(
        "INSERT INTO license_audit_log (id, tenant_id, license_id, succeeded, occurred_at, event, actor)
         VALUES ($1, $2, $3, true, $4, 'validate', 'test')",
    )
    .bind(Uuid::new_v4())
    .bind(&licence.tenant_id)
    .bind(licence.id)
    .bind(Utc::now() - Duration::days(age_days))
    .execute(pool)
    .await
    .expect("audit row");
}

async fn quota_row(
    pool: &Pool<Postgres>,
    licence: &License,
    plan: &Plan,
    stamped_days_ago: i64,
    period_ends_in_days: i64,
) {
    sqlx::query(
        "INSERT INTO quota_consumption_events
            (id, tenant_id, license_id, plan_id, timestamp, validation_count, quota_limit,
             quota_remaining, quota_exceeded, warning_threshold_reached, period_start, period_end)
         VALUES ($1, $2, $3, $4, $5, 1, 100, 99, false, false, $6, $7)",
    )
    .bind(Uuid::new_v4())
    .bind(&licence.tenant_id)
    .bind(licence.id)
    .bind(plan.id)
    .bind(Utc::now() - Duration::days(stamped_days_ago))
    .bind(Utc::now() - Duration::days(stamped_days_ago))
    .bind(Utc::now() + Duration::days(period_ends_in_days))
    .execute(pool)
    .await
    .expect("quota row");
}

async fn audit_count(pool: &Pool<Postgres>, licence: &License) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM license_audit_log WHERE license_id = $1")
        .bind(licence.id)
        .fetch_one(pool)
        .await
        .expect("count")
}

async fn quota_count(pool: &Pool<Postgres>, licence: &License) -> i64 {
    sqlx::query_scalar("SELECT count(*) FROM quota_consumption_events WHERE license_id = $1")
        .bind(licence.id)
        .fetch_one(pool)
        .await
        .expect("count")
}

#[tokio::test]
async fn a_window_of_zero_deletes_nothing() {
    // The default, and the reason it is the default: an audit trail is
    // evidence, and how long anybody must keep theirs is not ours to decide.
    let pool = pool().await;
    let (licence, plan) = seed(&pool).await;
    // Ages inside every other test's window, so a sweep running in parallel
    // cannot be what deleted them — what is under test here is that a window
    // of zero deletes nothing, not that the table is otherwise untouched.
    audit_row(&pool, &licence, 1).await;
    quota_row(&pool, &licence, &plan, 1, 30).await;

    assert_eq!(purge_license_audit_log(&pool, 0, 1000, 0).await.unwrap(), 0);
    assert_eq!(
        purge_quota_consumption_events(&pool, 0, 1000, 0)
            .await
            .unwrap(),
        0
    );
    assert_eq!(audit_count(&pool, &licence).await, 1);
    assert_eq!(quota_count(&pool, &licence).await, 1);
}

#[tokio::test]
async fn an_old_audit_row_goes_and_a_recent_one_stays() {
    let pool = pool().await;
    let (licence, _plan) = seed(&pool).await;
    audit_row(&pool, &licence, 400).await;
    audit_row(&pool, &licence, 10).await;

    // The sweep is table-wide and these tests run in parallel, so what is
    // asserted is THIS licence's rows, never the global count.
    purge_license_audit_log(&pool, 90, 1000, 0).await.unwrap();

    assert_eq!(
        audit_count(&pool, &licence).await,
        1,
        "the recent row must stay"
    );
    let recent: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM license_audit_log \
         WHERE license_id = $1 AND occurred_at > NOW() - make_interval(days => 90)",
    )
    .bind(licence.id)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(recent, 1, "the survivor is the recent one");
}

#[tokio::test]
async fn a_quota_row_is_judged_on_its_period_not_its_age() {
    let pool = pool().await;
    let (licence, plan) = seed(&pool).await;
    // Stamped eleven months ago — and its annual period is still open. The
    // live total sums it; deleting it would hand the customer their quota
    // back and let a replayed consumption count twice.
    quota_row(&pool, &licence, &plan, 330, 35).await;
    // Stamped the same day, but its period closed a year ago.
    quota_row(&pool, &licence, &plan, 330, -300).await;

    purge_quota_consumption_events(&pool, 90, 1000, 0)
        .await
        .unwrap();

    assert_eq!(
        quota_count(&pool, &licence).await,
        1,
        "the open period's row must survive"
    );
    let open_survived: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM quota_consumption_events WHERE license_id = $1 AND period_end > NOW()",
    )
    .bind(licence.id)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(open_survived, 1);
}

#[tokio::test]
async fn a_sweep_stops_at_its_cap_and_finishes_on_the_next_pass() {
    let pool = pool().await;
    let (licence, _plan) = seed(&pool).await;
    for _ in 0..5 {
        audit_row(&pool, &licence, 400).await;
    }

    // A capped pass never deletes more than its cap plus the batch it was in
    // the middle of — that is the whole point, and it holds whatever else is
    // in the table while these tests run in parallel.
    let first = purge_license_audit_log(&pool, 90, 2, 4).await.unwrap();
    assert!(
        first <= 6,
        "a capped sweep deleted {first}, cap was 4 + one batch"
    );

    // And passes drain the backlog: a few more and this licence has none left.
    for _ in 0..10 {
        if audit_count(&pool, &licence).await == 0 {
            break;
        }
        purge_license_audit_log(&pool, 90, 2, 4).await.unwrap();
    }
    assert_eq!(audit_count(&pool, &licence).await, 0);
}

#[tokio::test]
async fn counting_a_table_the_engine_does_not_prune_answers_zero() {
    // The counter is read at start-up to decide whether to warn. It takes a
    // literal from its two callers and refuses anything else rather than
    // interpolating a name on trust.
    let pool = pool().await;
    assert_eq!(
        count_rows(&pool, "licenses; DROP TABLE licenses")
            .await
            .unwrap(),
        0
    );
    assert!(count_rows(&pool, "license_audit_log").await.unwrap() >= 0);
}
