//! C3: idempotent keyless usage — a replayed consumption must not double-bill.
//!
//! The keyless usage endpoint's SDK offline-replay does take-and-clear BEFORE
//! sending, so if the server commits the increment but the response is lost, the
//! client re-buffers and retries the SAME delta. Without a de-dupe key that
//! double-increments (double-bills). `try_consume_idempotent` closes it: a
//! repeated `idempotency_key` returns the PRIOR recorded decision without
//! incrementing again; a NULL/absent key keeps today's always-increment
//! behaviour; concurrent same-key calls settle to exactly one increment.

mod common;

use common::db::TestDatabase;
use common::fixtures::insert_test_product;
use serial_test::serial;

use sawabona_core::db::repositories::{LicenseRepository, PlanRepository, QuotaRepository};
use sawabona_core::models::{calendar_month_bounds, License, Plan};

async fn seed_license(pool: &sqlx::PgPool) -> License {
    let product = insert_test_product(pool).await.expect("product");
    let plan = Plan::new("Pro".to_string(), product.id, "pro", 0);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let lic = License::new("C3-KEY", product.id, plan.id, 5, 365);
    LicenseRepository::create(pool, &lic)
        .await
        .expect("license");
    lic
}

/// Total recorded usage for the current calendar-month window.
async fn usage(pool: &sqlx::PgPool, license_id: uuid::Uuid) -> i64 {
    let (start, end) = calendar_month_bounds(chrono::Utc::now());
    QuotaRepository::get_usage_for_license(pool, license_id, start, end)
        .await
        .expect("usage")
}

#[tokio::test]
#[serial]
async fn repeated_key_does_not_double_increment() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_license(&pool).await;
    let (start, end) = calendar_month_bounds(chrono::Utc::now());

    // First consume with key K: succeeds and increments (0 → 3).
    let first = QuotaRepository::try_consume_idempotent(
        &pool,
        lic.id,
        lic.plan_id,
        &lic.tenant_id,
        3,
        Some(100),
        start,
        end,
        Some("K"),
    )
    .await
    .expect("first consume");
    assert!(first.allowed, "first consume admitted");
    assert_eq!(first.new_total, 3, "first consume increments to 3");
    assert_eq!(usage(&pool, lic.id).await, 3, "one row recorded");

    // SECOND consume with the SAME key K (simulates server-committed-but-
    // response-lost, then the client re-buffers the SAME delta and retries):
    // returns the PRIOR result and does NOT increment again.
    let replay = QuotaRepository::try_consume_idempotent(
        &pool,
        lic.id,
        lic.plan_id,
        &lic.tenant_id,
        3,
        Some(100),
        start,
        end,
        Some("K"),
    )
    .await
    .expect("replay consume");
    assert!(replay.allowed, "replay returns the prior admitted decision");
    assert_eq!(
        replay.new_total, first.new_total,
        "replay returns the SAME total"
    );
    assert_eq!(
        replay.previous_total, first.previous_total,
        "replay previous_total matches"
    );
    assert_eq!(
        replay.remaining, first.remaining,
        "replay remaining matches"
    );
    assert_eq!(
        usage(&pool, lic.id).await,
        3,
        "replay did NOT double-increment"
    );

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn different_key_increments_normally() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_license(&pool).await;
    let (start, end) = calendar_month_bounds(chrono::Utc::now());

    let a = QuotaRepository::try_consume_idempotent(
        &pool,
        lic.id,
        lic.plan_id,
        &lic.tenant_id,
        2,
        Some(100),
        start,
        end,
        Some("K1"),
    )
    .await
    .expect("consume K1");
    assert_eq!(a.new_total, 2);

    // A DIFFERENT key is a distinct delta — it increments on top of the first.
    let b = QuotaRepository::try_consume_idempotent(
        &pool,
        lic.id,
        lic.plan_id,
        &lic.tenant_id,
        2,
        Some(100),
        start,
        end,
        Some("K2"),
    )
    .await
    .expect("consume K2");
    assert_eq!(b.new_total, 4, "distinct key increments normally");
    assert_eq!(usage(&pool, lic.id).await, 4);

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn null_key_preserves_always_increment() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_license(&pool).await;
    let (start, end) = calendar_month_bounds(chrono::Utc::now());

    // No key: every call increments (historic behaviour). Two identical calls
    // with a NULL key must BOTH count.
    for expected in [1i64, 2] {
        let d = QuotaRepository::try_consume_idempotent(
            &pool,
            lic.id,
            lic.plan_id,
            &lic.tenant_id,
            1,
            Some(100),
            start,
            end,
            None,
        )
        .await
        .expect("null-key consume");
        assert_eq!(d.new_total, expected, "NULL key always increments");
    }
    assert_eq!(usage(&pool, lic.id).await, 2, "both NULL-key calls counted");

    db.teardown().await;
}

#[tokio::test]
#[serial]
async fn concurrent_same_key_settles_to_one_increment() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_license(&pool).await;
    let (start, end) = calendar_month_bounds(chrono::Utc::now());

    // Two concurrent consumes with the SAME key. They serialize on the license
    // row lock: the first records the key, the second sees it and returns the
    // prior result — exactly ONE increment, never two.
    let run = |p: sqlx::PgPool, lid: uuid::Uuid, pid: uuid::Uuid, tenant: String| async move {
        QuotaRepository::try_consume_idempotent(
            &p,
            lid,
            pid,
            &tenant,
            5,
            Some(1000),
            start,
            end,
            Some("SAME"),
        )
        .await
        .expect("concurrent consume")
    };
    let (r1, r2) = tokio::join!(
        run(pool.clone(), lic.id, lic.plan_id, lic.tenant_id.clone()),
        run(pool.clone(), lic.id, lic.plan_id, lic.tenant_id.clone()),
    );

    assert!(
        r1.allowed && r2.allowed,
        "both calls resolve to the admitted decision"
    );
    assert_eq!(r1.new_total, 5, "first call's total");
    assert_eq!(
        r2.new_total, 5,
        "second call returns the SAME total (no re-increment)"
    );
    assert_eq!(
        usage(&pool, lic.id).await,
        5,
        "exactly one increment persisted"
    );

    db.teardown().await;
}

// ---------------------------------------------------------------------------
// C6 — a DENIED decision must be persisted and replayed verbatim
//
// The INSERT sat under `if allowed`, so a refusal left no trace: replaying the
// same key re-evaluated from scratch and could answer differently. An
// idempotency key that only remembers the answers you liked is not idempotent.
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn denied_decision_is_replayed_not_re_evaluated() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_license(&pool).await;
    let (start, end) = calendar_month_bounds(chrono::Utc::now());

    // Consume 8 of a limit of 10.
    QuotaRepository::try_consume_idempotent(
        &pool,
        lic.id,
        lic.plan_id,
        &lic.tenant_id,
        8,
        Some(10),
        start,
        end,
        Some("A"),
    )
    .await
    .expect("seed usage");

    // A delta of 5 would exceed 10 → DENIED under key D.
    let denied = QuotaRepository::try_consume_idempotent(
        &pool,
        lic.id,
        lic.plan_id,
        &lic.tenant_id,
        5,
        Some(10),
        start,
        end,
        Some("D"),
    )
    .await
    .expect("denied consume");
    assert!(!denied.allowed, "5 on top of 8/10 must be refused");
    assert_eq!(denied.new_total, 8, "a refusal consumes nothing");
    assert_eq!(
        usage(&pool, lic.id).await,
        8,
        "the denied attempt must not be billed"
    );

    // Now RAISE the quota and replay key D. Without the denial persisted this
    // re-evaluates and flips to ALLOWED — the same key yielding two different
    // answers, and a double-charge once the client retries.
    let replay = QuotaRepository::try_consume_idempotent(
        &pool,
        lic.id,
        lic.plan_id,
        &lic.tenant_id,
        5,
        Some(1000),
        start,
        end,
        Some("D"),
    )
    .await
    .expect("replay of the denied key");
    assert!(!replay.allowed, "a replayed key must replay its REFUSAL");
    assert_eq!(replay.new_total, 8);
    assert_eq!(
        replay.limit,
        Some(10),
        "the ORIGINAL limit is reconstructed"
    );
    assert_eq!(
        usage(&pool, lic.id).await,
        8,
        "the replay must not increment"
    );
}

#[tokio::test]
#[serial]
async fn concurrent_denied_replays_settle_to_one_row_and_one_answer() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_license(&pool).await;
    let (start, end) = calendar_month_bounds(chrono::Utc::now());

    QuotaRepository::try_consume_idempotent(
        &pool,
        lic.id,
        lic.plan_id,
        &lic.tenant_id,
        9,
        Some(10),
        start,
        end,
        Some("S"),
    )
    .await
    .expect("seed");

    // Five concurrent attempts of the SAME over-quota delta under one key.
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..5 {
        let pool = pool.clone();
        let (lid, pid, tid) = (lic.id, lic.plan_id, lic.tenant_id.clone());
        set.spawn(async move {
            QuotaRepository::try_consume_idempotent(
                &pool,
                lid,
                pid,
                &tid,
                7,
                Some(10),
                start,
                end,
                Some("CONC"),
            )
            .await
        });
    }
    let mut denials = 0;
    while let Some(res) = set.join_next().await {
        let decision = res.expect("join").expect("consume");
        assert!(!decision.allowed, "every concurrent attempt is over quota");
        denials += 1;
    }
    assert_eq!(denials, 5);
    assert_eq!(usage(&pool, lic.id).await, 9, "no denial may be billed");

    let (rows,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM quota_consumption_events \
         WHERE license_id = $1 AND idempotency_key = 'CONC'",
    )
    .bind(lic.id)
    .fetch_one(&pool)
    .await
    .expect("count");
    assert_eq!(
        rows, 1,
        "the unique index must collapse the concurrent denials to one row"
    );
}

// ---------------------------------------------------------------------------
// C7 — reporting and enforcement must agree on where a period ends
//
// get_usage_for_license closed the interval (`timestamp <= end`) while
// try_consume_idempotent uses `[start, end)`. An event landing exactly on the
// boundary was therefore excluded from consumption yet included in the report:
// counted in period N AND charged against period N+1.
// ---------------------------------------------------------------------------

#[tokio::test]
#[serial]
async fn usage_window_is_half_open_at_the_period_boundary() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_license(&pool).await;
    let (start, end) = calendar_month_bounds(chrono::Utc::now());

    // Three events: just before the boundary, exactly ON it, and just after.
    for (ts, count) in [
        (end - chrono::Duration::seconds(1), 1_i32),
        (end, 10_i32),
        (end + chrono::Duration::seconds(1), 100_i32),
    ] {
        sqlx::query(
            "INSERT INTO quota_consumption_events \
             (id, tenant_id, license_id, plan_id, timestamp, validation_count, \
              quota_exceeded, warning_threshold_reached, period_start, period_end) \
             VALUES ($1, $2, $3, $4, $5, $6, false, false, $7, $8)",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(&lic.tenant_id)
        .bind(lic.id)
        .bind(lic.plan_id)
        .bind(ts)
        .bind(count)
        .bind(start)
        .bind(end)
        .execute(&pool)
        .await
        .expect("insert boundary event");
    }

    // Only the event strictly BEFORE the end belongs to this period.
    let total = QuotaRepository::get_usage_for_license(&pool, lic.id, start, end)
        .await
        .expect("usage");
    assert_eq!(
        total, 1,
        "the event exactly ON period_end belongs to the NEXT period — counting it \
         here is what double-counts it"
    );

    // And it belongs to the FOLLOWING period — counted there, exactly once.
    // The window is deliberately narrow (`[end, end+1s)`) so it isolates the
    // boundary event: a wider one would also sweep up the `end + 1s` event and
    // prove nothing about where the boundary itself falls.
    let next = QuotaRepository::get_usage_for_license(
        &pool,
        lic.id,
        end,
        end + chrono::Duration::seconds(1),
    )
    .await
    .expect("next period usage");
    assert_eq!(
        next, 10,
        "the boundary event belongs to the next period, once"
    );
}

// ---------------------------------------------------------------------------
// What the licence IS when the lock is taken decides the event — not what it
// was when the caller looked.
// ---------------------------------------------------------------------------

use sawabona_core::db::repositories::QuotaOutcome;
use sawabona_core::models::license::LicenseStatus;
use std::time::Duration;

/// A licence on a plan with a monthly ceiling of `cap`.
async fn seed_capped_license(pool: &sqlx::PgPool, cap: i64) -> License {
    let product = insert_test_product(pool).await.expect("product");
    let mut plan = Plan::new("Capped".to_string(), product.id, "pro", 0);
    plan.max_api_calls = Some(cap);
    PlanRepository::create(pool, &plan).await.expect("plan");
    let lic = License::new("C3-CAPPED-KEY", product.id, plan.id, 5, 365);
    LicenseRepository::create(pool, &lic)
        .await
        .expect("license");
    lic
}

/// Hold the licence row the way a concurrent revocation or plan change does,
/// start a consumption that has to wait for it, and return both.
async fn hold_and_consume(
    pool: &sqlx::PgPool,
    license_id: uuid::Uuid,
    quantity: i32,
    key: &'static str,
) -> (
    sqlx::Transaction<'static, sqlx::Postgres>,
    tokio::task::JoinHandle<sawabona_core::Result<QuotaOutcome>>,
) {
    let mut holder = pool.begin().await.expect("holder tx");
    sqlx::query("SELECT id FROM licenses WHERE id = $1 FOR UPDATE")
        .bind(license_id)
        .execute(&mut *holder)
        .await
        .expect("hold the licence row");
    let (start, end) = calendar_month_bounds(chrono::Utc::now());
    let waiting = {
        let pool = pool.clone();
        tokio::spawn(async move {
            QuotaRepository::try_consume_current(
                &pool,
                license_id,
                quantity,
                start,
                end,
                Some(key),
                None,
            )
            .await
        })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !waiting.is_finished(),
        "the consumption must wait for the licence row's lock"
    );
    (holder, waiting)
}

/// Undisturbed, the consumption reads the plan's ceiling under the lock and
/// records the event.
#[tokio::test]
#[serial]
async fn consuming_reads_the_ceiling_under_the_lock() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_capped_license(&pool, 100).await;
    let (start, end) = calendar_month_bounds(chrono::Utc::now());
    let outcome =
        QuotaRepository::try_consume_current(&pool, lic.id, 4, start, end, Some("C0"), None)
            .await
            .expect("consume");
    match outcome {
        QuotaOutcome::Decided(d) => {
            assert!(d.allowed);
            assert_eq!(d.limit, Some(100));
            assert_eq!(d.new_total, 4);
        }
        other => panic!("expected a decision, got {other:?}"),
    }
    assert_eq!(usage(&pool, lic.id).await, 4);
}

/// A revocation that commits while the usage waits for the lock is what the
/// usage finds: refused as revoked, nothing recorded. The handler used to
/// decide on a licence it had read BEFORE waiting, which was still active.
#[tokio::test]
#[serial]
async fn a_revocation_committed_while_usage_waits_for_the_lock_is_honoured() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_capped_license(&pool, 100).await;
    let (mut holder, waiting) = hold_and_consume(&pool, lic.id, 5, "R1").await;

    sqlx::query("UPDATE licenses SET status = 'revoked' WHERE id = $1")
        .bind(lic.id)
        .execute(&mut *holder)
        .await
        .expect("revoke under the held lock");
    holder.commit().await.expect("commit the revocation");

    let outcome = waiting.await.expect("join").expect("consume");
    match outcome {
        QuotaOutcome::Ineligible(now) => assert_eq!(now.status, LicenseStatus::Revoked),
        other => panic!("a revoked licence must not consume, got {other:?}"),
    }
    assert_eq!(usage(&pool, lic.id).await, 0, "nothing recorded");
}

/// A plan ceiling lowered while the usage waits is the ceiling the usage is
/// checked against. With the limit read before the lock, five units passed a
/// ceiling that was already three.
#[tokio::test]
#[serial]
async fn a_plan_downgrade_committed_while_usage_waits_is_the_ceiling() {
    let db = TestDatabase::setup().await;
    let pool = db.pool().clone();
    let lic = seed_capped_license(&pool, 100).await;
    let (mut holder, waiting) = hold_and_consume(&pool, lic.id, 5, "D1").await;

    sqlx::query("UPDATE plans SET max_api_calls = 3 WHERE id = $1")
        .bind(lic.plan_id)
        .execute(&mut *holder)
        .await
        .expect("lower the ceiling under the held lock");
    holder.commit().await.expect("commit the downgrade");

    let outcome = waiting.await.expect("join").expect("consume");
    match outcome {
        QuotaOutcome::Decided(d) => {
            assert!(!d.allowed, "five units against a ceiling of three");
            assert_eq!(d.limit, Some(3), "the ceiling read under the lock");
        }
        other => panic!("expected a decision, got {other:?}"),
    }
    assert_eq!(
        usage(&pool, lic.id).await,
        0,
        "a refused event records no units"
    );
}
