//! Pruning the two tables that grow with USE.
//!
//! `license_audit_log` takes a row every time a licence is validated, and
//! `quota_consumption_events` one every time quota is consumed. Nothing ever
//! deleted either, so they are the only part of the engine whose size is set
//! by how much customers USE the products rather than by how many they bought.
//!
//! Two rules make this safe to run:
//!
//! * **a quota row is judged on its PERIOD, never on its age.** The live total
//!   is a `SUM` over the rows of the open window, and the replay dedupe reads
//!   the same rows — so deleting inside an open period hands a customer their
//!   quota back and makes a replayed consumption count twice. An annual plan
//!   keeps a window open for a year; counting from `period_end` is what makes
//!   the rule hold for it too.
//! * **deletes are batched.** A first sweep on a table nobody ever pruned is
//!   otherwise one enormous statement holding locks and inflating the WAL.

use crate::error::Result;
use sqlx::{PgPool, Row};

/// How many rows a table holds, exactly.
///
/// `count(*)`, not the planner's estimate: this is read once at start-up to
/// decide whether to warn, and a wrong number there teaches an operator to
/// distrust the warning.
pub async fn count_rows(pool: &PgPool, table: &str) -> Result<i64> {
    // The table name is not user input — the two callers pass a literal — but
    // it is still validated rather than interpolated on trust.
    if !matches!(table, "license_audit_log" | "quota_consumption_events") {
        return Ok(0);
    }
    let row = sqlx::query(&format!("SELECT count(*) AS n FROM {table}"))
        .fetch_one(pool)
        .await?;
    Ok(row.try_get::<i64, _>("n").unwrap_or(0))
}

/// Delete validation/audit rows older than `retention_days`.
///
/// **`0` (or less) keeps everything**: nothing is deleted and the database is
/// not even asked. Returns how many went.
///
/// Through `public.sawabona_purge_audit_log(cutoff, max_rows)`, never a DELETE
/// of our own: the application role may not delete from the audit log (see
/// `scripts/sql/01_app_role.sql`), and the function is the one exception,
/// installed by the migrations and run as the table's owner. It also refuses
/// to touch a row younger than 90 days whatever the retention says, so a
/// shorter setting prunes at 90 days.
pub async fn purge_license_audit_log(
    pool: &PgPool,
    retention_days: i64,
    batch_size: i64,
    max_rows: i64,
) -> Result<u64> {
    if retention_days <= 0 {
        return Ok(0);
    }
    let cutoff = chrono::Utc::now() - chrono::Duration::days(retention_days);
    let (batch, cap) = sweep_bounds(batch_size, max_rows);
    let mut total: u64 = 0;
    loop {
        // Never more than the cap allows on this pass.
        let this_batch = batch.min(cap.saturating_sub(total as i64)).max(1);
        let deleted: i64 = sqlx::query_scalar("SELECT public.sawabona_purge_audit_log($1, $2)")
            .bind(cutoff)
            .bind(this_batch as i32)
            .fetch_one(pool)
            .await?;
        total += deleted.max(0) as u64;
        if deleted <= 0 || total as i64 >= cap {
            break;
        }
    }
    Ok(total)
}

/// The batch size and the per-sweep cap, as every purge reads them.
fn sweep_bounds(batch_size: i64, max_rows: i64) -> (i64, i64) {
    let batch = batch_size.clamp(1, 100_000);
    let cap = if max_rows <= 0 { i64::MAX } else { max_rows };
    (batch, cap)
}

/// Delete quota rows whose PERIOD ended more than `retention_days` ago.
///
/// Never by timestamp: see the module note. `0` keeps them for ever.
pub async fn purge_quota_consumption_events(
    pool: &PgPool,
    retention_days: i64,
    batch_size: i64,
    max_rows: i64,
) -> Result<u64> {
    if retention_days <= 0 {
        return Ok(0);
    }
    purge_in_batches(
        pool,
        "DELETE FROM quota_consumption_events WHERE id IN (
             SELECT id FROM quota_consumption_events
             WHERE period_end < NOW() - make_interval(days => $1)
             LIMIT $2
         )",
        retention_days,
        batch_size,
        max_rows,
    )
    .await
}

/// Run `sql` until it deletes nothing or the cap is reached.
///
/// The cap is what keeps one sweep bounded: a backlog of tens of millions
/// drains over several passes instead of one that runs for hours.
async fn purge_in_batches(
    pool: &PgPool,
    sql: &str,
    retention_days: i64,
    batch_size: i64,
    max_rows: i64,
) -> Result<u64> {
    let (batch, cap) = sweep_bounds(batch_size, max_rows);
    let mut total: u64 = 0;
    loop {
        let deleted = sqlx::query(sql)
            .bind(retention_days.max(0) as i32)
            .bind(batch)
            .execute(pool)
            .await?
            .rows_affected();
        total += deleted;
        if deleted == 0 || total as i64 >= cap {
            break;
        }
    }
    Ok(total)
}
