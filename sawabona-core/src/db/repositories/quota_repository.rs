//! Quota consumption repository for database operations

use crate::db::repositories::{LicenseRepository, PlanRepository};
use crate::error::{Error, Result};
use crate::models::{License, QuotaConsumptionEvent, QuotaDecision};
use chrono::{DateTime, Utc};
use sqlx::{Pool, Postgres, Transaction};
use uuid::Uuid;

/// What [`QuotaRepository::try_consume_current`] found under the lock.
#[derive(Debug)]
pub enum QuotaOutcome {
    /// The licence was not active when the lock was taken: nothing was
    /// recorded. The licence as found, for the refusal to name its status.
    Ineligible(License),
    /// The caller's credential names a key the licence no longer has — a
    /// rotation committed after the caller checked and before the lock was
    /// taken. Nothing was recorded, and no idempotent decision was replayed.
    StaleCredential(License),
    /// The licence was active; the decision, recorded.
    Decided(QuotaDecision),
}

/// Warning threshold, as a percentage of the quota limit, at which
/// [`QuotaDecision::warning_threshold_reached`] flips true.
const WARNING_THRESHOLD_PCT: i64 = 80;

/// Quota consumption repository for CRUD operations
pub struct QuotaRepository;

impl QuotaRepository {
    /// Atomically check the period quota and, iff there is room, record the
    /// consumption event — all inside ONE transaction so concurrent increments
    /// for the same license can never collectively exceed the limit.
    ///
    /// Concurrency is serialized per-license by taking a `FOR UPDATE` row lock
    /// on the owning `licenses` row before summing the period usage: two
    /// requests that both read `used = limit - 1` and both try to +1 can no
    /// longer both succeed — the second blocks on the lock, re-reads the now
    /// higher total, and is rejected.
    ///
    /// A `None` `quota_limit` means *unlimited*: the event is always recorded.
    /// Read/DB errors propagate (they are NOT swallowed into a "0 usage →
    /// allow" — a failed read must never read as headroom).
    ///
    /// The period is the half-open interval `[period_start, period_end)`.
    ///
    /// This is the non-idempotent form (every call increments). It delegates to
    /// [`Self::try_consume_idempotent`] with no key.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_consume(
        pool: &Pool<Postgres>,
        license_id: Uuid,
        plan_id: Uuid,
        tenant_id: &str,
        quantity: i32,
        quota_limit: Option<i64>,
        period_start: DateTime<Utc>,
        period_end: DateTime<Utc>,
    ) -> Result<QuotaDecision> {
        Self::try_consume_idempotent(
            pool,
            license_id,
            plan_id,
            tenant_id,
            quantity,
            quota_limit,
            period_start,
            period_end,
            None,
        )
        .await
    }

    /// Idempotent variant of [`Self::try_consume`].
    ///
    /// When `idempotency_key` is `Some(key)`, the (license, key) pair
    /// de-duplicates the consumption: the FIRST call with a given key consumes
    /// atomically AND records the key + result in the same transaction; any
    /// LATER call with the SAME key returns the PRIOR recorded [`QuotaDecision`]
    /// verbatim WITHOUT incrementing usage again. This makes an at-least-once
    /// client replay (server committed but the response was lost, so the client
    /// re-buffers and retries the SAME delta) exactly-once at the meter.
    ///
    /// A `None` key preserves the historic behaviour (always increment). The
    /// dedupe read and the increment both run under the same per-license
    /// `FOR UPDATE` row lock, so two concurrent same-key calls serialize: the
    /// second blocks until the first commits, then observes the recorded key and
    /// returns the prior result. A partial `UNIQUE(license_id, idempotency_key)`
    /// index is the backstop that makes a double increment impossible even if
    /// the lock discipline regresses.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_consume_idempotent(
        pool: &Pool<Postgres>,
        license_id: Uuid,
        plan_id: Uuid,
        tenant_id: &str,
        quantity: i32,
        quota_limit: Option<i64>,
        period_start: DateTime<Utc>,
        period_end: DateTime<Utc>,
        idempotency_key: Option<&str>,
    ) -> Result<QuotaDecision> {
        let mut tx = pool.begin().await?;

        // Serialize concurrent usage tracking for this license: lock the owning
        // license row so the read-check-insert below is atomic per license.
        // (The row is guaranteed to exist — the handler looked it up — but a
        // concurrent hard-delete would surface as None, in which case we simply
        // don't hold a lock; the insert would then FK-fail, which is correct.)
        let _lock: Option<(Uuid,)> =
            sqlx::query_as("SELECT id FROM licenses WHERE id = $1 FOR UPDATE")
                .bind(license_id)
                .fetch_optional(&mut *tx)
                .await?;

        let decision = Self::consume_locked(
            &mut tx,
            license_id,
            plan_id,
            tenant_id,
            quantity,
            quota_limit,
            period_start,
            period_end,
            idempotency_key,
        )
        .await?;
        tx.commit().await?;
        Ok(decision)
    }

    /// Consume against what the licence IS when the lock is taken, not what
    /// it was when the caller looked.
    ///
    /// [`Self::try_consume_idempotent`] takes the licence's eligibility and
    /// the plan's ceiling as arguments, which a handler read before calling —
    /// before the row lock. A revocation or a plan change committed in that
    /// gap was invisible: the usage was recorded against a licence that was no
    /// longer active, or checked against a ceiling the plan no longer had.
    /// The gap is milliseconds wide, and the lock exists to close exactly
    /// that kind of gap, so this reads the licence under `FOR UPDATE`, refuses
    /// one that is not active, resolves its plan's ceiling in the same
    /// transaction, and only then consumes. The caller passes nothing it read
    /// beforehand.
    ///
    /// `Ok(QuotaOutcome::Ineligible(license))` carries the licence as it was
    /// found under the lock, so the refusal names its real status.
    ///
    /// `credential` is the key fingerprint the caller's token names
    /// ([`License::credential_fingerprint`]), or `None` for a caller that is
    /// not bound to a key (an API key, a trusted gateway). A licence token
    /// is checked against the licence's key BEFORE the lock too, but a key
    /// rotation commits under this same row lock, so one that lands between
    /// that check and this read is only visible here. A fingerprint the
    /// locked licence does not have answers
    /// `Ok(QuotaOutcome::StaleCredential(license))` — before any idempotent
    /// decision is replayed and before anything is recorded.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_consume_current(
        pool: &Pool<Postgres>,
        license_id: Uuid,
        quantity: i32,
        period_start: DateTime<Utc>,
        period_end: DateTime<Utc>,
        idempotency_key: Option<&str>,
        credential: Option<&str>,
    ) -> Result<QuotaOutcome> {
        let mut tx = pool.begin().await?;
        let license = LicenseRepository::get_by_id_for_update(&mut tx, license_id)
            .await?
            .ok_or_else(|| Error::LicenseNotFound(format!("License {license_id} not found")))?;
        if credential.is_some_and(|presented| presented != license.credential_fingerprint()) {
            tx.rollback().await?;
            return Ok(QuotaOutcome::StaleCredential(license));
        }
        if !license.is_active() {
            tx.rollback().await?;
            return Ok(QuotaOutcome::Ineligible(license));
        }
        let plan = PlanRepository::get_by_id_in_tx(&mut tx, license.plan_id)
            .await?
            .ok_or_else(|| {
                Error::InternalError(format!(
                    "Plan {} for license {} not found",
                    license.plan_id, license.id
                ))
            })?;
        let decision = Self::consume_locked(
            &mut tx,
            license.id,
            license.plan_id,
            &license.tenant_id,
            quantity,
            plan.max_api_calls,
            period_start,
            period_end,
            idempotency_key,
        )
        .await?;
        tx.commit().await?;
        Ok(QuotaOutcome::Decided(decision))
    }

    /// The read-check-insert, under a lock the caller holds on the licence
    /// row. Nothing here commits: the caller does, once it has nothing left
    /// to decide.
    #[allow(clippy::too_many_arguments)]
    async fn consume_locked(
        tx: &mut Transaction<'_, Postgres>,
        license_id: Uuid,
        plan_id: Uuid,
        tenant_id: &str,
        quantity: i32,
        quota_limit: Option<i64>,
        period_start: DateTime<Utc>,
        period_end: DateTime<Utc>,
        idempotency_key: Option<&str>,
    ) -> Result<QuotaDecision> {
        // The connection under the transaction is what the queries execute on.
        let tx = &mut **tx;
        // The recorded outcome of a consumption, in the column order the query
        // below selects: count, limit, new total, warning reached, quota exceeded.
        type PriorConsumption = (i32, Option<i64>, Option<i64>, bool, bool);

        // Idempotent replay: if this (license, key) was already recorded, return
        // the PRIOR result verbatim WITHOUT incrementing. Read UNDER the row lock
        // so a concurrent first-writer for the same key has necessarily committed
        // (we blocked on its lock) before we look — no lost dedupe.
        if let Some(key) = idempotency_key {
            let prior: Option<PriorConsumption> = sqlx::query_as(
                r#"
                SELECT validation_count, quota_limit, result_new_total,
                       warning_threshold_reached, quota_exceeded
                FROM quota_consumption_events
                WHERE license_id = $1 AND idempotency_key = $2
                LIMIT 1
                "#,
            )
            .bind(license_id)
            .bind(key)
            .fetch_optional(&mut *tx)
            .await?;

            if let Some((prev_count, prior_limit, prior_new_total, prior_warning, prior_exceeded)) =
                prior
            {
                // Nothing mutated — release the lock and reconstruct the original
                // decision. `result_new_total` is the authoritative post-value;
                // `previous_total` is derived by subtracting the applied delta so
                // an unlimited plan (NULL limit → NULL remaining) reconstructs too.
                // `allowed` comes from the stored `quota_exceeded` and is NOT
                // assumed: denials are recorded now, so a replayed key must
                // replay the REFUSAL, not silently re-evaluate into an admission
                // because the quota was raised or the period rolled over since.
                let new_total = prior_new_total.unwrap_or_else(|| i64::from(prev_count));
                let previous_total = new_total - i64::from(prev_count);
                let remaining = prior_limit.map(|limit| (limit - new_total).max(0));
                return Ok(QuotaDecision {
                    allowed: !prior_exceeded,
                    limit: prior_limit,
                    previous_total,
                    new_total,
                    remaining,
                    warning_threshold_reached: prior_warning,
                });
            }
        }

        // Current usage within the half-open period window [start, end).
        let (previous_total,): (i64,) = sqlx::query_as(
            r#"
            SELECT COALESCE(SUM(validation_count), 0)
            FROM quota_consumption_events
            WHERE license_id = $1 AND timestamp >= $2 AND timestamp < $3
            "#,
        )
        .bind(license_id)
        .bind(period_start)
        .bind(period_end)
        .fetch_one(&mut *tx)
        .await?;

        let would_be_total = previous_total + i64::from(quantity);
        let allowed = match quota_limit {
            Some(limit) => would_be_total <= limit,
            None => true,
        };

        let new_total = if allowed {
            would_be_total
        } else {
            previous_total
        };
        let remaining = quota_limit.map(|limit| (limit - new_total).max(0));
        let warning_threshold_reached = quota_limit
            .map(|limit| limit > 0 && new_total * 100 >= limit * WARNING_THRESHOLD_PCT)
            .unwrap_or(false);

        // Persist the decision — ADMITTED **OR** DENIED — whenever the caller
        // supplied an idempotency key. Recording only admissions meant a denied
        // key left no trace, so replaying it re-evaluated from scratch and could
        // answer DIFFERENTLY (the quota was raised, or the period rolled over)
        // — the opposite of what an idempotency key promises.
        //
        // A denied row carries `validation_count = 0`: usage is the SUM of that
        // column, and a refused request consumed nothing. Storing the attempted
        // quantity would bill a customer for the call we turned away. The
        // decision still reconstructs exactly, because for a denial
        // `new_total == previous_total`, so the derived `previous_total =
        // new_total - 0` is right.
        //
        // A keyless denial stays unrecorded: with no key there is nothing to
        // replay, and a zero-count row would just be noise in the events table.
        let persist = allowed || idempotency_key.is_some();
        if persist {
            let recorded_count = if allowed { quantity } else { 0 };
            let mut event = QuotaConsumptionEvent::with_tenant(
                tenant_id.to_string(),
                license_id,
                plan_id,
                recorded_count,
                quota_limit,
                remaining,
                !allowed, // quota_exceeded — the flag the replay reads back
                warning_threshold_reached,
                period_start,
                period_end,
            );
            // Record the idempotency key + resulting total so a replayed delta
            // returns this exact decision instead of incrementing again.
            event.idempotency_key = idempotency_key.map(str::to_string);
            event.result_new_total = Some(new_total);
            sqlx::query(
                r#"
                INSERT INTO quota_consumption_events
                    (id, tenant_id, license_id, plan_id, timestamp, validation_count,
                     quota_limit, quota_remaining, quota_exceeded, warning_threshold_reached,
                     period_start, period_end, idempotency_key, result_new_total)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
                "#,
            )
            .bind(event.id)
            .bind(&event.tenant_id)
            .bind(event.license_id)
            .bind(event.plan_id)
            .bind(event.timestamp)
            .bind(event.validation_count)
            .bind(event.quota_limit)
            .bind(event.quota_remaining)
            .bind(event.quota_exceeded)
            .bind(event.warning_threshold_reached)
            .bind(event.period_start)
            .bind(event.period_end)
            .bind(&event.idempotency_key)
            .bind(event.result_new_total)
            .execute(&mut *tx)
            .await?;
        }

        Ok(QuotaDecision {
            allowed,
            limit: quota_limit,
            previous_total,
            new_total,
            remaining,
            warning_threshold_reached,
        })
    }

    /// Record a quota consumption event
    pub async fn create(pool: &Pool<Postgres>, event: &QuotaConsumptionEvent) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO quota_consumption_events
                (id, tenant_id, license_id, plan_id, timestamp, validation_count,
                 quota_limit, quota_remaining, quota_exceeded, warning_threshold_reached,
                 period_start, period_end, idempotency_key, result_new_total)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
            "#,
        )
        .bind(event.id)
        .bind(&event.tenant_id)
        .bind(event.license_id)
        .bind(event.plan_id)
        .bind(event.timestamp)
        .bind(event.validation_count)
        .bind(event.quota_limit)
        .bind(event.quota_remaining)
        .bind(event.quota_exceeded)
        .bind(event.warning_threshold_reached)
        .bind(event.period_start)
        .bind(event.period_end)
        .bind(&event.idempotency_key)
        .bind(event.result_new_total)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Get total usage for a license within a time period.
    ///
    /// The period is the half-open interval `[period_start, period_end)` — the
    /// SAME convention `try_consume_idempotent` enforces. It used to close the
    /// interval (`timestamp <= $3`), so an event landing exactly on the boundary
    /// was excluded from consumption (it belongs to the next period) yet
    /// included in this report: the same event counted in period N's usage AND
    /// against period N+1's quota. Reporting and enforcement must agree on where
    /// a period ends, or the numbers can never reconcile.
    pub async fn get_usage_for_license(
        pool: &Pool<Postgres>,
        license_id: Uuid,
        period_start: chrono::DateTime<chrono::Utc>,
        period_end: chrono::DateTime<chrono::Utc>,
    ) -> Result<i64> {
        let row: (i64,) = sqlx::query_as(
            r#"
            SELECT COALESCE(SUM(validation_count), 0)
            FROM quota_consumption_events
            WHERE license_id = $1 AND timestamp >= $2 AND timestamp < $3
            "#,
        )
        .bind(license_id)
        .bind(period_start)
        .bind(period_end)
        .fetch_one(pool)
        .await?;

        Ok(row.0)
    }

    /// Get events for a license (most recent first)
    pub async fn get_events_for_license(
        pool: &Pool<Postgres>,
        license_id: Uuid,
        limit: i64,
    ) -> Result<Vec<QuotaConsumptionEvent>> {
        let events = sqlx::query_as::<_, QuotaConsumptionEvent>(
            r#"
            SELECT id, tenant_id, license_id, plan_id, timestamp, validation_count,
                   quota_limit, quota_remaining, quota_exceeded, warning_threshold_reached,
                   period_start, period_end, idempotency_key, result_new_total
            FROM quota_consumption_events
            WHERE license_id = $1
            ORDER BY timestamp DESC
            LIMIT $2
            "#,
        )
        .bind(license_id)
        .bind(limit)
        .fetch_all(pool)
        .await?;

        Ok(events)
    }
}
