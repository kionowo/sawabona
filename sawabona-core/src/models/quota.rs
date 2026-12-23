//! Quota consumption domain model

use chrono::{DateTime, Datelike, TimeZone, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Compute the TRUE calendar-month window that `now` falls in, as the
/// half-open interval `[first-of-month 00:00:00 UTC, first-of-next-month
/// 00:00:00 UTC)`.
///
/// Unlike a fixed 30-day arithmetic window this is correct for every month
/// length (28/29-day February, 30- and 31-day months) and rolls the year over
/// cleanly at December → January. The interval is half-open so the last instant
/// of a month and the first instant of the next fall into *different* windows.
pub fn calendar_month_bounds(now: DateTime<Utc>) -> (DateTime<Utc>, DateTime<Utc>) {
    let start = Utc
        .with_ymd_and_hms(now.year(), now.month(), 1, 0, 0, 0)
        .single()
        .expect("first-of-month midnight is always a valid UTC instant");
    let (next_year, next_month) = if now.month() == 12 {
        (now.year() + 1, 1)
    } else {
        (now.year(), now.month() + 1)
    };
    let end = Utc
        .with_ymd_and_hms(next_year, next_month, 1, 0, 0, 0)
        .single()
        .expect("first-of-next-month midnight is always a valid UTC instant");
    (start, end)
}

/// Outcome of an atomic quota check + increment (see
/// [`crate::db::QuotaRepository::try_consume`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuotaDecision {
    /// Whether the increment was permitted (and therefore persisted).
    pub allowed: bool,
    /// The applicable quota limit for the period. `None` = unlimited.
    pub limit: Option<i64>,
    /// Usage within the period *before* this event.
    pub previous_total: i64,
    /// Usage within the period *after* this event. Equals `previous_total`
    /// when the increment was rejected (nothing was consumed).
    pub new_total: i64,
    /// Remaining quota after this event (`limit - new_total`, floored at 0).
    /// `None` when unlimited.
    pub remaining: Option<i64>,
    /// Whether the warning threshold (80% of the limit) has been reached.
    pub warning_threshold_reached: bool,
}

/// Quota consumption event for tracking usage against quotas
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct QuotaConsumptionEvent {
    /// Unique event identifier
    pub id: Uuid,
    /// Tenant ID (the placeholder from `DEFAULT_TENANT_ID` when unattributed)
    pub tenant_id: String,
    /// License ID
    pub license_id: Uuid,
    /// Plan ID
    pub plan_id: Uuid,
    /// Event timestamp
    pub timestamp: DateTime<Utc>,
    /// Number of validations in this event
    pub validation_count: i32,
    /// Quota limit for the period
    pub quota_limit: Option<i64>,
    /// Remaining quota after this event
    pub quota_remaining: Option<i64>,
    /// Whether quota was exceeded
    pub quota_exceeded: bool,
    /// Whether warning threshold was reached
    pub warning_threshold_reached: bool,
    /// Period start timestamp
    pub period_start: DateTime<Utc>,
    /// Period end timestamp
    pub period_end: DateTime<Utc>,
    /// Optional client-supplied idempotency key that de-duplicates a replayed
    /// consumption. `None` for events recorded without one (today's default).
    /// Scoped per-license: `UNIQUE(license_id, idempotency_key)` guarantees a
    /// given key increments usage at most once, so a client that replays a
    /// buffered delta (server committed but the response was lost) does not
    /// double-bill.
    pub idempotency_key: Option<String>,
    /// The period usage *after* this event was applied (`new_total`). Persisted
    /// so a later replay of the same `idempotency_key` can reconstruct and
    /// return the exact original [`QuotaDecision`] without incrementing again.
    /// `None` on legacy rows written before idempotency support.
    pub result_new_total: Option<i64>,
}

impl QuotaConsumptionEvent {
    /// Create a new quota consumption event
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        license_id: Uuid,
        plan_id: Uuid,
        validation_count: i32,
        quota_limit: Option<i64>,
        quota_remaining: Option<i64>,
        quota_exceeded: bool,
        warning_threshold_reached: bool,
        period_start: DateTime<Utc>,
        period_end: DateTime<Utc>,
    ) -> Self {
        Self::with_tenant(
            crate::config::default_tenant_id(),
            license_id,
            plan_id,
            validation_count,
            quota_limit,
            quota_remaining,
            quota_exceeded,
            warning_threshold_reached,
            period_start,
            period_end,
        )
    }

    /// Create a new quota consumption event with explicit tenant_id
    #[allow(clippy::too_many_arguments)]
    pub fn with_tenant(
        tenant_id: String,
        license_id: Uuid,
        plan_id: Uuid,
        validation_count: i32,
        quota_limit: Option<i64>,
        quota_remaining: Option<i64>,
        quota_exceeded: bool,
        warning_threshold_reached: bool,
        period_start: DateTime<Utc>,
        period_end: DateTime<Utc>,
    ) -> Self {
        QuotaConsumptionEvent {
            id: Uuid::new_v4(),
            tenant_id,
            license_id,
            plan_id,
            timestamp: Utc::now(),
            validation_count,
            quota_limit,
            quota_remaining,
            quota_exceeded,
            warning_threshold_reached,
            period_start,
            period_end,
            // Idempotency metadata is opt-in — the recording path sets these
            // explicitly when a client supplies a key. Defaults keep every
            // existing caller (and legacy rows) unchanged.
            idempotency_key: None,
            result_new_total: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(y: i32, m: u32, d: u32, h: u32, mi: u32, s: u32) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(y, m, d, h, mi, s).single().unwrap()
    }

    #[test]
    fn february_non_leap_year_ends_march_first() {
        let (start, end) = calendar_month_bounds(at(2026, 2, 15, 12, 0, 0));
        assert_eq!(start, at(2026, 2, 1, 0, 0, 0));
        assert_eq!(end, at(2026, 3, 1, 0, 0, 0));
        // 28-day February, NOT a fixed 30-day slab.
        assert_eq!((end - start).num_days(), 28);
    }

    #[test]
    fn february_leap_year_has_29_days() {
        let (start, end) = calendar_month_bounds(at(2028, 2, 10, 0, 0, 0));
        assert_eq!(start, at(2028, 2, 1, 0, 0, 0));
        assert_eq!(end, at(2028, 3, 1, 0, 0, 0));
        assert_eq!((end - start).num_days(), 29);
    }

    #[test]
    fn thirty_one_day_month() {
        // January has 31 days — a fixed 30-day window would end a day early.
        let (start, end) = calendar_month_bounds(at(2026, 1, 31, 23, 59, 59));
        assert_eq!(start, at(2026, 1, 1, 0, 0, 0));
        assert_eq!(end, at(2026, 2, 1, 0, 0, 0));
        assert_eq!((end - start).num_days(), 31);
    }

    #[test]
    fn december_rolls_over_to_january_next_year() {
        let (start, end) = calendar_month_bounds(at(2026, 12, 20, 8, 0, 0));
        assert_eq!(start, at(2026, 12, 1, 0, 0, 0));
        assert_eq!(end, at(2027, 1, 1, 0, 0, 0));
    }

    #[test]
    fn window_is_half_open_last_second_vs_first_second_differ() {
        // Last second of January and first second of February must belong to
        // different windows (half-open [start, end)).
        let (jan_start, jan_end) = calendar_month_bounds(at(2026, 1, 31, 23, 59, 59));
        let (feb_start, feb_end) = calendar_month_bounds(at(2026, 2, 1, 0, 0, 0));
        assert_ne!(jan_start, feb_start);
        // January's exclusive end equals February's inclusive start.
        assert_eq!(jan_end, feb_start);
        assert_eq!(feb_end, at(2026, 3, 1, 0, 0, 0));
    }
}
