//! `license.expired` — the announcement no provider makes.
//!
//! A subscription licence ends one of two ways. A provider that sends a
//! terminal event (Stripe, Paddle, PayPal, Flutterwave) has the licence
//! suspended and `license.suspended` announced in the same transaction. A
//! provider that sends none (Mollie) — or a terminal event that never arrived —
//! leaves the licence `active` with an `expires_at` in the past: validation
//! refuses it, and until this sweep nothing told a gateway, so the organisation
//! kept its paid plan for ever.
//!
//! The sweep changes nothing about the licence. It announces, once per
//! (licence, `expires_at`), through the same obligation table as every other
//! event, keyed `license.expired:<id>:<expires_at unix seconds>`:
//!
//! * a second sweep finds the key held and announces nothing;
//! * a renewal moves `expires_at` forward, so nothing is due until the new
//!   date — and that later expiry has a key of its own and is announced too.

use chrono::{DateTime, Utc};
use sqlx::{Pool, Postgres};
use uuid::Uuid;

use crate::db::repositories::LicenseRepository;
use crate::error::Result;
use crate::models::LicenseStatus;

/// Announce every subscription licence that expired at or before `now` and
/// has not been announced for that `expires_at` yet — at most `limit` of them.
/// Returns how many were announced by this call.
///
/// `now` is a parameter so the moment is the caller's to state; the server
/// passes `Utc::now()`.
///
/// **Idempotent and bounded.** The candidates exclude any licence whose key is
/// already held, so a full batch never re-reads what the last one announced
/// and the backlog drains; each licence is locked and re-checked in its own
/// transaction, and the key's unique index settles a race with a second
/// replica.
pub async fn announce_expired_subscription_licenses(
    pool: &Pool<Postgres>,
    now: DateTime<Utc>,
    limit: i64,
) -> Result<usize> {
    let candidates: Vec<Uuid> = sqlx::query_scalar(
        "SELECT l.id FROM licenses l \
          WHERE l.status IN ('active', 'pending_activation') AND l.expires_at <= $1 \
            AND EXISTS (SELECT 1 FROM license_subscriptions s WHERE s.license_id = l.id) \
            AND NOT EXISTS ( \
                SELECT 1 FROM webhook_event_obligations o \
                 WHERE o.event_key = 'license.expired:' || l.id::text || ':' \
                       || FLOOR(EXTRACT(EPOCH FROM l.expires_at))::bigint::text) \
          ORDER BY l.expires_at, l.id \
          LIMIT $2",
    )
    .bind(now)
    .bind(limit.clamp(1, 10_000))
    .fetch_all(pool)
    .await?;

    let mut announced = 0;
    for id in candidates {
        let mut tx = pool.begin().await?;
        // Re-read under the row lock: a renewal that committed since the
        // candidates were listed has moved `expires_at`, and a suspension or
        // revocation has announced the ending already.
        let Some(license) = LicenseRepository::get_by_id_for_update(&mut tx, id).await? else {
            continue;
        };
        let still_due = matches!(
            license.status,
            LicenseStatus::Active | LicenseStatus::PendingActivation
        ) && license.expires_at <= now;
        if still_due
            && crate::webhooks::enqueue_license_expired_in_tx(&mut tx, &license, now).await?
        {
            announced += 1;
        }
        tx.commit().await?;
    }
    Ok(announced)
}
