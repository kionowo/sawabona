//! Usage-right domain model — what an account may use, with no key to type.
//!
//! A licence answers "is this KEY valid, on this machine, proven by this
//! HMAC?". A consumer subscription asks something else entirely: "does this
//! ACCOUNT still have the right to use the product?". Nobody types a key into
//! a phone, and there is no device to cap — an app signs its user in and the
//! answer is a yes or a no.
//!
//! The two are the same shape minus four fields (key hash, pending key,
//! activations, device cap), and that is exactly why this is its own row and
//! not a licence with them left empty: a licence without a key is still read
//! as a licence by everything that reads licences, and the emptiness spreads
//! as `IS NULL` through every query that follows.
//!
//! Status vocabulary is deliberately the licence's own ([`LicenseStatus`]):
//! `active`, `suspended`, `expired`, `revoked` mean here what they mean there,
//! so an operator reading one report does not have to learn a second set of
//! words.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::models::license::LicenseStatus;

/// The right of one account to use one product, for a period.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow)]
pub struct UsageRight {
    pub id: Uuid,
    /// The account the right belongs to — the buyer, as the gateway names them.
    pub tenant_id: String,
    pub product_id: Uuid,
    /// What they may use. The plan carries the quotas and the feature flags;
    /// this row only says which plan and until when.
    pub plan_id: Uuid,
    pub status: LicenseStatus,
    pub granted_at: DateTime<Utc>,
    /// When the right stops. Restated by the provider at every renewal, so it
    /// is never a guess — and a right that is not renewed simply passes it.
    pub expires_at: DateTime<Utc>,
    /// `live` or `test`, taken from the PAYMENT, never from the server. A
    /// test-mode purchase must not produce a right that claims to be real.
    pub environment: String,
    /// The account that collected the money, so a cancellation or a chargeback
    /// from another account can never reach this right.
    pub provider_account: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// The whole vocabulary this endpoint answers with, in one place.
///
/// Two of these used to be string literals inside the handler while the rest
/// came from `refusal_reason()` below — the split CLAUDE.md's refusal rules
/// exist to remove, because a code published once may never be reworded and two
/// spellings of one answer is how that happens.
pub mod refusal {
    /// The account holds no right on this product, in this environment, and
    /// none in the other one either. "Choose a plan."
    pub const NO_RIGHT_HELD: &str = "no_right_held";
    /// It was bought in the other environment. "You are asking with the wrong
    /// credential" — a test purchase must not unlock a live app.
    pub const IN_OTHER_ENVIRONMENT: &str = "right_in_other_environment";
    /// The PRODUCT is switched off, whatever the right says.
    ///
    /// One upstream flag turns a whole product off at once: when the publisher
    /// who owns it stops paying, offboarding sets `products.is_active = false`
    /// and every licence fails its next validation, with no per-licence
    /// revocation to run. This endpoint answers a different question about the
    /// same product and used to ignore the flag entirely, so an app that asks
    /// here rather than validating a licence kept working after the product was
    /// withdrawn. The customer is not at fault, and the reason says so rather
    /// than blaming their subscription.
    pub const PRODUCT_DEACTIVATED: &str = "product_deactivated";
}

impl UsageRight {
    /// Whether the product may be used right now.
    ///
    /// Both halves are checked: the status a webhook wrote, and the clock. A
    /// right whose subscription was cancelled reads `suspended` immediately;
    /// one nobody renewed is `active` with a date in the past, and that is
    /// just as much a no.
    pub fn is_active(&self) -> bool {
        matches!(self.status, LicenseStatus::Active) && self.expires_at > Utc::now()
    }

    /// Why it is refused, as a stable code a caller can branch on.
    ///
    /// `None` when the right is usable. The three answers are distinct on
    /// purpose: "your subscription was cancelled", "your period ran out" and
    /// "this was revoked" are three different things for the person reading
    /// them, and one sentence for all three is what makes support tickets.
    pub fn refusal_reason(&self) -> Option<&'static str> {
        match self.status {
            LicenseStatus::Active if self.expires_at > Utc::now() => None,
            LicenseStatus::Active => Some("right_expired"),
            LicenseStatus::Suspended => Some("right_suspended"),
            LicenseStatus::Revoked => Some("right_revoked"),
            LicenseStatus::Expired => Some("right_expired"),
            LicenseStatus::PendingActivation => Some("right_not_active_yet"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn right(status: LicenseStatus, expires_in_days: i64) -> UsageRight {
        let now = Utc::now();
        UsageRight {
            id: Uuid::new_v4(),
            tenant_id: "player-0001".to_string(),
            product_id: Uuid::new_v4(),
            plan_id: Uuid::new_v4(),
            status,
            granted_at: now,
            expires_at: now + Duration::days(expires_in_days),
            environment: "test".to_string(),
            provider_account: "@owner".to_string(),
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn a_paid_up_right_may_be_used() {
        let r = right(LicenseStatus::Active, 30);
        assert!(r.is_active());
        assert_eq!(r.refusal_reason(), None);
    }

    #[test]
    fn a_period_nobody_renewed_is_a_no() {
        // The status still says active — the renewal webhook is simply the one
        // that never came. The clock is the second guard, and it is why a lost
        // cancellation costs one period rather than a year.
        let r = right(LicenseStatus::Active, -1);
        assert!(!r.is_active());
        assert_eq!(r.refusal_reason(), Some("right_expired"));
    }

    #[test]
    fn a_cancelled_subscription_reads_as_suspended_not_expired() {
        // Two different sentences for the customer: "your subscription was
        // cancelled" and "your period ran out" are not the same problem, and
        // one code for both is what makes a support ticket.
        let r = right(LicenseStatus::Suspended, 20);
        assert!(!r.is_active());
        assert_eq!(r.refusal_reason(), Some("right_suspended"));
    }

    #[test]
    fn a_revoked_right_says_so_even_inside_its_period() {
        let r = right(LicenseStatus::Revoked, 300);
        assert!(!r.is_active());
        assert_eq!(r.refusal_reason(), Some("right_revoked"));
    }
}
