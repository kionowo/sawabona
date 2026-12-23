//! Outgoing-webhook domain models.
//!
//! Two tables back this:
//! - `webhook_endpoints` — a customer-configured HTTP target, owned by a
//!   product, optionally narrowed to one tenant, with an HMAC signing secret
//!   (stored encrypted at rest) and an optional event-type filter.
//! - `webhook_deliveries` — the durable outbox: one row per (endpoint, event),
//!   driven from `pending` → `delivered` / `dead` by the dispatcher worker.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use utoipa::ToSchema;
use uuid::Uuid;

/// The lifecycle events Sawabona can deliver. Serialized as dotted strings
/// (`"license.revoked"`) — the wire form customers subscribe to and match on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub enum WebhookEventType {
    #[serde(rename = "license.created")]
    LicenseCreated,
    #[serde(rename = "license.revoked")]
    LicenseRevoked,
    /// The subscription funding the licence ENDED — at the end of the period
    /// the customer paid for, not when they asked to cancel — and the licence
    /// was suspended for it.
    ///
    /// Not `license.revoked`: nothing was refunded and nothing was withdrawn.
    /// Paying again brings the same key back. What a gateway does is the same
    /// either way — lower the plan — which is why the payload has the same
    /// shape as a revocation's, plus `reason: "subscription_ended"`.
    ///
    /// Until 2026-12-17 the suspension announced nothing: a gateway heard only
    /// revocations, so an organisation whose subscription simply ran out kept
    /// its paid plan for ever.
    #[serde(rename = "license.suspended")]
    LicenseSuspended,
    /// A licence funded by a subscription reached its `expires_at` and nothing
    /// renewed it.
    ///
    /// The provider that sends no terminal event (Mollie) ends a subscription
    /// this way and no other, and a terminal event that went missing ends one
    /// this way too. The licence's status is NOT changed — validation already
    /// refuses an expired key — so the event is the only trace of the moment.
    ///
    /// Announced once per (licence, `expires_at`): a renewal that moves the
    /// date and a later expiry of the new date is announced again.
    #[serde(rename = "license.expired")]
    LicenseExpired,
    /// A paid renewal put a subscription licence on its new term.
    ///
    /// Announced on EVERY paid renewal, not only on a comeback: a gateway that
    /// missed something repairs its plan from it, and applying a plan is
    /// idempotent. `reactivated` is `true` when the licence had lapsed before
    /// this payment — its `expires_at` had passed (dunning: the card was
    /// retried and paid days late) or it was suspended — so a gateway that
    /// lowered the plan on `license.expired` raises it again.
    ///
    /// Until 2026-12-17 a late payment extended the licence and told nobody,
    /// and the organisation stayed on its free plan although it had paid.
    ///
    /// Announced once per (licence, new `expires_at`): a provider retry of the
    /// same payment moves nothing and announces nothing.
    #[serde(rename = "license.renewed")]
    LicenseRenewed,
    #[serde(rename = "license.rotated")]
    LicenseRotated,
    #[serde(rename = "license.transferred")]
    LicenseTransferred,
    /// A payment succeeded and the provider issued an invoice for it.
    ///
    /// Carries the invoice's own references — number, hosted page, PDF — never
    /// a licence key. It exists so a gateway can send a receipt without asking
    /// the payment provider anything: the engine is the only thing here that
    /// talks to the provider.
    #[serde(rename = "invoice.paid")]
    InvoicePaid,
    /// The licence moved to a different plan — an upgrade or a downgrade.
    ///
    /// Distinct from `license.created` because nothing is created and, above
    /// all, no key is issued: a subscriber must NOT mail a key here. What
    /// changed is what the existing key unlocks.
    #[serde(rename = "license.plan_changed")]
    LicensePlanChanged,
    #[serde(rename = "device.released")]
    DeviceReleased,
    /// An account was granted a usage right, or an existing one was extended.
    ///
    /// The counterpart of `license.created` for a product that mints no key.
    /// It carries no key and never will: there is nothing to mail and nothing
    /// to type. What a gateway does with it is what it does with a licence —
    /// make sure the buyer has somewhere to sign in, and raise the plan it
    /// paid for. Until this existed, a right-selling product announced
    /// nothing, so the gateway left every paying account on the free tier
    /// (2026-09-21).
    #[serde(rename = "right.created")]
    RightCreated,
    /// A usage right stopped applying — suspended, revoked or expired.
    ///
    /// One event for the three, with the reason in the payload, because the
    /// gateway does the same thing in all three: lower the plan. Which of the
    /// three it was is what the customer is TOLD, and that is the payload's
    /// job, not the event name's.
    #[serde(rename = "right.ended")]
    RightEnded,
}

impl WebhookEventType {
    /// The dotted wire form.
    pub fn as_str(&self) -> &'static str {
        match self {
            WebhookEventType::LicenseCreated => "license.created",
            WebhookEventType::LicenseRevoked => "license.revoked",
            WebhookEventType::LicenseSuspended => "license.suspended",
            WebhookEventType::LicenseExpired => "license.expired",
            WebhookEventType::LicenseRenewed => "license.renewed",
            WebhookEventType::LicenseRotated => "license.rotated",
            WebhookEventType::LicenseTransferred => "license.transferred",
            WebhookEventType::LicensePlanChanged => "license.plan_changed",
            WebhookEventType::InvoicePaid => "invoice.paid",
            WebhookEventType::DeviceReleased => "device.released",
            WebhookEventType::RightCreated => "right.created",
            WebhookEventType::RightEnded => "right.ended",
        }
    }
}

impl WebhookEventType {
    /// Every event, in wire form.
    ///
    /// Exists because the subscription validator kept its OWN hand-written copy
    /// of this list, and on 2026-08-01 two event types were implemented end to
    /// end while that copy still held the five from months earlier. The engine
    /// then refused to subscribe anyone to them, so the gateway code that
    /// handled them could never run — and nothing said so on either side.
    ///
    /// Adding a variant to the enum without adding it here fails
    /// `every_variant_is_listed`, which is the point.
    pub const ALL: &'static [WebhookEventType] = &[
        WebhookEventType::LicenseCreated,
        WebhookEventType::LicenseRevoked,
        WebhookEventType::LicenseSuspended,
        WebhookEventType::LicenseExpired,
        WebhookEventType::LicenseRenewed,
        WebhookEventType::LicenseRotated,
        WebhookEventType::LicenseTransferred,
        WebhookEventType::LicensePlanChanged,
        WebhookEventType::InvoicePaid,
        WebhookEventType::DeviceReleased,
        WebhookEventType::RightCreated,
        WebhookEventType::RightEnded,
    ];
}

impl std::fmt::Display for WebhookEventType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Delivery lifecycle states (stored as text on `webhook_deliveries.status`).
pub mod delivery_status {
    /// Awaiting (re)delivery — the dispatcher claims rows in this state.
    pub const PENDING: &str = "pending";
    /// Acknowledged with a 2xx.
    pub const DELIVERED: &str = "delivered";
    /// Exhausted all retries — terminal, no longer attempted.
    pub const DEAD: &str = "dead";
}

/// The signed envelope POSTed to a customer endpoint. `id` is stable across
/// every endpoint that receives the same logical event, so a consumer can use
/// it as an idempotency key.
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct WebhookEvent {
    pub id: Uuid,
    /// Dotted event type, e.g. `"license.revoked"`.
    #[serde(rename = "type")]
    pub event_type: String,
    pub created_at: DateTime<Utc>,
    pub product_id: Uuid,
    pub tenant_id: String,
    /// Resource snapshot relevant to the event (e.g. the license).
    pub data: JsonValue,
}

/// A customer-configured delivery target.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct WebhookEndpoint {
    pub id: Uuid,
    /// Owning product — the endpoint receives this product's events.
    pub product_id: Uuid,
    /// Optional tenant narrowing. `None` = every tenant of the product.
    pub tenant_id: Option<String>,
    /// Destination URL (HTTPS in production).
    pub url: String,
    /// HMAC signing secret, encrypted at rest. Never serialized out — the
    /// plaintext is returned exactly once, at creation/rotation.
    #[serde(skip)]
    pub secret_encrypted: String,
    /// Subscribed event types (dotted). Empty = all events.
    pub event_types: Vec<String>,
    pub is_active: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// One durable outbox row: a single event destined for a single endpoint.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct WebhookDelivery {
    pub id: Uuid,
    pub endpoint_id: Uuid,
    pub event_id: Uuid,
    pub event_type: String,
    pub payload: JsonValue,
    /// `pending` | `delivered` | `dead` (see [`delivery_status`]).
    pub status: String,
    pub attempts: i32,
    /// When this row is next eligible for delivery.
    pub next_attempt_at: DateTime<Utc>,
    pub last_error: Option<String>,
    pub response_status: Option<i32>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub delivered_at: Option<DateTime<Utc>>,
}

#[cfg(test)]
mod event_type_tests {
    use super::*;

    #[test]
    fn every_variant_is_listed_in_all() {
        // The exhaustive match is what fails to compile when a variant is added
        // and forgotten — the assertion below only catches a duplicate or a
        // missing entry, the match catches the omission itself.
        for variant in WebhookEventType::ALL {
            let _: &'static str = match variant {
                WebhookEventType::LicenseCreated => "license.created",
                WebhookEventType::LicenseRevoked => "license.revoked",
                WebhookEventType::LicenseSuspended => "license.suspended",
                WebhookEventType::LicenseExpired => "license.expired",
                WebhookEventType::LicenseRenewed => "license.renewed",
                WebhookEventType::LicenseRotated => "license.rotated",
                WebhookEventType::LicenseTransferred => "license.transferred",
                WebhookEventType::LicensePlanChanged => "license.plan_changed",
                WebhookEventType::InvoicePaid => "invoice.paid",
                WebhookEventType::DeviceReleased => "device.released",
                WebhookEventType::RightCreated => "right.created",
                WebhookEventType::RightEnded => "right.ended",
            };
        }
        let mut names: Vec<&str> = WebhookEventType::ALL.iter().map(|e| e.as_str()).collect();
        let count = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), count, "ALL contains a duplicate");
        assert_eq!(count, 12, "a variant was added without extending ALL");
    }
}
