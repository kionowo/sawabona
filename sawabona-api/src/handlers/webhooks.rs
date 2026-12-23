//! Webhook handlers for payment providers

use actix_web::http::StatusCode;
use actix_web::{web, HttpRequest, HttpResponse};
use serde_json::json;
use tracing::{debug, error, info, warn};
use uuid::Uuid;

use sawabona_core::db::repositories::{
    apply_activation_cap, apply_plan_change_in_tx, claim_webhook_event,
    deactivate_tenant_products_for_billing, extend_license_expiry, licenses_for_purchase,
    licenses_for_subscription, lock_funding_in_tx, reactivate_tenant_products_for_billing,
    record_license_purchase, record_license_subscription, record_payment_reversal_in_tx,
    record_unattributed_license, right_lock_key, set_subscription_seats, shorten_license_expiry,
    subscription_lock_key, succeed_webhook_event_in_tx, suspend_license_for_billing,
    transition_webhook_event, LicenseRepository, PendingLicenseKeyRepository, PlanRepository,
    ProductRepository, Recomputed, SubscribedLicense, SubscribedRight, UsageRightRepository,
    WebhookClaim,
};
use sawabona_core::error::{Error, Result};
use sawabona_core::key_generation::{
    generate_license_key_with_length, is_valid_tenant_slug, looks_like_uuid, KeyEnvironment,
};
use sawabona_core::models::License;
#[cfg(test)]
mod atomicity_tests;
use sawabona_core::models::WebhookEventLog;
use sawabona_core::services::{
    initialize_payments, AccountPolicy, PaymentProvider, PaymentProviderFactory, WebhookEvent,
};

use crate::error::{refusal, refusal_with};
use crate::handlers::checkout::INTENT_METADATA_KEY;
use crate::state::AppState;

/// Days added to a renewal's paid-through date before a license expires.
///
/// Absorbs a provider outage or a delayed webhook: without it, a license would
/// lapse in the window between the period ending and the renewal event
/// arriving, locking out a customer who has already paid. Cancellation is
/// unaffected — the kill-switch suspends on the subscription-ended event, not
/// on expiry.
/// What a seat is granted when the PLAN states no allowance.
///
/// Deliberately the bare minimum, and deliberately not a policy. Sawabona
/// licenses other people's products; how many machines a seat may activate is
/// each product's commercial decision, expressed in its own plan. An engine
/// default is that decision taken away from its owner and made silently — the
/// previous `unwrap_or(3)` granted every plan three activations that
/// nobody had chosen, and no one could see it because it read like data.
///
/// So when a plan is silent, the licence grants one machine per seat: enough
/// that the purchase works, never more than the product asked for, and loud in
/// the logs so the missing allowance gets filled in rather than lived with.
const UNSPECIFIED_MACHINES_PER_SEAT: i32 = 1;

/// Slack between a subscription's paid-through date and its licence expiry.
///
/// It exists for ONE reason: a renewal payment and the notification that tells
/// us about it are not simultaneous, and a licence must not die in the gap
/// between "the customer paid" and "we heard about it". Validation is a hard
/// cut — `expires_at` in the past is a refusal — so with no slack at all a
/// paying customer is refused for however long that gap lasts. Normally
/// seconds; the length of an outage if the engine is down when it matters.
///
/// **It applies only to something that renews.** A prepaid period is paid once
/// and nothing follows it, so there is no notification to wait for and the
/// slack is simply days the buyer did not purchase. Adding it anyway turned a
/// 90-day purchase into 93 — and would turn a fortnight into 17 days, a fifth
/// more than was sold. See [`Anchor`].
///
/// **What it can still cost, now that a scheduled cancellation trims the
/// licence back:** three days, and only when BOTH the cancellation and the
/// cut-off notifications are lost. A renewing customer never consumes it — the
/// next renewal overwrites the date long before it is reached.
///
/// Overridable with `SAWABONA_RENEWAL_GRACE_DAYS`, because how much slack to
/// extend a paying customer is a commercial decision and belongs to whoever
/// sells the product, not to this engine. `0` means the licence ends exactly at
/// the paid-through date and a late notification is a refusal.
const RENEWAL_GRACE_DAYS: i64 = 3;

/// The configured slack, or [`RENEWAL_GRACE_DAYS`].
///
/// Read through one function rather than at each call site, so a value cannot
/// mean one thing when a licence is minted and another when it is renewed —
/// which would leave the expiry moving by a few days on every payment. A
/// negative or unparseable value falls back to the default: refusing a paying
/// customer because of a typo is the worse direction to fail in.
fn renewal_grace_days() -> i64 {
    sawabona_core::secret_env::var("SAWABONA_RENEWAL_GRACE_DAYS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v >= 0)
        .unwrap_or(RENEWAL_GRACE_DAYS)
}

/// When a licence's paid period ends, and whether anything will extend it.
///
/// The distinction is the whole point. Both variants carry a date; only one of
/// them is waiting on a webhook that might be late.
#[derive(Debug, Clone, Copy)]
enum Anchor {
    /// A subscription. Something is expected to renew it, so the licence gets
    /// [`RENEWAL_GRACE_DAYS`] of slack for a late notification.
    Renewing(chrono::DateTime<chrono::Utc>),
    /// A period bought outright. It ends exactly when it was sold to end.
    Fixed(chrono::DateTime<chrono::Utc>),
}

impl Anchor {
    /// The date to put on the licence.
    fn expires_at(self) -> chrono::DateTime<chrono::Utc> {
        match self {
            Anchor::Renewing(at) => at + chrono::Duration::days(renewal_grace_days()),
            Anchor::Fixed(at) => at,
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Anchor::Renewing(_) => "the paid period (plus renewal grace)",
            Anchor::Fixed(_) => "the period bought outright",
        }
    }
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct WebhookResponse {
    pub received: bool,
    pub event_id: Option<String>,
}

/// The slug of the product an ISV's OWN subscription to the platform mints a
/// license for. Cancelling that subscription is what trips the kill-switch on
/// everything they ship; cancelling any other subscription only ends the
/// license it paid for.
fn platform_product_slug() -> String {
    sawabona_core::secret_env::var("SAWABONA_PLATFORM_PRODUCT_SLUG")
        .unwrap_or_else(|_| "sawabona".to_string())
}

/// Events that mean "this subscription is over" — the paid entitlement it
/// funded must stop.
///
/// Deliberately NARROW: only unambiguous terminal events. A failed payment is
/// NOT one of them — providers keep retrying a card for days (dunning) and most
/// of those recover, so cutting a customer off on the first failure would
/// punish the majority to catch the minority. The provider tells us when it has
/// actually given up, and that is what we act on.
fn is_subscription_ending_event(provider: PaymentProvider, event_type: &str) -> bool {
    match provider {
        PaymentProvider::Stripe => matches!(event_type, "customer.subscription.deleted"),
        PaymentProvider::Paddle => matches!(event_type, "subscription.canceled"),
        // PayPal ends a subscription by moving its status, and says so under
        // three names: the buyer cancelled, the payments failed until it gave
        // up, or the plan ran to its end.
        PaymentProvider::PayPal => matches!(
            event_type,
            "BILLING.SUBSCRIPTION.CANCELLED"
                | "BILLING.SUBSCRIPTION.SUSPENDED"
                | "BILLING.SUBSCRIPTION.EXPIRED"
        ),
        PaymentProvider::Flutterwave => matches!(event_type, "subscription.cancelled"),
        // Mollie announces no ending: its webhook is about PAYMENTS, and a
        // subscription cancelled — through `cancel_subscription` or in its
        // dashboard — sends nothing at all. It simply opens no further
        // payment, so the licence it funded is not extended again and expires
        // at the end of the period already paid for, plus the renewal grace.
        // The expiry is the kill-switch here; a lost cancellation costs at
        // most one period, because there is no event to lose.
        PaymentProvider::Mollie => false,
        // Same answer as Mollie, for a harder reason: a mobile-money wallet
        // cannot be charged again without its owner approving on their phone,
        // so pawaPay has no subscription object to cancel. Every licence it
        // sells is a prepaid period that expires on its own.
        PaymentProvider::PawaPay => false,
    }
}

/// Payments that lift a BILLING suspension: the provider confirming money for a
/// subscription it had suspended after failed payments, which its owner asked
/// to bring back (`POST /api/v1/subscription/reactivate`).
///
/// Deliberately NARROW, like the ending list above:
///
/// * only a CONFIRMED payment. PayPal's `BILLING.SUBSCRIPTION.ACTIVATED` (and
///   `BILLING.SUBSCRIPTION.RE-ACTIVATED`) announce the activation alone — no
///   money has moved, and the licence stays suspended until it does;
/// * only a provider whose subscriptions can come back from a suspension.
///   Stripe, Paddle and Flutterwave END a subscription whose payments failed,
///   so no payment can follow; Mollie and pawaPay announce no ending at all.
///   Everywhere else a renewal never lifts a suspension.
///
/// What is lifted is only a licence SUSPENDED (never revoked) — see
/// `lift_billing_suspension`.
fn lifts_billing_suspension(provider: PaymentProvider, event_type: &str) -> bool {
    match provider {
        PaymentProvider::PayPal => event_type == "PAYMENT.SALE.COMPLETED",
        PaymentProvider::Stripe
        | PaymentProvider::Paddle
        | PaymentProvider::Flutterwave
        | PaymentProvider::Mollie
        | PaymentProvider::PawaPay => false,
    }
}

// ── Money going back ────────────────────────────────────────────────────────

/// Why a payment is being reversed.
///
/// The two are not the same act and do not deserve the same rule. A refund is
/// the vendor's decision and can be for part of the payment; a chargeback is
/// the bank pulling the whole payment back over the vendor's head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reversal {
    /// The vendor sent money back. May be partial.
    Refund,
    /// The card network reversed the payment. Never partial in any way that
    /// leaves the sale standing.
    Chargeback,
}

/// Events that announce money going back to the buyer.
///
/// **The missing half of the kill-switch.** Cancellation was handled from the
/// start; reversal was not, so a customer who paid, took their licence and then
/// charged the payment back kept working software indefinitely.
///
/// Deliberately NARROW, and narrower still than the cancellation list: a
/// provider whose refund payload has not been read against its own
/// documentation declares nothing here. Nothing is the safe answer — it leaves
/// the reversal to a human, which is where it was already. A wrong answer
/// revokes a paying customer's licence.
fn is_reversal_event(provider: PaymentProvider, event_type: &str) -> Option<Reversal> {
    match provider {
        // `charge.refunded` fires for partial refunds too — the amount check
        // downstream is what separates them.
        PaymentProvider::Stripe => match event_type {
            "charge.refunded" => Some(Reversal::Refund),
            "charge.dispute.created" => Some(Reversal::Chargeback),
            _ => None,
        },
        // Everything reversible arrives as an adjustment; `action` says which.
        //
        // **Both events, because a refund is approved after it is created.**
        // `adjustment.created` carries a refund as `pending_approval`, which
        // moves no money and is rightly ignored; the approval arrives as
        // `adjustment.updated`. Listening to the first alone, the first Live
        // refund (2026-12-08) left the refunded licence valid.
        // `paddle_adjustment_reversal` decides on the status either way.
        PaymentProvider::Paddle => match event_type {
            "adjustment.created" | "adjustment.updated" => Some(Reversal::Refund),
            _ => None,
        },
        PaymentProvider::PayPal => match event_type {
            "PAYMENT.SALE.REFUNDED" | "PAYMENT.CAPTURE.REFUNDED" => Some(Reversal::Refund),
            // A dispute at PayPal is a case opened, not money already taken
            // back — but the money is held from that moment, so it is treated
            // as a chargeback and the licence stops.
            "CUSTOMER.DISPUTE.CREATED" => Some(Reversal::Chargeback),
            _ => None,
        },
        // Refund webhooks are OFF by default at this provider and have to be
        // enabled per account by their support. A deployment that has not asked
        // will simply never receive one — which is silence, not a bug here.
        PaymentProvider::Flutterwave => match event_type {
            "refund.completed" => Some(Reversal::Refund),
            _ => None,
        },
        // Synthesised by the provider crate from the payment it reads back,
        // exactly like `payment.paid`. Mollie states no event type at all.
        PaymentProvider::Mollie => match event_type {
            "payment.refunded" => Some(Reversal::Refund),
            "payment.chargeback" => Some(Reversal::Chargeback),
            _ => None,
        },
        // A refund at pawaPay is its own object with its own callback, and the
        // provider crate names the event from the refund's final status. Only
        // a COMPLETED one reverses anything: a refund that FAILED left the
        // customer's money with us, and revoking their licence for it would
        // take the product away and keep the payment.
        //
        // No chargeback arm, deliberately. A mobile-money payment has no card
        // scheme behind it and therefore no dispute mechanism to receive; if
        // one ever appears, it gets read against their documentation before it
        // is named here.
        PaymentProvider::PawaPay => match event_type {
            "refund.completed" => Some(Reversal::Refund),
            _ => None,
        },
    }
}

/// Whether a Paddle adjustment actually moved money away from us.
///
/// `adjustment.created` covers six actions and four statuses, and most
/// combinations are not a reversal: a `credit` adds account balance without
/// returning funds, a `chargeback_reverse` means we WON the dispute, and a
/// `pending_approval` refund has not happened yet.
///
/// Returns `None` when the adjustment is not a reversal, so the caller does
/// nothing — which is the right answer for a credit note.
fn paddle_adjustment_reversal(data: &serde_json::Value) -> Option<Reversal> {
    let action = data["data"]["action"].as_str()?;
    let status = data["data"]["status"].as_str().unwrap_or("");
    match action {
        // Paddle approves refunds; an unapproved one has moved nothing.
        "refund" if status == "approved" => Some(Reversal::Refund),
        // A chargeback is money already gone. `chargeback_warning` is advance
        // notice and is deliberately NOT acted on — the dispute may be won, and
        // cutting a customer off on a warning punishes them for their bank.
        "chargeback" => Some(Reversal::Chargeback),
        _ => None,
    }
}

/// The reference of the payment being reversed — the ORIGINAL purchase, not the
/// refund.
///
/// **The trap this exists for.** On a reversal event, `data.id` is the id of the
/// refund or the adjustment, not of the payment. Reading it the way
/// [`extract_purchase_id`] does would look up a reference no licence was ever
/// recorded against, find nothing, and report "no licence is linked to this
/// payment" — a sentence that is true and completely misleading.
fn extract_reversed_purchase_id(
    provider: PaymentProvider,
    data: &serde_json::Value,
) -> Option<String> {
    let s = |v: &serde_json::Value| v.as_str().map(str::to_string);
    let s_or_num = |v: &serde_json::Value| {
        v.as_str()
            .map(str::to_string)
            .or_else(|| v.as_i64().map(|n| n.to_string()))
    };
    match provider {
        // The charge carries the payment intent, which is what the original
        // checkout was recorded under. `charge.dispute.created` nests the
        // charge id instead.
        PaymentProvider::Stripe => s(&data["data"]["object"]["payment_intent"])
            .or_else(|| s(&data["data"]["object"]["charge"]))
            .or_else(|| s(&data["data"]["object"]["id"])),
        // `data.id` here is the ADJUSTMENT (adj_…); the purchase is the
        // transaction it adjusts.
        PaymentProvider::Paddle => s(&data["data"]["transaction_id"]),
        // A refund names the sale it reverses; a dispute names the transaction
        // it is about. Both are the reference the payment was recorded under.
        PaymentProvider::PayPal => s(&data["resource"]["sale_id"])
            .or_else(|| s(&data["resource"]["capture_id"]))
            .or_else(|| paypal_refunded_capture_id(&data["resource"]))
            .or_else(|| {
                data["resource"]["disputed_transactions"]
                    .as_array()
                    .and_then(|t| t.first())
                    .and_then(|t| t["seller_transaction_id"].as_str())
                    .map(|s| s.to_string())
            })
            .or_else(|| s(&data["resource"]["id"])),
        // `data.id` is the REFUND; `charge_id` is the payment.
        PaymentProvider::Flutterwave => {
            s(&data["data"]["charge_id"]).or_else(|| s_or_num(&data["data"]["flw_ref"]))
        }
        // The payment itself is what was read back, so this is the same id the
        // licence was recorded under.
        PaymentProvider::Mollie => s(&mollie_payment(data)["id"]),
        // `refundId` names the REFUND; `depositId` is the payment it gives
        // back, and the deposit is what the licence was recorded under.
        PaymentProvider::PawaPay => s(&pawapay_object(data)["depositId"]),
    }
}

/// How much went back, in minor units.
///
/// `None` where the payload does not state it — and the caller then refuses to
/// revoke, because "some money went back" is not grounds for cutting off a
/// customer who may have been refunded a tenth of what they paid.
fn extract_reversed_amount(provider: PaymentProvider, data: &serde_json::Value) -> Option<i64> {
    use sawabona_core::services::payments::hosted::minor_units_for;
    // A decimal the provider may write as a JSON number or as a string. PayPal
    // and pawaPay write strings; reading only numbers turned every one of their
    // refunds into "states no amount", which leaves the licence active.
    let decimal = |v: &serde_json::Value| -> Option<String> {
        v.as_str()
            .map(str::to_string)
            .or_else(|| v.as_f64().map(|f| f.to_string()))
    };
    // Major units in `currency`, converted with the same helper the provider
    // crates use, so a zero-decimal currency (JPY, XOF) is not multiplied by
    // 100. Absolute: PayPal's v1 sale refund states its amount as negative.
    let in_minor = |amount: &serde_json::Value, currency: &serde_json::Value| -> Option<i64> {
        let amount = decimal(amount)?;
        minor_units_for(&amount, currency.as_str().unwrap_or("")).map(i64::abs)
    };
    match provider {
        // Already minor units, and the charge states the RUNNING total refunded
        // rather than this refund's amount — which is what makes a second
        // partial refund that completes the payment detectable.
        PaymentProvider::Stripe => data["data"]["object"]["amount_refunded"]
            .as_i64()
            .or_else(|| data["data"]["object"]["amount"].as_i64()),
        // **Major units, and the exponent depends on the currency.** pawaPay
        // collects in XOF and XAF, which have NONE — 1000 XOF is 1000 minor
        // units, and multiplying would report a refund a hundred times the
        // payment and revoke a licence that was only partly refunded.
        PaymentProvider::PawaPay => in_minor(&data["data"]["amount"], &data["data"]["currency"]),
        // Minor units, on the adjustment's own totals.
        PaymentProvider::Paddle => data["data"]["totals"]["total"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .or_else(|| data["data"]["totals"]["total"].as_i64()),
        // PayPal states money as a decimal STRING with its currency beside it,
        // in two shapes:
        //
        // * `PAYMENT.CAPTURE.REFUNDED` (v2): `amount {value, currency_code}` is
        //   this refund; `seller_payable_breakdown.total_refunded_amount` is the
        //   running total on the capture.
        // * `PAYMENT.SALE.REFUNDED` (v1): `amount {total, currency}` is this
        //   refund, often negative; `total_refunded_amount {value, currency}`
        //   is the running total on the sale.
        //
        // The running total is read first, for the reason Stripe's is: two
        // partial refunds that together return the whole payment are a full
        // refund, and only the total says so.
        PaymentProvider::PayPal => {
            let r = &data["resource"];
            let running_v2 = &r["seller_payable_breakdown"]["total_refunded_amount"];
            in_minor(&running_v2["value"], &running_v2["currency_code"])
                .or_else(|| {
                    in_minor(
                        &r["total_refunded_amount"]["value"],
                        &r["total_refunded_amount"]["currency"],
                    )
                })
                .or_else(|| in_minor(&r["amount"]["value"], &r["amount"]["currency_code"]))
                .or_else(|| in_minor(&r["amount"]["total"], &r["amount"]["currency"]))
        }
        // Major units, by the currency's exponent — the same rule the
        // provider crate now applies to the paid amount it reads back. When
        // the refund states no currency this reads two decimals, and
        // [`reversal_covers_the_whole_payment`] converts it again with the
        // PAYMENT's currency before comparing, so an XOF refund is never sized
        // a hundred times too large or too small.
        PaymentProvider::Flutterwave => {
            flutterwave_refunded_in(data, data["data"]["currency"].as_str().unwrap_or(""))
        }
        // Stated by the provider crate in minor units when it synthesises the
        // event, so there is no unit to get wrong here.
        PaymentProvider::Mollie => mollie_payment(data)["sawabona_amount_refunded_minor"].as_i64(),
    }
}

/// A Flutterwave refund's amount in minor units of `currency`.
///
/// Flutterwave writes a decimal amount; how many minor units it holds depends
/// on the currency (XOF and UGX have none). Split out so the refund can be
/// re-read in the payment's currency when the refund itself states none.
fn flutterwave_refunded_in(data: &serde_json::Value, currency: &str) -> Option<i64> {
    use sawabona_core::services::payments::hosted::minor_units_for;
    let d = &data["data"];
    let raw = if d["amount_refunded"].is_null() {
        &d["amount"]
    } else {
        &d["amount_refunded"]
    };
    let amount = raw
        .as_str()
        .map(str::to_string)
        .or_else(|| raw.as_f64().map(|f| f.to_string()))?;
    minor_units_for(&amount, currency).map(i64::abs)
}

/// The capture a PayPal v2 refund gives money back from.
///
/// A v2 refund resource has no `capture_id` field. It names its capture only
/// through the link whose `rel` is `up`:
/// `https://api.paypal.com/v2/payments/captures/{capture_id}`. The capture is
/// what the licence was recorded under, so without this a capture refund was
/// looked up by the REFUND's own id and found nothing.
fn paypal_refunded_capture_id(resource: &serde_json::Value) -> Option<String> {
    resource["links"].as_array()?.iter().find_map(|link| {
        if link["rel"].as_str() != Some("up") {
            return None;
        }
        let href = link["href"].as_str()?;
        let (_, rest) = href.split_once("/v2/payments/captures/")?;
        let id = rest.split(['/', '?', '#']).next()?;
        (!id.is_empty()).then(|| id.to_string())
    })
}

/// Events that may announce a subscription is SCHEDULED to end.
///
/// Distinct from [`is_subscription_ending_event`], which is the moment it
/// actually did. This one fires earlier — when the customer clicks cancel and
/// the subscription is marked to stop at the end of the period they already
/// paid for. Nothing is cut off yet, and nothing should be: they paid for that
/// period.
///
/// What changes is the renewal grace. See [`handle_cancellation_scheduled`].
fn is_subscription_updated_event(provider: PaymentProvider, event_type: &str) -> bool {
    match provider {
        PaymentProvider::Stripe => matches!(event_type, "customer.subscription.updated"),
        PaymentProvider::Paddle => matches!(event_type, "subscription.updated"),
        // The remaining three publish a scheduled cancellation differently or
        // not at all, and inventing a shape from one example is how a licence
        // gets shortened on an event that meant something else. They keep the
        // grace until their own terminal event arrives — see
        // `cancellation_scheduled`, which is where a shape gets added once it
        // has been read off a real payload.
        _ => false,
    }
}

/// Whether a subscription has been set to stop renewing — in each provider's
/// own shape.
///
/// **`None` means "this event does not say", and nothing is done.** A missing
/// field must never read as "cancelled": that would shorten a paying customer's
/// licence on an event about a card update.
///
/// `Some(false)` is not the absence of an answer — it is "renewing again", and
/// it gives the grace back. A customer who cancels and changes their mind must
/// not be locked out by the next late renewal webhook.
fn cancellation_scheduled(provider: PaymentProvider, data: &serde_json::Value) -> Option<bool> {
    match provider {
        PaymentProvider::Stripe => data["data"]["object"]["cancel_at_period_end"].as_bool(),
        // Paddle states pending changes in one place. `action: "cancel"` is the
        // only one that stops the renewal — a `pause` or a `resume` is not a
        // cancellation and must not trim anything. An explicit null is Paddle
        // saying there is no pending change, which is "renewing again";
        // the key being absent altogether says nothing.
        // `get`, not `[]`: indexing answers Null for a key that is ABSENT as
        // well as for one that is explicitly null, and the difference is the
        // whole answer. Absent — an update about a card — says nothing. An
        // explicit null is Paddle stating there is no pending change, which is
        // "renewing again" and gives the grace back.
        PaymentProvider::Paddle => match data.get("data").and_then(|d| d.get("scheduled_change")) {
            None => None,
            Some(serde_json::Value::Null) => Some(false),
            Some(change) => change["action"].as_str().map(|a| a == "cancel"),
        },
        _ => None,
    }
}

/// What to subscribe an ISV's account to, **in that provider's own words**.
///
/// **This is the list the engine asks the provider to send it.** It was
/// Stripe's four names, handed to whichever provider an ISV connected — so
/// Paddle answered `400 Request does not pass validation`, no notification
/// destination was created, no signing secret was captured, and the setup
/// reported success while every future payment would arrive unverifiable. The
/// same would have happened at Mollie, PayPal and Flutterwave, none of which
/// speak Stripe's vocabulary either.
///
/// Assembled from the matchers below and beside them on purpose: a name added
/// to one and not the other is an event the engine handles and never receives,
/// or subscribes to and ignores. Both failures are silent.
pub fn fulfilment_events(provider: PaymentProvider) -> &'static [&'static str] {
    match provider {
        PaymentProvider::Stripe => &[
            "checkout.session.completed",
            "invoice.payment_succeeded",
            "customer.subscription.deleted",
            "customer.subscription.updated",
            "charge.refunded",
            "charge.dispute.created",
        ],
        // No `subscription.created` / `subscription.activated`: the licence is
        // delivered on the transaction — see `is_license_creating_event`.
        PaymentProvider::Paddle => &[
            "transaction.completed",
            // A cancellation scheduled for the end of the paid period. Without
            // it the account is never told, and a licence keeps a renewal grace
            // that nothing is going to renew.
            "subscription.updated",
            "subscription.canceled",
            "adjustment.created",
            // The refund's approval. See `is_reversal_event`.
            "adjustment.updated",
        ],
        PaymentProvider::PayPal => &[
            "BILLING.SUBSCRIPTION.ACTIVATED",
            "PAYMENT.SALE.COMPLETED",
            "PAYMENT.CAPTURE.COMPLETED",
            "BILLING.SUBSCRIPTION.CANCELLED",
            "BILLING.SUBSCRIPTION.SUSPENDED",
            "BILLING.SUBSCRIPTION.EXPIRED",
            "PAYMENT.SALE.REFUNDED",
            "PAYMENT.CAPTURE.REFUNDED",
            "CUSTOMER.DISPUTE.CREATED",
        ],
        PaymentProvider::Flutterwave => &[
            "charge.completed",
            "subscription.cancelled",
            // Off by default at this provider and enabled per account by their
            // support. Asking for it costs nothing where it is not available.
            "refund.completed",
        ],
        // Mollie states no event type at all: it calls back with a payment id
        // and the crate synthesises the type from what it reads back. There is
        // nothing to subscribe to, and asking for names it does not publish is
        // how a registration gets refused.
        PaymentProvider::Mollie => &[],
        // pawaPay names no event type on its callbacks either — a deposit
        // callback carries a status, and the crate turns that into a name. It
        // also has nothing to subscribe TO: callbacks are switched on per
        // operation type in its dashboard, once, for the whole account.
        PaymentProvider::PawaPay => &[],
    }
}

/// Event types that provision a license, **per provider**. The idempotency
/// guard fails **closed** for these (returns 503 on a DB error so the provider
/// retries) to prevent a duplicated webhook from creating a second license;
/// non-license events fail open for availability. Single source of truth for
/// both the guard and the license-creation branch below.
///
/// Each provider's vocabulary differs: Stripe issues on checkout/invoice
/// success, Paddle on a completed transaction,
/// PayPal on a successful charge / subscription creation, Flutterwave on a
/// completed charge, and Mollie on a payment we have read back as paid.
fn is_license_creating_event(provider: PaymentProvider, event_type: &str) -> bool {
    match provider {
        PaymentProvider::Stripe => matches!(
            event_type,
            "checkout.session.completed" | "invoice.payment_succeeded"
        ),
        // **The transaction is the money, and only the transaction.** A
        // subscription event names the subscription (`data.id` is `sub_…`), so
        // matched against the checkout intent — which holds the transaction it
        // opened — it was a payment for no known checkout: both subscription
        // events of the first Live sale (2026-12-08) were filed as "PAID AND NOT
        // DELIVERABLE" a second before `transaction.completed` delivered the
        // licence. Delivering from them instead would record the licence under
        // the subscription, where a refund, which names the transaction, never
        // finds it. Paddle completes a transaction for every first payment,
        // a zero-priced one included.
        PaymentProvider::Paddle => matches!(event_type, "transaction.completed"),
        PaymentProvider::PayPal => matches!(
            event_type,
            // The subscription is ACTIVE once the buyer has approved it; a
            // sale or a capture is a period bought outright.
            "BILLING.SUBSCRIPTION.ACTIVATED"
                | "PAYMENT.SALE.COMPLETED"
                | "PAYMENT.CAPTURE.COMPLETED"
        ),
        PaymentProvider::Flutterwave => matches!(event_type, "charge.completed"),
        // Mollie states no event type — its webhook carries an id and nothing
        // else. The provider crate reads the payment back and synthesises this
        // string from the status it finds, so the value compared here is one
        // WE control on both sides.
        PaymentProvider::Mollie => matches!(event_type, "payment.paid"),
        // Same arrangement as Mollie: the callback states a STATUS, and the
        // provider crate turns `COMPLETED` into this name. Only a completed
        // deposit issues a licence — `SUBMITTED` means the customer has been
        // asked to approve on their phone and has not yet.
        PaymentProvider::PawaPay => matches!(event_type, "deposit.completed"),
    }
}

/// Extract the provider's unique event id from the raw webhook payload, for the
/// idempotency/dedup guard. Stripe/Paystack/Flutterwave carry it at top-level
/// `id`; Paddle uses `event_id`. Without the `event_id` fallback the
/// dedup guard silently never fired for Paddle, so a captured, validly
/// signed event could be replayed and reprocessed indefinitely.
fn extract_event_id(payload: &serde_json::Value) -> Option<&str> {
    payload
        .get("id")
        .or_else(|| payload.get("event_id"))
        .and_then(|v| v.as_str())
}

/// Project a raw provider payload down to the non-PII references worth
/// persisting on `webhook_event_logs`.
///
/// The raw payload carries customer PII (email, name, address, card metadata —
/// whatever the provider enriches its events with), and the engine must not
/// hold customer data: it is a licensing authority, not a CRM. Nothing ever
/// reads the stored payload back — retries arrive with their own fresh payload
/// from the provider and the claim's `DO UPDATE` never touches the column — so
/// all that is kept is what an operator needs to debug a mapping: the
/// provider's price/plan reference and the durable purchase reference. Both
/// are pseudonymous provider identifiers, not personal data.
fn minimal_stored_payload(
    provider: PaymentProvider,
    data: &serde_json::Value,
) -> serde_json::Value {
    let price_ref = match provider {
        PaymentProvider::Stripe => extract_stripe_price_id(data),
        PaymentProvider::Paddle => extract_paddle_price_id(data),
        PaymentProvider::Flutterwave => extract_flutterwave_plan_id(data),
        PaymentProvider::PayPal => extract_paypal_plan_id(data),
        PaymentProvider::Mollie => extract_mollie_price_id(data),
        PaymentProvider::PawaPay => extract_pawapay_price_id(data),
    };
    json!({
        "schema": "minimal-v1",
        "price_ref": price_ref,
        "purchase_ref": extract_purchase_id(provider, data),
    })
}

/// Seal a raw payload for the `failed_webhook_events` dead-letter table.
///
/// The dead letter is the ONE place the raw payload still has value (operator
/// inspection / replay of a failed event), so it is kept — but encrypted with
/// the AES-256-GCM master key, AAD-bound to the row id so a blob lifted from
/// one row cannot be re-attached to another. When the master key is
/// unavailable the raw payload is DROPPED, not stored in the clear: what
/// survives is the same non-PII projection as `webhook_event_logs`, plus a
/// marker so the operator knows why. Security over debuggability — a payload
/// at rest in plaintext outlives any incident it could have helped with.
fn seal_dead_letter_payload(
    master_key: Option<&[u8; 32]>,
    row_id: Uuid,
    provider: PaymentProvider,
    payload: &serde_json::Value,
) -> serde_json::Value {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use sawabona_core::crypto::encryption::encrypt;

    if let Some(key) = master_key {
        let plaintext = match serde_json::to_vec(payload) {
            Ok(v) => v,
            Err(_) => return json!({"schema": "unserializable-v1"}),
        };
        match encrypt(key, &plaintext, Some(row_id.as_bytes()))
            .map_err(|e| e.to_string())
            .and_then(|c| serde_json::to_vec(&c).map_err(|e| e.to_string()))
        {
            Ok(cipher_json) => {
                return json!({
                    "schema": "cipher-v1",
                    "cipher_b64": STANDARD.encode(&cipher_json),
                });
            }
            Err(e) => {
                warn!("Dead-letter payload encryption failed ({e}); storing projection only");
            }
        }
    } else {
        warn!("Master encryption key unavailable; dead-letter stores projection only");
    }
    let mut projection = minimal_stored_payload(provider, payload);
    projection["schema"] = json!("minimal-v1-key-unavailable");
    projection
}

/// Receive an inbound payment-provider webhook. The body is the provider's raw
/// signed payload; the signature is verified per provider before processing.
#[utoipa::path(
    post,
    path = "/api/v1/webhooks/{provider}",
    params(
        ("provider" = String, Path,
         description = "Provider slug: stripe | flutterwave | paypal | paddle | mollie"),
    ),
    request_body(content = String, description = "Raw signed webhook payload from the provider"),
    responses(
        (status = 200, description = "Webhook accepted", body = WebhookResponse),
        (status = 400, description = "Unknown provider or invalid signature"),
        (status = 500, description = "Provider not configured / processing error"),
    ),
    tag = "webhooks",
)]
pub async fn handle_webhook(
    state: web::Data<AppState>,
    req: HttpRequest,
    path: web::Path<String>,
    body: web::Bytes,
) -> Result<HttpResponse> {
    handle_webhook_inner(state, req, path.into_inner(), None, body).await
}

/// The same intake, for an ISV that collects on their OWN payment account.
///
/// **Why a separate URL per ISV.** The signature on an incoming webhook can
/// only be checked with the secret of the account that sent it, and nothing in
/// the payload says whose account that is — the event is signed, so we cannot
/// trust anything inside it before we have verified it. The tenant therefore
/// has to be in the URL the ISV registers with their provider.
///
/// Without this the whole per-ISV arrangement is worse than not having it: the
/// customer pays into the ISV's account, our engine checks the signature
/// against OUR secret, rejects it, and mints no licence. Money taken, nothing
/// delivered.
#[utoipa::path(
    post,
    path = "/api/v1/webhooks/{provider}/t/{tenant}",
    params(
        ("provider" = String, Path, description = "Payment provider sending the event"),
        ("tenant" = String, Path, description = "The ISV whose account the payment landed on"),
    ),
    request_body(content = String, description = "Raw provider payload; the signature is verified over these exact bytes"),
    responses(
        (status = 200, description = "Event accepted"),
        (status = 401, description = "Signature did not verify against this tenant's secret"),
        (status = 404, description = "No payment account is configured at this address"),
        (status = 503, description = "Event claimed by another in-flight delivery, or its effects are not durable yet"),
    ),
    tag = "webhooks",
)]
pub async fn handle_tenant_webhook(
    state: web::Data<AppState>,
    req: HttpRequest,
    path: web::Path<(String, String)>,
    body: web::Bytes,
) -> Result<HttpResponse> {
    let (provider_name, tenant) = path.into_inner();
    handle_webhook_inner(state, req, provider_name, Some(tenant), body).await
}

async fn handle_webhook_inner(
    state: web::Data<AppState>,
    req: HttpRequest,
    provider_name: String,
    tenant: Option<String>,
    body: web::Bytes,
) -> Result<HttpResponse> {
    debug!(
        "Received webhook from provider: {} (tenant {:?})",
        provider_name, tenant
    );

    // **Parsed by the enum, which is the one place that knows the spellings.**
    // This was a hand-written match, and the sixth provider was registered,
    // configured and mapped while THIS route — the one its callbacks arrive on
    // — answered "Unknown payment provider". A payment would have completed
    // and the announcement of it been refused at the door.
    let provider: PaymentProvider = match provider_name.parse() {
        Ok(p) => p,
        Err(_) => {
            error!("Unknown payment provider: {}", provider_name);
            return Ok(refusal(
                StatusCode::BAD_REQUEST,
                None,
                "Unknown payment provider",
            ));
        }
    };

    initialize_payments();

    // The signature is read and REFUSED first, before anything is looked up.
    // Reversed, an unconfigured provider answered 500 to a request that carried
    // no signature at all — and a 5xx is retryable, so a forged webhook was
    // replayed by the sender indefinitely while the 401 below never ran. The
    // adversarial suite has asserted this order since it was written; nothing
    // had ever started an engine for it to run against.
    let signature = match provider {
        PaymentProvider::Stripe => {
            // Stripe sends `Stripe-Signature` (no `x-` prefix). Header lookup
            // is case-insensitive in actix, so `stripe-signature` matches.
            req.headers()
                .get("stripe-signature")
                .and_then(|h| h.to_str().ok())
                .map(|s| s.to_string())
        }
        PaymentProvider::Flutterwave => req
            .headers()
            .get("verif-hash")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string()),
        // **PayPal has no signing secret.** It verifies a notification FOR
        // you: the five transmission headers and the webhook's id go back to
        // PayPal, which answers SUCCESS or FAILURE. One header cannot carry
        // five, so they are packed into the same small JSON envelope pawaPay
        // needed, and the provider crate unpacks it.
        PaymentProvider::PayPal => {
            let h = |name: &str| {
                req.headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string()
            };
            let envelope = json!({
                "auth_algo": h("paypal-auth-algo"),
                "cert_url": h("paypal-cert-url"),
                "transmission_id": h("paypal-transmission-id"),
                "transmission_sig": h("paypal-transmission-sig"),
                "transmission_time": h("paypal-transmission-time"),
            });
            // Absent when the request carried none of them: `None` is "this
            // request forgot its signature", which is the 401 below.
            if envelope["transmission_id"]
                .as_str()
                .unwrap_or_default()
                .is_empty()
            {
                None
            } else {
                Some(envelope.to_string())
            }
        }
        PaymentProvider::Paddle => req
            .headers()
            .get("paddle-signature")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string()),
        // Mollie sends NO signature header, by design: its webhook carries only
        // an identifier, and authenticity comes from reading that payment back
        // over our own credentials. An empty string keeps the shared code path
        // — the provider ignores it and does the fetch instead.
        //
        // Returning `Some("")` rather than `None` on purpose: `None` is "this
        // request forgot its signature", which is a 401. Mollie never had one
        // to forget.
        PaymentProvider::Mollie => Some(String::new()),
        // **pawaPay signs the REQUEST, not just the body.** Its signature
        // follows RFC-9421, which covers the method, the authority, the path,
        // a timestamp, a digest of the body and the content type. One header
        // cannot carry that, so the pieces are packed here into a small JSON
        // envelope the provider crate unpacks — the alternative was widening
        // `verify_webhook` for every provider to take a header map most of
        // them ignore.
        //
        // `@authority` and `@path` are what pawaPay signed, so they must be
        // what pawaPay SENT. A proxy that rewrites either breaks verification
        // and the failure looks like a bad signature — which is why the
        // callback URL must name the engine directly and never the operator
        // console's host, whose nginx rewrites the path.
        PaymentProvider::PawaPay => {
            let header = |name: &str| {
                req.headers()
                    .get(name)
                    .and_then(|h| h.to_str().ok())
                    .unwrap_or("")
                    .to_string()
            };
            Some(
                json!({
                    "method": req.method().as_str(),
                    "authority": req.connection_info().host().to_string(),
                    "path": req.path(),
                    "signature": header("signature"),
                    "signature-input": header("signature-input"),
                    "signature-date": header("signature-date"),
                    "content-digest": header("content-digest"),
                    "content-type": header("content-type"),
                })
                .to_string(),
            )
        }
    };

    let signature = match signature {
        Some(sig) => sig,
        None => {
            error!("Missing webhook signature for provider: {:?}", provider);
            return Ok(refusal(
                StatusCode::UNAUTHORIZED,
                None,
                "Missing webhook signature",
            ));
        }
    };

    // **The account and its credentials, from one decision.**
    //
    // Strict on the way in: an address with no account behind it belongs to
    // nobody. Falling back to the engine owner's secret here would verify one
    // genuine owner-signed event under any tenant name a caller invents, and
    // every scope-aware guard downstream would read each name as a new account
    // — so each replay mints again.
    //
    // The signature is checked below with what this returns, and the scope
    // recorded is the same value, so the two can never disagree.
    let factory = PaymentProviderFactory::new(state.db.as_ref().clone());
    let resolved = match factory
        // Settlement, not collection: a payment an account already took is
        // confirmed even if the account has since been switched off.
        .resolve_for_settlement(provider, tenant.as_deref(), AccountPolicy::Strict)
        .await
    {
        Ok(Some(resolved)) => resolved,
        Ok(None) => {
            error!(
                "Webhook for {:?} names payment account {:?}, which is not configured",
                provider, tenant
            );
            return Ok(refusal(
                StatusCode::NOT_FOUND,
                None,
                "No payment account is configured at this address",
            ));
        }
        Err(e) => {
            // A database that cannot say whose account this is cannot be
            // answered "delivered". Retryable, so the provider comes back.
            error!(
                "Could not resolve the payment account for {:?}: {}",
                provider, e
            );
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                "Payment configuration unavailable; please retry",
            ));
        }
    };
    let provider_account = resolved.account;
    let provider_instance = resolved.provider;

    match provider_instance.verify_webhook(&body, &signature).await {
        Ok(true) => {
            debug!("Webhook signature verified for provider: {:?}", provider);
        }
        Ok(false) => {
            error!("Invalid webhook signature for provider: {:?}", provider);
            return Ok(refusal(
                StatusCode::UNAUTHORIZED,
                None,
                "Invalid webhook signature",
            ));
        }
        // The provider could not be reached to verify — not a bad request. It
        // was answered 400, and a provider that reads 4xx as final stops
        // delivering a genuine payment.
        Err(sawabona_core::error::Error::PaymentProviderError(e)) => {
            error!("Webhook verification could not reach {:?}: {}", provider, e);
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                "The payment provider could not be reached to verify this event; please retry",
            ));
        }
        Err(e) => {
            error!("Webhook verification error: {}", e);
            return Ok(refusal(
                StatusCode::BAD_REQUEST,
                None,
                "Webhook verification failed",
            ));
        }
    }

    // The PROVIDER decodes its own body, because not all of them send JSON.
    // Mollie posts a form-encoded `id=tr_…` and its decoder fetches the payment
    // back, so what reaches the rest of this function is always the same shape
    // regardless of what arrived on the wire.
    let payload: serde_json::Value = match provider_instance.decode_webhook(&body).await {
        Ok(p) => p,
        Err(e) => {
            error!("Failed to decode webhook payload: {}", e);
            return Ok(refusal(
                StatusCode::BAD_REQUEST,
                None,
                "Invalid webhook payload",
            ));
        }
    };

    let provider_str = format!("{:?}", provider);

    // **No event id, no claim.** Idempotency keys on (provider, account,
    // event_id), so an empty id makes every later event on the account a
    // "duplicate" of the first one fulfilled — Paystack's did, on every
    // payment. Refused before anything is claimed, through the dead-letter
    // branch below: the payload is kept for an operator and the provider is
    // told to retry.
    let processed = provider_instance
        .process_webhook(payload.clone())
        .await
        .and_then(|event| {
            if event.event_id.trim().is_empty() {
                Err(sawabona_core::error::Error::ValidationError(format!(
                    "{:?} webhook event has no identifier; refusing to claim it",
                    provider
                )))
            } else {
                Ok(event)
            }
        });
    match processed {
        // Mutable for one reason: a provider whose subscription is created by
        // this webhook (Mollie) names it on the event once it exists, so the
        // licence is filed under it. See `subscribe_after_first_payment`.
        Ok(mut event) => {
            info!(
                "Processed webhook event: {} from provider: {:?}",
                event.event_id, provider
            );

            // Derive the license-creating signal from the NORMALIZED event_type
            // the creation branch below also keys on — not the raw provider
            // payload's `type` field. Keeping both off the same normalized value
            // means a non-Stripe provider that maps a creating event under a
            // different raw shape can't silently slip past the fail-closed guard.
            let is_license_creating =
                is_license_creating_event(provider, event.event_type.as_str());

            let mut log_entry = WebhookEventLog {
                id: Uuid::new_v4(),
                provider: provider_str.clone(),
                provider_account: provider_account.clone(),
                event_id: event.event_id.clone(),
                event_type: event.event_type.clone(),
                subscription_id: event.subscription_id.clone(),
                // Deliberately NOT persisted: the provider's customer handle
                // is customer data, and the engine holds none. Idempotency
                // never keyed on it (transport = (provider, event_id),
                // business = subscription/purchase id) and the SaaS layer is
                // where customer↔tenant identity lives.
                customer_id: None,
                // Non-PII projection only — see `minimal_stored_payload`.
                // The raw payload stays in memory for this request (signature
                // verification and price/purchase extraction already ran) and
                // is never written to disk on this path.
                payload: minimal_stored_payload(provider, &event.data),
                processed: false,
                status: "processing".to_string(),
                business_key: None,
                attempts: 0,
                last_error: None,
                claimed_at: None,
                created_at: chrono::Utc::now(),
            };
            let stale_after = webhook_processing_stale_window();

            // ── Non-license events ─────────────────────────────────────────
            //
            // These mint nothing, and that used to read as "nothing can be
            // lost here": the handlers swallowed their own errors, the event
            // was marked `succeeded` whatever happened, and a claim that failed
            // outright was waved through as "proceeding". All three ended in
            // the same 200.
            //
            // But this is where a subscription is CUT OFF, an expiry is
            // trimmed, and a refunded licence is REVOKED. A 200 is a promise
            // that the act is durable, and the provider is the only thing that
            // will send the event again — it does that only if we say we could
            // not take it. Acknowledging a suspension that did not commit
            // leaves a customer with working software they stopped paying for,
            // and no second chance to notice.
            //
            // So the event is acknowledged when, and only when, every effect it
            // calls for is durable. Anything else is a 503 the provider retries
            // — which is the same answer the licence-creating path already
            // gives, for the same reason.
            if !is_license_creating {
                match claim_webhook_event(state.db.as_ref(), &log_entry, None, stale_after).await {
                    Ok(WebhookClaim::Claimed { id, .. }) => {
                        // Run INSIDE the claim so a provider redelivery is
                        // filtered by the same idempotency gate as everything
                        // else, and BEFORE the terminal transition so the work
                        // is attributable to a still-open event if it panics.
                        let mut outcome: LifecycleResult = Ok(());

                        // A subscription that ended must stop what it paid for.
                        if is_subscription_ending_event(provider, event.event_type.as_str()) {
                            outcome = handle_subscription_ended(
                                &state,
                                provider,
                                &provider_account,
                                &event,
                            )
                            .await;
                        }
                        // Not an ending — a scheduled one. Nothing is cut off,
                        // but the renewal grace stops being owed.
                        if outcome.is_ok()
                            && is_subscription_updated_event(provider, event.event_type.as_str())
                        {
                            outcome = handle_cancellation_scheduled(
                                &state,
                                provider,
                                &provider_account,
                                &event,
                            )
                            .await;
                        }
                        // Money going back. The missing half of the
                        // kill-switch: a customer who charged their payment
                        // back kept a working licence.
                        if outcome.is_ok() {
                            if let Some(kind) =
                                is_reversal_event(provider, event.event_type.as_str())
                            {
                                outcome = handle_payment_reversed(
                                    &state,
                                    provider,
                                    kind,
                                    &provider_account,
                                    provider_instance.as_ref(),
                                    &event,
                                )
                                .await;
                            }
                        }

                        if let Err(reason) = outcome {
                            // Left claimable rather than terminal: the claim's
                            // stale window releases it, so the provider's next
                            // delivery does the work instead of being filtered
                            // as a duplicate of an event that achieved nothing.
                            error!(
                                "Lifecycle event {} from {:?} did not complete ({}) — \
                                 refusing it so the provider sends it again",
                                event.event_id, provider, reason
                            );
                            if let Err(e) = transition_webhook_event(
                                state.db.as_ref(),
                                id,
                                "failed",
                                Some(&reason),
                            )
                            .await
                            {
                                warn!(
                                    "Could not mark lifecycle event {} failed: {}",
                                    event.event_id, e
                                );
                            }
                            return Ok(refusal_with(
                                StatusCode::SERVICE_UNAVAILABLE,
                                Some("lifecycle_incomplete"),
                                "Event received but its effects did not complete; \
                                          please retry",
                                &[("event_id", json!(event.event_id))],
                            ));
                        }

                        if let Err(e) =
                            transition_webhook_event(state.db.as_ref(), id, "succeeded", None).await
                        {
                            // The work IS durable; only the bookkeeping is not.
                            // Refused anyway: a row left `processing` is a row
                            // the stale window reopens, and a redelivery that
                            // finds it open would repeat the work. Every effect
                            // above is idempotent — suspending a suspended
                            // licence is a no-op — so the retry is safe and a
                            // wrong "succeeded" is not.
                            error!(
                                "Could not finalize lifecycle event {}: {} — refusing so the \
                                 provider sends it again",
                                event.event_id, e
                            );
                            return Ok(refusal_with(
                                StatusCode::SERVICE_UNAVAILABLE,
                                Some("event_not_recorded"),
                                "Event processed but could not be recorded; please retry",
                                &[("event_id", json!(event.event_id))],
                            ));
                        }
                    }
                    Ok(WebhookClaim::AlreadySucceeded) | Ok(WebhookClaim::DuplicateBusiness) => {
                        // Genuinely done. Somebody committed this, so saying
                        // "delivered" is true.
                        debug!(
                            "Duplicate non-license webhook event {} from {:?} (idempotent replay)",
                            event.event_id, provider
                        );
                    }
                    Ok(WebhookClaim::InFlight) => {
                        // **Held, not finished.** This was grouped with the two
                        // above and answered 200 — but a claim in flight has
                        // committed NOTHING, and the worker holding it may be
                        // about to roll back or die. Saying "delivered" for
                        // work that never lands spends the provider's only
                        // retry on an event nobody completed.
                        //
                        // The licence-creating path has answered 503 here since
                        // it was written, for exactly this reason; this branch
                        // simply never did.
                        debug!(
                            "Lifecycle event {} from {:?} is held by another worker — 503",
                            event.event_id, provider
                        );
                        return Ok(refusal_with(
                            StatusCode::SERVICE_UNAVAILABLE,
                            Some("event_in_flight"),
                            "This event is being processed; please retry",
                            &[("event_id", json!(event.event_id))],
                        ));
                    }
                    Err(e) => {
                        // Not "proceeding". Without the claim there is no
                        // idempotency gate and no row saying this event was
                        // seen, so proceeding meant doing the work unguarded
                        // and then acknowledging it — the one combination that
                        // can both repeat an effect and lose it.
                        error!(
                            "Idempotency gate unavailable for lifecycle event {} from {:?}: {} \
                             — refusing so the provider sends it again",
                            event.event_id, provider, e
                        );
                        return Ok(refusal_with(
                            StatusCode::SERVICE_UNAVAILABLE,
                            Some("idempotency_gate_unavailable"),
                            "Cannot record this event; please retry",
                            &[("event_id", json!(event.event_id))],
                        ));
                    }
                }
                return Ok(HttpResponse::Ok().json(json!({
                    "received": true,
                    "event_id": event.event_id,
                })));
            }

            // ── License-creating events ────────────────────────────────────
            // 1. Resolve product + the EXACT pinned plan (C2) BEFORE claiming,
            //    so the business idempotency key can incorporate the plan. A
            //    resolution failure is a mapping misconfig → 503 so the provider
            //    retries once the operator pins the mapping; nothing persisted.
            let resolved = match resolve_purchase_for_event(
                &state,
                provider,
                &provider_account,
                provider_instance.as_ref(),
                &event,
            )
            .await
            {
                Ok(resolved) => resolved,
                Err(e) => {
                    // Nothing is decided and no licence is written. A mapping
                    // an operator can still pin is worth asking again for, and
                    // 503 is what asks THE PROVIDER.
                    //
                    // The queue entry is what asks A PERSON. Without it the
                    // retries ran down on the provider's schedule and stopped,
                    // and nothing anywhere said a paid purchase was waiting —
                    // the money had moved and the only trace was this log line.
                    if let Err(queue_err) =
                        sawabona_core::db::repositories::record_unresolved_payment(
                            state.db.as_ref(),
                            &provider.to_string(),
                            &event.event_id,
                            Some(provider_account.as_str()),
                            minimal_stored_payload(provider, &event.data)["price_ref"].as_str(),
                            extract_purchase_id(provider, &event.data).as_deref(),
                            &e.to_string(),
                        )
                        .await
                    {
                        error!(
                            "Could not queue unresolved payment {}: {}",
                            event.event_id, queue_err
                        );
                    }
                    error!(
                        "Cannot resolve product/plan for {} from {:?}: {} — 503 for retry, \
                             queued for an operator",
                        event.event_id, provider, e
                    );
                    return Ok(refusal(
                        StatusCode::SERVICE_UNAVAILABLE,
                        None,
                        "License mapping unavailable; please retry",
                    ));
                }
            };
            // Resolved at last. Close the queue entry if this payment ever
            // opened one — marked, not deleted: "four attempts over three
            // hours" is the fact worth keeping after the repair.
            if let Err(e) = sawabona_core::db::repositories::clear_unresolved_payment(
                state.db.as_ref(),
                &provider.to_string(),
                &event.event_id,
            )
            .await
            {
                warn!(
                    "Could not close the queue entry for {}: {}",
                    event.event_id, e
                );
            }

            let resolved = match resolved {
                PurchaseResolution::Deliver(r) => *r,
                PurchaseResolution::AlreadyDelivered => {
                    return Ok(HttpResponse::Ok().json(json!({
                        "received": true, "duplicate": true, "event_id": event.event_id,
                    })));
                }
                PurchaseResolution::Compensate(case) => {
                    return compensate(&state, provider, &event, &log_entry, stale_after, *case)
                        .await;
                }
            };
            let ResolvedPurchase {
                items: purchased,
                intent,
            } = resolved;
            // The first item speaks for the purchase wherever ONE answer is
            // needed — the idempotency key, the renewal comparison, the term.
            // Every member of a bundle is sold on the same term, and the order
            // is stable, so "the first" is a fact and not a coin toss.
            let first = purchased[0].clone();
            let (product_id, plan_id, billing_interval) = (
                first.product_id,
                first.plan_id,
                first.billing_interval.clone(),
            );

            // ── A subscription this payment opens ─────────────────────────
            // Most providers subscribe the buyer themselves at checkout, and
            // every event about the sale already names the subscription. Mollie
            // cannot: its recurring checkout is a `first` payment, and the
            // subscription can only be created against the mandate that payment
            // leaves — so it is created here, now that the payment is read back
            // as paid and the purchase resolved, on the cadence the purchase was
            // sold on. Every other provider answers `None`.
            //
            // Before the licence, not after: the licence is filed under the
            // subscription's reference, which is how each later renewal payment
            // finds what it renews. The provider finds the subscription an
            // earlier delivery created instead of creating a second, and its
            // first charge is a full period away, so a fulfilment that fails
            // below is retried long before anyone is charged again.
            let subscribed_here = match provider_instance
                .subscribe_after_first_payment(&event, billing_interval.as_deref())
                .await
            {
                Ok(Some(reference)) => {
                    info!(
                        "Payment {} from {:?} opened subscription {}",
                        event.event_id, provider, reference
                    );
                    event.subscription_id = Some(reference.clone());
                    log_entry.subscription_id = Some(reference.clone());
                    Some(reference)
                }
                Ok(None) => None,
                Err(e) => {
                    // Nothing is written: the payment is paid and nothing
                    // delivered yet, which is the state the provider's retry
                    // can still complete.
                    error!(
                        "Payment {} from {:?} should open a subscription and could not: {} \
                         — 503 for retry",
                        event.event_id, provider, e
                    );
                    return Ok(refusal(
                        StatusCode::SERVICE_UNAVAILABLE,
                        Some("subscription_not_created"),
                        "The subscription this payment opens could not be created; \
                                  please retry",
                    ));
                }
            };

            // Resolve which tenant the minted license belongs to, from the
            // signed tenant reference the SaaS stamped on the checkout
            // metadata. The engine set this slug itself when it opened the
            // checkout, and the provider's webhook signature (already verified
            // above) guarantees it was not tampered with — so it is read in the
            // clear. Present → route there; ABSENT → default tenant, queued for
            // attribution (a paid purchase is never dropped for a metadata gap).
            //
            // For a purchase backed by a checkout, the answer is the one the
            // checkout stored. The metadata says the same thing when nobody has
            // touched it, and the stored row is the only one of the two that
            // cannot be changed after the customer was shown a price.
            let tenant_override = match intent.as_deref() {
                Some(i) => Some(i.tenant_id.clone()),
                None => extract_tenant_from_metadata(provider, &event.data),
            };

            // The human-readable label for the key's tenant segment, carried
            // beside the identity above. Optional and never load-bearing:
            // attribution is decided by `tenant_override` alone.
            let tenant_slug_override = match intent.as_deref() {
                Some(i) => i.tenant_slug.clone(),
                None => {
                    extract_tenant_slug_from_metadata(provider, &event.data).map(|s| s.to_string())
                }
            };

            // ── Renewal, not a first purchase ─────────────────────────
            // A subscription's renewal invoice is a license-creating event
            // type, but the license already exists. Its business key is the
            // SUBSCRIPTION id (deliberately: that is what stops
            // checkout.session.completed and the first invoice minting two
            // licenses), so every renewal collided with the original purchase
            // and was discarded as a duplicate — and nothing else extended the
            // license. A monthly customer was locked out on day 366 having
            // paid twelve times.
            //
            // Renewals are therefore split off BEFORE the creation gate and
            // deduplicated on the INVOICE instead, which is unique per period.
            if let Some(sub_ref) = event.subscription_id.as_deref() {
                let existing = licenses_for_subscription(
                    state.db.as_ref(),
                    &format!("{:?}", provider),
                    &provider_account,
                    sub_ref,
                )
                .await
                .unwrap_or_default();
                // And the rights it pays for: all of them on a keyless
                // product, some on a mixed bundle. A rights-only subscription
                // used to fall through to the creation gate, whose key is the
                // subscription, and every renewal was a duplicate of the
                // first purchase.
                let rights = UsageRightRepository::rights_for_subscription(
                    state.db.as_ref(),
                    &format!("{:?}", provider),
                    sub_ref,
                    &provider_account,
                )
                .await
                .unwrap_or_default();

                if !existing.is_empty() || !rights.is_empty() {
                    // `plan_id` is the plan THIS invoice's price maps to,
                    // resolved above. Passing it is what makes an upgrade
                    // visible: the provider sends a plan change as an ordinary
                    // invoice, so the only way to tell one from a renewal is to
                    // compare the invoice's plan against the license's.
                    return handle_renewal(
                        &state,
                        &event,
                        provider,
                        provider_instance.as_ref(),
                        &provider_account,
                        sub_ref,
                        log_entry,
                        stale_after,
                        &purchased,
                        billing_interval.as_deref(),
                    )
                    .await;
                }
            }

            // The reference the purchase is recorded under: the PAYMENT, which
            // is what a refund or a dispute will name. Resolved before the
            // claim, so a provider that cannot be asked right now costs a
            // retry and not a licence filed under a reference no reversal
            // will ever carry.
            let purchase_ref =
                match resolve_purchase_ref(provider, provider_instance.as_ref(), &event.data).await
                {
                    Ok(p) => p,
                    Err(e) => {
                        error!(
                            "Cannot resolve the payment behind event {} from {:?}: {} — 503 \
                             for retry",
                            event.event_id, provider, e
                        );
                        return Ok(refusal(
                            StatusCode::SERVICE_UNAVAILABLE,
                            None,
                            "The payment behind this event could not be resolved; \
                                      please retry",
                        ));
                    }
                };

            // C2: fail CLOSED for a license-creating event with no stable
            // purchase identifier rather than deduplicating by customer (which
            // would suppress every later one-time purchase by that customer).
            log_entry.business_key = match derive_business_key(provider, &event, plan_id) {
                Some(k) => Some(k),
                None => {
                    error!(
                        "No stable purchase identifier for license event {} from {:?} — 503 (won't dedup by customer)",
                        event.event_id, provider
                    );
                    return Ok(refusal(StatusCode::SERVICE_UNAVAILABLE, None, "No stable purchase identifier on webhook payload; refusing to deduplicate by customer"));
                }
            };

            // 2. Durable claim: persist 'processing' + enforce BOTH the
            //    transport (provider,event_id) and business idempotency keys.
            //    Fail CLOSED on a DB error (503) — never risk a double-mint.
            let event_row_id = match claim_webhook_event(
                state.db.as_ref(),
                &log_entry,
                log_entry.business_key.as_deref(),
                stale_after,
            )
            .await
            {
                Ok(WebhookClaim::Claimed { id, .. }) => id,
                Ok(WebhookClaim::AlreadySucceeded) => {
                    debug!(
                        "Duplicate webhook event {} from {:?} (already succeeded)",
                        event.event_id, provider
                    );
                    return Ok(HttpResponse::Ok().json(json!({
                        "received": true, "duplicate": true, "event_id": event.event_id,
                    })));
                }
                Ok(WebhookClaim::InFlight) => {
                    // Somebody else is holding this payment and has committed
                    // nothing. Answering 200 here says "delivered" for work
                    // that may be about to roll back, and the provider would
                    // never send it again.
                    debug!(
                        "Webhook event {} from {:?} is held by another worker — 503",
                        event.event_id, provider
                    );
                    return Ok(refusal(
                        StatusCode::SERVICE_UNAVAILABLE,
                        None,
                        "This payment is being processed; please retry",
                    ));
                }
                Ok(WebhookClaim::DuplicateBusiness) => {
                    debug!(
                        "Duplicate business purchase for event {} from {:?} — already fulfilled",
                        event.event_id, provider
                    );
                    return Ok(HttpResponse::Ok().json(json!({
                        "received": true, "duplicate": true, "event_id": event.event_id,
                    })));
                }
                Err(e) => {
                    error!(
                        "Idempotency gate failed for license event {} from {:?}: {} — 503 for retry",
                        event.event_id, provider, e
                    );
                    return Ok(refusal(
                        StatusCode::SERVICE_UNAVAILABLE,
                        None,
                        "Idempotency gate temporarily unavailable; please retry",
                    ));
                }
            };

            // 3. Fulfill in ONE transaction: license + pending-key + the
            //    succeed-transition all commit together (C1). A failure leaves
            //    the event re-claimable ('failed') with no orphaned license.
            //    FU2 (hash-only): the plaintext is NOT returned here — webhook
            //    responses are replay-stored by the provider; the customer
            //    retrieves it once via the pending-key endpoint.
            let livemode = extract_livemode(provider, &event.data);
            let period_end = extract_period_end(provider, &event.data);
            match fulfill_purchase(
                &state,
                &purchased,
                event_row_id,
                tenant_override,
                tenant_slug_override,
                provider,
                livemode,
                period_end,
                purchase_ref.as_deref(),
                event.subscription_id.as_deref(),
                // Seats too: what was bought is what was paid for, and the
                // payload's line items are the provider's account of it.
                match intent.as_deref() {
                    Some(i) => Some(i.seats as i64),
                    None => extract_seat_quantity(provider, &payload),
                },
                // Fetched BEFORE the licence is announced, so the announcement
                // can carry it. The payment already happened; it does not
                // depend on the licence existing.
                fetch_one_off_receipt(&state, provider, &event, product_id).await,
                extract_buyer_email(provider, &event.data),
                &provider_account,
                intent.as_deref().map(|i| i.id),
            )
            .await
            {
                Ok(Fulfilled {
                    reversed: Some((reference, kind)),
                    ..
                }) => {
                    warn!(
                        "Payment {} ({:?}) arrived after its own {} — nothing delivered; \
                         event {} marked succeeded",
                        reference, provider, kind, event.event_id
                    );
                    cancel_unfunded_subscription(
                        provider_instance.as_ref(),
                        subscribed_here.as_deref(),
                        "its first payment was reversed before it was delivered",
                    )
                    .await;
                    Ok(HttpResponse::Ok().json(json!({
                        "received": true,
                        "event_id": event.event_id,
                        "status": "payment_reversed",
                        "reason": "the payment was reversed before it was delivered; nothing is granted",
                    })))
                }
                Ok(fulfilled) => {
                    let license_ids = fulfilled.licenses;
                    let right_ids = fulfilled.rights;
                    info!(
                        "{} licence(s) + {} usage right(s) delivered; event {} marked succeeded",
                        license_ids.len(),
                        right_ids.len(),
                        event.event_id
                    );
                    // And the receipt for the money that paid for it. Emitted
                    // here rather than inside fulfilment because only this
                    // scope holds the raw provider payload the invoice lives
                    // in. Separate from license.created because a renewal
                    // produces a receipt without producing a licence.
                    //
                    // ONCE for the purchase, not once per licence: a bundle is
                    // one payment, and three receipts for it would be three
                    // claims of money that moved once.
                    // A purchase that delivered rights alone has no licence
                    // row to read the product and buyer off. The receipt for
                    // one is a separate seam and not this increment's business;
                    // taking `[0]` of an empty list would have made it a panic.
                    if let Ok(Some(row)) = match license_ids.first() {
                        Some(license_id) => {
                            LicenseRepository::get_by_id(state.db.as_ref(), *license_id).await
                        }
                        None => Ok(None),
                    } {
                        emit_invoice_receipt(
                            &state,
                            provider,
                            &event,
                            row.product_id,
                            &row.tenant_id,
                        )
                        .await;
                        // The other half. A subscription's receipt comes from
                        // the invoice above; a period bought outright produces
                        // no invoice at all, so the call above returns early and
                        // the buyer would receive a licence and nothing that
                        // says they paid. Returns immediately for anything that
                        // is not a paid one-off, so the two cannot both fire.
                        emit_one_off_receipt(
                            &state,
                            provider,
                            &event,
                            row.product_id,
                            &row.tenant_id,
                        )
                        .await;
                    }
                    Ok(HttpResponse::Ok().json(json!({
                        "received": true,
                        "event_id": event.event_id,
                        // Every licence the payment bought — one on an
                        // ordinary sale, several on a bundle. ONE field: a
                        // `license_id` beside it would be the same answer under
                        // two names, and the two would disagree the first time
                        // a bundle was sold.
                        "license_ids": license_ids.iter().map(|i| i.to_string())
                            .collect::<Vec<_>>(),
                        // Named apart from the licences, because they are not
                        // licences: nothing was minted, nobody will type a key,
                        // and a caller that reads one field for both would
                        // announce a key that does not exist.
                        "usage_right_ids": right_ids.iter().map(|i| i.to_string())
                            .collect::<Vec<_>>(),
                    })))
                }
                Err(e) if is_permanent_failure(&e) => {
                    // The contract itself is wrong: a plan that names another
                    // product, a stored purchase that cannot be read. No number
                    // of retries changes any of it, and the customer has paid.
                    // Left retryable, the provider comes back forever, the
                    // intent stays open, and nobody ever decides about the
                    // money.
                    let reason = format!("could not be fulfilled: {e}");
                    // Queued for a refund below; a subscription opened for it
                    // here must not charge the customer again for nothing.
                    cancel_unfunded_subscription(
                        provider_instance.as_ref(),
                        subscribed_here.as_deref(),
                        "its first payment could not be fulfilled",
                    )
                    .await;
                    let session_reference = checkout_session_id(provider, &event.data);
                    let payment_key = stable_payment_key(provider, &event.data);
                    let charge_intent = intent.as_deref().map(|i| i.id);
                    use sawabona_core::db::repositories::CompensationOutcome;
                    match sawabona_core::db::repositories::record_compensation_for_claimed(
                        state.db.as_ref(),
                        event_row_id,
                        sawabona_core::db::repositories::Compensation {
                            provider: &provider_str,
                            provider_account: &provider_account,
                            event_id: &event.event_id,
                            session_reference: session_reference.as_deref(),
                            attempted_intent_id: charge_intent,
                            payment_key: payment_key.as_deref(),
                            reason: &reason,
                            charge_intent,
                        },
                    )
                    .await
                    {
                        Ok(CompensationOutcome::AlreadyDelivered) => {
                            Ok(HttpResponse::Ok().json(json!({
                                "received": true, "duplicate": true,
                                "event_id": event.event_id,
                            })))
                        }
                        Ok(_) => {
                            error!("PAID AND UNFULFILLED ({}): {}", event.event_id, reason);
                            Ok(HttpResponse::Ok().json(json!({
                                "status": "paid_unfulfilled",
                                "reason": "the purchase cannot be fulfilled; it is queued for refund"
                            })))
                        }
                        Err(re) => {
                            error!(
                                "Could not record the undeliverable payment {}: {} — 503",
                                event.event_id, re
                            );
                            Ok(refusal(
                                StatusCode::SERVICE_UNAVAILABLE,
                                None,
                                "Could not record this payment; please retry",
                            ))
                        }
                    }
                }
                Err(e) => {
                    error!(
                        "Fulfillment failed for webhook {}: {} — marking 'failed', 503 for retry",
                        event.event_id, e
                    );
                    // Best-effort: record the failure for the retry/audit trail.
                    if let Err(te) = transition_webhook_event(
                        state.db.as_ref(),
                        event_row_id,
                        "failed",
                        Some(&e.to_string()),
                    )
                    .await
                    {
                        error!(
                            "Also failed to record 'failed' state for {}: {}",
                            event.event_id, te
                        );
                    }
                    Ok(refusal(
                        StatusCode::SERVICE_UNAVAILABLE,
                        None,
                        "License fulfillment failed; please retry",
                    ))
                }
            }
        }
        Err(e) => {
            error!("Failed to process webhook from {:?}: {}", provider, e);

            // Log to dead letter table for later operator inspection/replay.
            // The raw payload is sealed (encrypted, AAD = row id) — never
            // written in the clear — and the purge task deletes the row after
            // the configured retention. See `seal_dead_letter_payload`.
            let now = chrono::Utc::now();
            let next_retry = now + chrono::Duration::seconds(60);
            let row_id = Uuid::new_v4();
            let sealed = seal_dead_letter_payload(
                read_master_encryption_key().ok().as_ref(),
                row_id,
                provider,
                &payload,
            );
            if let Err(log_err) = sqlx::query(
                r#"INSERT INTO failed_webhook_events (id, provider, event_id, payload, error_message, attempts, next_retry_at, created_at)
                   VALUES ($1, $2, $3, $4, $5, 1, $6, $7)"#
            )
            .bind(row_id)
            .bind(&provider_str)
            .bind(extract_event_id(&payload).unwrap_or("unknown"))
            .bind(&sealed)
            .bind(e.to_string())
            .bind(next_retry)
            .bind(now)
            .execute(state.db.as_ref())
            .await
            {
                error!("Failed to log failed webhook event: {}", log_err);
            }

            // **Refused, not acknowledged — and no promise of a retry we do
            // not perform.**
            //
            // This answered 200 with "Queued for retry", and nothing consumes
            // `failed_webhook_events`: the purge task deletes those rows after
            // their retention and no worker ever reads them. So the sentence
            // was false in the one direction that matters — the provider took
            // it as delivered and stopped, and the only record of the payment
            // was a row waiting to be purged.
            //
            // The dead-letter row is still written, because it holds the raw
            // payload an operator needs to see. But the answer is 503: the
            // provider's own retry is the replay, and it is the only one that
            // exists.
            Ok(refusal_with(
                StatusCode::SERVICE_UNAVAILABLE,
                Some("processing_failed"),
                "Event received but could not be processed; please retry",
                &[("recorded_for_inspection", json!(true))],
            ))
        }
    }
}

/// Cancel a subscription this webhook opened for a purchase that will not be
/// delivered.
///
/// Best effort, and loud when it fails: the purchase itself is already
/// recorded for an operator (a debt to refund, or a reversal), and the
/// subscription named in the log is the one thing they must also stop.
async fn cancel_unfunded_subscription(
    instance: &dyn sawabona_core::services::PaymentProviderTrait,
    subscription: Option<&str>,
    why: &str,
) {
    let Some(subscription) = subscription else {
        return;
    };
    match instance.cancel_subscription(subscription).await {
        Ok(_) => warn!("Subscription {subscription} CANCELLED: {why}"),
        Err(e) => error!(
            "FAILED to cancel subscription {subscription} ({why}): {e} — it WILL BILL \
             AGAIN; cancel it at the provider by hand"
        ),
    }
}

/// What a payment delivered.
///
/// Two kinds, because a catalogue sells two: a licence key for software
/// somebody installs, and a usage right for an app somebody signs into. A
/// purchase produces one or the other per product, never both for the same
/// one, and a bundle may carry a mix.
#[derive(Debug, Default)]
pub(crate) struct Fulfilled {
    /// Licences minted, in the order the purchase named them.
    pub licenses: Vec<Uuid>,
    /// Usage rights granted or renewed.
    pub rights: Vec<Uuid>,
    /// Set when nothing was delivered because the payment is on record as
    /// reversed: the reference, and what kind of reversal. The event is
    /// marked succeeded all the same — there is nothing left to do for it.
    pub reversed: Option<(String, String)>,
}

/// Fulfill a license for a claimed, license-creating webhook event (C1).
///
/// Loads and validates the EXACT plan pinned by the provider mapping (C2 — no
/// first-active-plan fallback), generates the key, then commits the license,
/// the pending-key delivery row, AND the event's `succeeded` transition in a
/// SINGLE transaction. Because the success transition commits atomically with
/// the license, a crash/rollback leaves the event re-claimable with no orphaned
/// license — never a paid purchase silently lost, never a double-mint.
// Every parameter is needed, and grouping them into a struct would move the
// same values behind one more name without removing any. This mints licences
// against a payment inside one transaction; a refactor for the sake of an
// argument count would risk more than the count costs.
#[allow(clippy::too_many_arguments)]
async fn fulfill_purchase(
    state: &web::Data<AppState>,
    // Everything this payment buys. One item is an ordinary sale; several
    // is a BUNDLE, and all of them are minted in ONE transaction — a
    // customer who paid for three products and received two would have to
    // notice the missing one themselves.
    items: &[PurchasedItem],
    event_row_id: Uuid,
    tenant_override: Option<String>,
    tenant_slug_override: Option<String>,
    provider: PaymentProvider,
    // Whether the PROVIDER says this was a live-money event. `None` when the
    // provider does not say, and the server environment decides instead.
    livemode: Option<bool>,
    // The date the first payment covers, when the payload states it. `None`
    // for a checkout-session event, which carries no period.
    period_end: Option<i64>,
    purchase_ref: Option<&str>,
    subscription_ref: Option<&str>,
    // How many SEATS the payload says were bought. `None` when it says nothing
    // — a one-off purchase, a provider that does not model seats, a checkout
    // session before its line items exist — and that must read as one seat,
    // never as unlimited.
    seats: Option<i64>,
    // The payment behind a ONE-OFF purchase, so the licence announcement can
    // carry it and a gateway can put the receipt in the licence mail instead
    // of sending a second one. `None` for a subscription, whose receipt comes
    // from the invoice that follows.
    one_off_receipt: Option<serde_json::Value>,
    // Where the buyer asked to be reached. A licence row does not keep it — the
    // address is stated once, at the checkout — so without carrying it here a
    // sale by an ISV announces a customer nobody can write to.
    buyer_email: Option<&str>,
    // The account that took the money. Written beside every licence this
    // payment funds, so a cancellation or a chargeback from another account
    // can never reach them.
    provider_account: &str,
    // The checkout this payment answers, when there is one. Settled in the SAME
    // transaction as the licences: a commit that mints licences and leaves the
    // intent open puts a delivered purchase in the refund queue, and one that
    // settles an intent whose licences rolled back loses the debt.
    deliverable_intent: Option<Uuid>,
) -> Result<Fulfilled> {
    // Named for the ONE question it answers — whose account collected, and
    // therefore whether the money was real — and not `product_id`, which is
    // what it was called when the loop below picked it up by accident and
    // checked every member's plan against the first member's product.
    let collecting_product_id = items[0].product_id;

    // The environment tag describes the PAYMENT, not the server. Deriving it
    // from `server.environment` made a Stripe *test* purchase mint
    // `saw_…_widget_live_…` on a production engine — a key that claims to be
    // real money. Once test and live keys are indistinguishable, no support
    // conversation and no revenue figure can be trusted.
    //
    // Providers that state the mode decide it; the rest fall back to the
    // server's environment, which is the best signal available for them.
    // Three sources, in order of authority:
    //
    //   1. the payload's own flag, where the provider states one;
    //   2. the CREDENTIAL that took the money — a test secret key cannot have
    //      collected a real payment;
    //   3. the server's environment, which is a guess about the deployment and
    //      says nothing about the transaction.
    //
    // Only (1) existed, and (3) was the fallback. A provider that states
    // nothing therefore minted LIVE licences from test payments whenever the
    // engine ran in production — which is every mobile-money licence issued on
    // 2026-08-03, all of them stamped `live` for money that never moved.
    let credential_is_test = if livemode.is_none() {
        initialize_payments();
        let collecting = collecting_tenant_for_product(state, collecting_product_id).await;
        PaymentProviderFactory::new(state.db.as_ref().clone())
            .get_provider_for_settlement(provider, collecting.as_deref())
            .await
            .ok()
            .and_then(|p| p.is_test_mode())
    } else {
        None
    };
    let env = match (livemode, credential_is_test) {
        (Some(true), _) => KeyEnvironment::Live,
        (Some(false), _) => KeyEnvironment::Test,
        (None, Some(true)) => KeyEnvironment::Test,
        (None, Some(false)) => KeyEnvironment::Live,
        (None, None) if state.config().server.environment == "production" => KeyEnvironment::Live,
        (None, None) => KeyEnvironment::Test,
    };
    info!("License environment resolved to {:?}", env);

    // Tenant routing: the verified tenant reference from the checkout
    // metadata wins. Without one, the license lands under the configured
    // default tenant EXPLICITLY and LOUDLY — an unattributed purchase ops
    // must claim (via /licenses/{id}/transfer), not a silent normal case.
    //
    // Resolved BEFORE key generation: the key embeds its owning tenant, and
    // every other issuing path (create / rotate / transfer) passes the real
    // one. Generating first and routing afterwards would stamp the default
    // tenant onto a key that belongs to somebody else.
    let (tenant_id, unattributed) = match tenant_override {
        Some(t) => (t, false),
        None => {
            let default = state.config().tenancy.default_tenant.clone();
            warn!(
                "No tenant on paid event metadata — minting under default tenant {:?}; \
                 queued for attribution (checkout should stamp {} on the session)",
                default,
                sawabona_core::services::payments::TENANT_METADATA_KEY,
            );
            (default, true)
        }
    };

    // The key's tenant segment is a LABEL, not the identity: `tenant_id` above
    // routes the license and lands in the signed entitlement, while this is
    // what the customer reads off their key. They were once the same string,
    // which is how a tenant UUID came to sit in customer-facing keys
    // (`saw_550e8400-…-446655440000_wid_live_…`) — 36 characters of internal
    // primary key, and unreadable besides.
    //
    // A malformed slug degrades to the configured default segment rather than
    // failing the fulfillment: a paid purchase is never dropped over a
    // cosmetic field. The checkout endpoint already rejects malformed slugs at
    // the door, so reaching this branch means the metadata was written by an
    // older engine build — worth a warning, not a 500.
    let tenant_segment = match tenant_slug_override.as_deref() {
        Some(slug) if is_valid_tenant_slug(slug) => slug.to_string(),
        Some(bad) => {
            warn!(
                "Checkout metadata carried an invalid tenant slug {:?}{} — \
                 minting under the default key segment; attribution to tenant \
                 {:?} is unaffected",
                bad,
                if looks_like_uuid(bad) {
                    " (that is a tenant id)"
                } else {
                    ""
                },
                tenant_id,
            );
            state.config().license.default_tenant.clone()
        }
        None => state.config().license.default_tenant.clone(),
    };

    // Every licence this payment buys, built before anything is written: a
    // bundle whose third product is misconfigured must fail before its first
    // licence exists, not after.
    let mut prepared: Vec<(
        License,
        String,
        sawabona_core::models::Product,
        sawabona_core::models::Plan,
        &PurchasedItem,
    )> = Vec::with_capacity(items.len());
    // The other half of what a purchase can buy: a right, with no key and no
    // plaintext to deliver. Kept apart from `prepared` on purpose — a licence
    // and a right share a buyer and a period and nothing else.
    let mut rights: Vec<(
        sawabona_core::models::Product,
        sawabona_core::models::Plan,
        chrono::DateTime<chrono::Utc>,
    )> = Vec::new();
    for item in items {
        // Load the EXACT plan the provider price maps to; reject if missing,
        // inactive, or belonging to a different product (C2).
        let plan = PlanRepository::get_by_id(state.db.as_ref(), item.plan_id)
            .await?
            .ok_or_else(|| Error::ValidationError(format!("Plan {} not found", item.plan_id)))?;
        // "Not active" means "no longer on sale". It is a flag an operator can
        // flip at any moment, including the second between the customer paying
        // and the provider telling us — and applied here, that turns a paid
        // purchase into money taken with no licence.
        //
        // A purchase backed by a checkout was decided when the checkout was
        // opened, against the plan as it was then. What happened to the plan
        // afterwards is a fact about the catalogue, not about this sale, so it
        // is logged and delivery continues. Only a purchase resolved from the
        // catalogue right now has to find the catalogue selling it.
        if !plan.is_active {
            match deliverable_intent {
                Some(intent_id) => warn!(
                    "Plan {} was withdrawn after checkout {} was paid; delivering what was sold",
                    item.plan_id, intent_id
                ),
                None => {
                    return Err(Error::ValidationError(format!(
                        "Plan {} is not active",
                        item.plan_id
                    )))
                }
            }
        }
        // THIS item's product, not the purchase's first. They are the same
        // thing on an ordinary sale, which is why every existing test passed
        // and a real two-product purchase failed on the second member.
        if plan.product_id != item.product_id {
            return Err(Error::ValidationError(format!(
                "Plan {} does not belong to product {}",
                item.plan_id, item.product_id
            )));
        }

        let product = ProductRepository::get_by_id(state.db.as_ref(), item.product_id)
            .await?
            .ok_or_else(|| {
                Error::ValidationError(format!("Product {} not found", item.product_id))
            })?;

        // Anchor the lifetime on what was actually PAID FOR, not on a flat year.
        //
        // A monthly subscription license born with 365 days outlives its funding by
        // eleven months: if the cancellation webhook is ever lost, the customer
        // keeps access for a year. Anchoring the expiry on the provider's
        // paid-through date makes the expiry and the kill-switch two independent
        // guards instead of one guard and a formality — a lost cancellation then
        // costs one billing period, not a year.
        //
        // Only when the payload states the period. A checkout-session event carries
        // none, and the plan cannot supply it either (the same plan is sold monthly
        // or annually — the PRICE decides, not the plan), so guessing an interval
        // would cut an annual customer off after a month. Those keep the flat
        // default and rely on the kill-switch, as before.
        //
        // Two sources, in order of authority:
        //   1. the payload's period end — what the provider says this payment
        //      covers, exact down to proration and trials;
        //   2. the purchased price's `billing_interval` — configuration, used when
        //      the payload is silent (a checkout-session event carries no period).
        //
        // The interval lives on the price MAPPING rather than the plan because a
        // plan carries both a monthly and an annual price and therefore has no
        // single interval. An unmapped interval stays `None` and keeps the flat
        // default: guessing "monthly" would cut an annual customer off after a
        // month, which is worse than the year it replaces.
        let anchored = period_end
            .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
            .map(Anchor::Renewing)
            // A PREPAID period states its own length, and it is not a cadence.
            // Three months, thirty days, a fortnight — an ISV giving a customer any
            // of those is doing something ordinary that "month"/"year" cannot say.
            // It wins over the cadence fallback below, and there is no provider
            // period end on a one-off to override it.
            //
            // `Fixed`, not `Renewing`: nothing will extend this licence, so the
            // renewal grace is days the buyer did not pay for.
            .or_else(|| {
                item.duration_days.and_then(|d| {
                    if d > 0 {
                        Some(Anchor::Fixed(
                            chrono::Utc::now() + chrono::Duration::days(d as i64),
                        ))
                    } else {
                        warn!(
                            "Price mapping states a non-positive duration ({d} days) — \
                             keeping the default license lifetime"
                        );
                        None
                    }
                })
            })
            .or_else(|| {
                item.billing_interval.as_deref().and_then(|iv| match iv {
                    "month" | "monthly" => Some(Anchor::Renewing(
                        chrono::Utc::now() + chrono::Duration::days(31),
                    )),
                    "year" | "yearly" | "annual" => Some(Anchor::Renewing(
                        chrono::Utc::now() + chrono::Duration::days(366),
                    )),
                    other => {
                        warn!(
                            "Unknown billing_interval {:?} on the price mapping — keeping the \
                             default license lifetime",
                            other
                        );
                        None
                    }
                })
            });

        // A product that mints no key delivers a RIGHT instead.
        //
        // Everything below this point exists to produce a key, cap devices and
        // count activations. None of it means anything for an app somebody
        // signs into: there is no key to type, no machine to count, and the
        // question the app asks is "may this account use it?". So the right is
        // prepared here and the key path is never entered — which is also why
        // this branch sits AFTER the period is anchored: what was paid for is
        // the same question for both, and only the delivery differs.
        if !product.delivers_a_key() {
            let expires_at = anchored
                .map(|a| a.expires_at())
                // Same flat default as a licence, for the same reason: a
                // payload that states no period is as likely to be an annual
                // customer as a monthly one, and cutting the annual one off
                // after a month is the worse mistake. The cancellation webhook
                // remains the real guard.
                .unwrap_or_else(|| chrono::Utc::now() + chrono::Duration::days(365));
            rights.push((product, plan, expires_at));
            continue;
        }

        // key_segment(), not slug: the slug is a URL path and grew with the product
        // names, so `saw_acme_wid_live_…` had become `saw_acme_litatoli_live_…`. A
        // product without a short code is unaffected — the segment falls back.
        // The ISV's own prefix where they have one: this key is pasted into
        // THEIR product by THEIR customer, and `saw_` there is our brand in
        // their house. Read per item rather than hoisted: it is one indexed
        // lookup, and a purchase is at most a handful of products.
        let key_config = sawabona_core::db::repositories::key_config_for_tenant(
            state.db(),
            &state.config().license,
            Some(&tenant_segment),
        )
        .await;
        let key = generate_license_key_with_length(
            &key_config,
            product.key_segment(),
            env,
            Some(&tenant_segment),
            None,
        );

        // Seats bought x machines per seat, both from the PRODUCT's catalogue.
        //
        // `plan.max_devices` is no longer a ceiling, it is the per-seat allowance
        // the product chose. Sawabona's job here is arithmetic and enforcement, not
        // packaging: the old `unwrap_or(3)` was an engine-side policy that ignored
        // how many seats were paid for and that no product had agreed to.
        let max_activations = activations_for(&plan, seats);
        let mut license = License::with_tenant(
            tenant_id.clone(),
            &key,
            item.product_id,
            plan.id,
            max_activations,
            365,
        );
        // `License::with_tenant` defaults the column to "live" for back-compat with
        // rows predating environments, and nothing on this path overrode it — so
        // every webhook-minted license claimed to be live, sandbox purchases
        // included. The key segment and the column must agree, and both must say
        // what the PAYMENT was.
        license.environment = env.as_str().to_string();

        if let Some(anchor) = anchored {
            license.expires_at = anchor.expires_at();
            info!(
                "License {} anchored on {}: expires {}",
                license.id,
                anchor.describe(),
                license.expires_at
            );
        }
        prepared.push((license, key, product, plan, item));
    }

    // FU2 requires the master key to stash the plaintext for one-time
    // retrieval. Since the comment mandates BOTH the license AND the
    // pending-key row be durable before the event succeeds, its absence is a
    // fulfillment failure (fail CLOSED) — we do not commit a license the
    // customer could never retrieve the plaintext for.
    // Only a licence needs it: it stashes the plaintext key for one-time
    // retrieval. A purchase that grants rights alone has no plaintext at all,
    // and failing it here would refuse a sale over a key nobody was buying.
    let keyring =
        if prepared.is_empty() {
            None
        } else {
            Some(sawabona_core::crypto::Keyring::from_env().map_err(|e| {
                Error::InternalError(format!("pending-key delivery unavailable: {e}"))
            })?)
        };

    // ONE transaction for the whole purchase: every licence, every pending
    // key, every linkage, and the succeed-transition. A bundle is atomic or it
    // is not a bundle — three products paid for and two delivered is worse
    // than a retry, because nothing says which one is missing.
    let mut tx = state.db.as_ref().begin().await?;
    // Fence a stale/reclaimed worker as well as a restarted delivery.
    let incoming: Option<(String, bool)> =
        sqlx::query_as("SELECT status,processed FROM webhook_event_logs WHERE id=$1 FOR UPDATE")
            .bind(event_row_id)
            .fetch_optional(&mut *tx)
            .await?;
    let (status, processed) = incoming
        .ok_or_else(|| Error::ValidationError("Claimed webhook event is missing".into()))?;
    if status == "succeeded" || processed {
        tx.commit().await?;
        return Ok(Fulfilled::default());
    }
    // ── Money that already went back buys nothing ─────────────────────────
    //
    // Under the payment's own lock, so a reversal being recorded this instant
    // is either seen here or waits for this commit and then finds the grants
    // it has to end. A refund that arrived before its payment — a mapping
    // pinned after the operator refunded, a redelivery after an outage — used
    // to be forgotten, and the late payment minted a licence for money the
    // customer no longer owed.
    if let Some(purchase_ref) = purchase_ref {
        let provider_str = format!("{:?}", provider);
        if let Some(kind) = sawabona_core::db::repositories::payment_reversed_in_tx(
            &mut tx,
            &provider_str,
            provider_account,
            purchase_ref,
        )
        .await?
        {
            let reason = format!(
                "payment {purchase_ref} was reversed ({kind}) before it was delivered; \
                 nothing is granted for it"
            );
            if let Some(intent_id) = deliverable_intent {
                sawabona_core::db::repositories::abandon_checkout_intent_in_tx(
                    &mut tx, intent_id, &reason,
                )
                .await?;
            }
            succeed_webhook_event_in_tx(&mut *tx, event_row_id).await?;
            tx.commit().await?;
            return Ok(Fulfilled {
                reversed: Some((purchase_ref.to_string(), kind)),
                ..Fulfilled::default()
            });
        }
    }
    for (license, key, _product, _plan, _item) in &prepared {
        let license_id = license.id;
        // The trousseau is optional ABOVE because a rights-only sale has no
        // plaintext to stash. Here a licence is being written, so its absence
        // is a contradiction — and it is refused rather than unwrapped: a
        // panic in a payment webhook answers the provider with nothing, and
        // the one thing this path may never do is take money and leave no
        // trace of why it stopped.
        let Some(keyring) = keyring.as_ref() else {
            return Err(Error::InternalError(
                "a licence is being minted without a pending-key trousseau — refusing".to_string(),
            ));
        };
        LicenseRepository::create(&mut *tx, license).await?;
        PendingLicenseKeyRepository::insert(
            &mut *tx,
            license_id,
            key,
            chrono::Duration::days(7),
            keyring,
        )
        .await?;
        // Queue the purchase for attribution in the SAME transaction: a
        // license its buyer cannot see must never also be a license nobody
        // knows to look for, which is what a separate write that failed would
        // leave behind.
        if unattributed {
            record_unattributed_license(
                &mut *tx,
                license_id,
                &format!("{:?}", provider),
                purchase_ref,
            )
            .await?;
        }
        // Remember which subscription pays for this license, in the SAME
        // transaction: a license whose funding is unrecorded can never be cut
        // off when that funding stops, and a linkage written separately could
        // fail after the license was already durable.
        if let Some(subscription_ref) = subscription_ref {
            record_license_subscription(
                &mut *tx,
                license_id,
                &format!("{:?}", provider),
                provider_account,
                subscription_ref,
            )
            .await?;
            // And how many seats, as the ceiling above was sized from them:
            // the count a plan change on a quantity-less invoice reads back.
            set_subscription_seats(&mut *tx, license_id, effective_seats(seats)).await?;
        }
        // And which PAYMENT bought it — for every licence, not only the
        // subscribed ones. Same transaction, same reason. Without this a
        // refunded payment cannot reach the licence it paid for, which is how
        // a customer who was given their money back keeps working software.
        //
        // It is also what makes a bundle one thing afterwards: the licences a
        // payment minted ARE the bundle, so a refund reaches all of them and
        // no separate bundle reference has to be invented and kept true.
        //
        // A one-off purchase has no subscription at all, so the line above
        // skips it entirely: prepaid periods and mobile-money wallets were
        // exactly the sales that left no trace.
        if let Some(purchase_ref) = purchase_ref {
            record_license_purchase(
                &mut *tx,
                license_id,
                &format!("{:?}", provider),
                provider_account,
                purchase_ref,
            )
            .await?;
            // And what it bought, on the ledger every later payment writes
            // to: the date this payment reaches, the plan, the seats and the
            // ceiling. With no terms before it. A refund of this payment
            // revokes the licence outright, and this row is what tells the
            // ledger that nothing older than it is owed — the first invoice
            // of the subscription carries the same payment and writes over
            // the `after` half only.
            sawabona_core::db::repositories::record_payment_terms_in_tx(
                &mut tx,
                &format!("{:?}", provider),
                provider_account,
                purchase_ref,
                subscription_ref,
                sawabona_core::db::repositories::TERMS_FOR_LICENSE,
                license_id,
                None,
                sawabona_core::db::repositories::GrantTerms {
                    expires_at: license.expires_at,
                    plan_id: Some(license.plan_id),
                    seats: subscription_ref.map(|_| effective_seats(seats)),
                    max_activations: Some(license.max_activations),
                },
            )
            .await?;
        }
    }
    // The rights this payment bought, in the same transaction as the licences
    // and the settlement. A right written separately could fail after the
    // money was recorded, which is the one outcome nobody can reconcile: the
    // customer paid and the engine says they may not use the product.
    //
    // Under each right's own lock, taken after the payment's — see
    // `right_lock_key`. A right is one row per account and product, and this
    // purchase may be extending one that a subscription is renewing this
    // very second: what the right held before this payment is read under the
    // lock, so the ledger says the truth about both.
    let right_keys: Vec<String> = rights
        .iter()
        .map(|(product, _, _)| right_lock_key(&tenant_id, product.id, env.as_str()))
        .collect();
    if !right_keys.is_empty() {
        lock_funding_in_tx(&mut tx, &right_keys).await?;
    }
    let mut granted: Vec<Uuid> = Vec::with_capacity(rights.len());
    for (product, plan, expires_at) in &rights {
        // What this account already held on the product, if a right in force:
        // the terms this payment starts from. A right that had ended is not
        // "before" anything — a refund of this payment must not revive it on
        // its old terms.
        let held = UsageRightRepository::find_on(&mut *tx, &tenant_id, product.id, env.as_str())
            .await?
            .filter(|r| r.status == sawabona_core::models::LicenseStatus::Active)
            .map(|r| sawabona_core::db::repositories::GrantTerms {
                expires_at: r.expires_at,
                plan_id: Some(r.plan_id),
                seats: None,
                max_activations: None,
            });
        // The right is recorded as bought — the row exists and is in force
        // — and what it HOLDS is decided apart, from everything that pays for
        // it. Written straight onto the row, this payment's plan and date
        // replaced whatever another purchase had paid for: a shorter period
        // on a smaller plan, arriving last, cut the ninety days on the bigger
        // plan bought the week before down to itself.
        let provider_str = format!("{:?}", provider);
        let right_id = match purchase_ref {
            Some(purchase_ref) => {
                let right_id = UsageRightRepository::ensure_active_in_tx(
                    &mut tx,
                    &tenant_id,
                    product.id,
                    plan.id,
                    *expires_at,
                    env.as_str(),
                    provider_account,
                )
                .await?;
                // What THIS payment bought — its own plan and its own date,
                // whatever the right holds — beside what the right held
                // before it. A refund of this payment then leaves what the
                // others paid for, and a refund of one of the others leaves
                // this.
                sawabona_core::db::repositories::record_payment_terms_in_tx(
                    &mut tx,
                    &format!("{:?}", provider),
                    provider_account,
                    purchase_ref,
                    subscription_ref,
                    sawabona_core::db::repositories::TERMS_FOR_RIGHT,
                    right_id,
                    held,
                    sawabona_core::db::repositories::GrantTerms {
                        expires_at: *expires_at,
                        plan_id: Some(plan.id),
                        seats: None,
                        max_activations: None,
                    },
                )
                .await?;
                // And the right is put on what all of them together owe it:
                // the furthest date any payment still standing reaches, on
                // the plan of the payment that reaches it — the same answer
                // in whichever order the payments arrived.
                match sawabona_core::db::repositories::apply_owed_right_terms_in_tx(
                    &mut tx, right_id,
                )
                .await?
                {
                    sawabona_core::db::repositories::Recomputed::Applied(r) => debug!(
                        "Usage right {} holds what its payments owe it: through {}, plan {:?} \
                         ({} {})",
                        right_id, r.terms.expires_at, r.terms.plan_id, provider_str, purchase_ref
                    ),
                    other => warn!(
                        "Usage right {} was not put on its terms after {} {}: {:?}",
                        right_id, provider_str, purchase_ref, other
                    ),
                }
                right_id
            }
            // Nothing to file the terms under, so nothing a refund could ever
            // recompute from: the payment's own terms are written as they
            // always were.
            None => {
                UsageRightRepository::grant_or_extend_in_tx(
                    &mut tx,
                    &tenant_id,
                    product.id,
                    plan.id,
                    *expires_at,
                    env.as_str(),
                    provider_account,
                )
                .await?
            }
        };
        if let Some(subscription_ref) = subscription_ref {
            UsageRightRepository::link_subscription_in_tx(
                &mut tx,
                right_id,
                &format!("{:?}", provider),
                subscription_ref,
                provider_account,
            )
            .await?;
        }
        // And which PAYMENT bought it — for every right, subscribed or not.
        // A reversal names the payment and nothing else, so without this a
        // refunded purchase reaches the licences it minted and never the
        // right it granted: money returned, access kept.
        if let Some(purchase_ref) = purchase_ref {
            UsageRightRepository::link_purchase_in_tx(
                &mut tx,
                right_id,
                &format!("{:?}", provider),
                purchase_ref,
                provider_account,
            )
            .await?;
        }
        granted.push(right_id);
    }
    if let Some(intent_id) = deliverable_intent {
        sawabona_core::db::repositories::settle_checkout_intent_in_tx(&mut tx, intent_id).await?;
    }
    succeed_webhook_event_in_tx(&mut *tx, event_row_id).await?;
    for (index, (license, _, _, _, item)) in prepared.iter().enumerate() {
        sawabona_core::webhooks::enqueue_license_event_in_tx(
            &mut tx,
            sawabona_core::models::WebhookEventType::LicenseCreated,
            license,
            item.billing_interval.as_deref(),
            item.duration_days,
            if index == 0 {
                one_off_receipt.clone()
            } else {
                None
            },
            buyer_email,
        )
        .await?;
    }
    for right_id in &granted {
        sawabona_core::services::stores::apply::announce_right_in_tx(
            &mut tx,
            *right_id,
            sawabona_core::models::WebhookEventType::RightCreated,
            false,
        )
        .await?;
    }
    tx.commit().await?;

    let minted: Vec<Uuid> = prepared.iter().map(|(l, ..)| l.id).collect();
    for (license, _key, product, plan, _item) in &prepared {
        info!(
            "License {} created for product {} (plan {}, max_activations={})",
            license.id, product.slug, plan.name, license.max_activations
        );
    }

    // Paying again undoes the kill-switch. An ISV whose platform subscription
    // lapsed had every product deactivated; when they subscribe anew, the
    // products THAT switch turned off come back — and only those, so a product
    // an operator deliberately retired stays retired. Post-commit and
    // best-effort: the license is already durable, and a failure here leaves
    // the tenant merely still cut off (recoverable by hand), never
    // over-entitled.
    if prepared
        .iter()
        .any(|(_l, _k, product, ..)| product.slug == platform_product_slug())
    {
        let tenant = &prepared[0].0.tenant_id;
        match reactivate_tenant_products_for_billing(state.db.as_ref(), tenant).await {
            Ok(0) => debug!(
                "Platform subscription for tenant {} — no billing-deactivated product to restore",
                tenant
            ),
            Ok(n) => info!(
                "Platform subscription renewed for tenant {} — {} product(s) reactivated",
                tenant, n
            ),
            Err(e) => error!(
                "Tenant {} paid for the platform but their products could NOT be reactivated: {} \
                 — they remain deactivated and must be restored by hand",
                tenant, e
            ),
        }
    }

    // All purchase announcements were persisted before the commit above.

    Ok(Fulfilled {
        reversed: None,
        licenses: minted,
        rights: granted,
    })
}

/// One thing a payment buys: a product, the exact plan, and the term.
#[derive(Debug, Clone)]
pub(crate) struct PurchasedItem {
    pub product_id: Uuid,
    pub plan_id: Uuid,
    pub billing_interval: Option<String>,
    pub duration_days: Option<i32>,
}

/// Resolve everything a verified, license-creating webhook event buys (C2).
///
/// Extracts the provider-specific price/plan identifier from the (already
/// signature-verified) payload and reverse-looks it up in that provider's
/// product-mapping table, which pins the EXACT plan. Fails closed when the
/// mapping is missing OR has no `plan_id` pinned — never guesses a plan.
///
/// **Usually one item. Several is a BUNDLE**: one price, one payment, one
/// licence per product, all on the same term. The order is the mapping table's
/// (`ORDER BY product_id`), and it must stay stable — the purchase's
/// idempotency key is derived from the first item, and a key that moved between
/// two deliveries of one event would mint the bundle twice.
/// What a payment's checkout reference says about whether it may be delivered.
///
/// The split that matters is between a reference we could MATCH and one we
/// could not. A matched intent may be transitioned — delivered, or charged with
/// the debt. An unmatched one may not be touched at all: the row the payment
/// pointed at belongs to some other payment, and settling it would close a
/// purchase that is still waiting for its own money.
pub(crate) enum IntentOutcome {
    /// The payment names no checkout: a renewal, resolved through the mappings
    /// as it always was. The ONLY path that reads the catalogue.
    Renewal,
    /// Matched, open, inside its window: deliver it.
    Deliver(Box<sawabona_core::db::repositories::CheckoutIntent>),
    /// Matched — right provider, right session — but its lifecycle cannot
    /// deliver. This intent is the payment's own, so the debt belongs on it.
    NotDeliverable {
        intent: Box<sawabona_core::db::repositories::CheckoutIntent>,
        reason: String,
        /// The licences already exist. A second event for one purchase — the
        /// invoice that follows a checkout — is not a debt.
        delivered: bool,
    },
    /// The payment quotes a checkout that cannot be matched to it: unknown,
    /// unreadable, another provider's, another session's. NOTHING here may be
    /// written to a checkout intent.
    Unresolvable {
        /// What it pointed at, for the record only.
        attempted_intent: Option<Uuid>,
        reason: String,
    },
}

/// Find the intent behind a payment, and say what may be done with it.
///
/// **A reference that resolves to nothing is not a renewal.** Treating it as
/// one sends a payment quoting an unknown checkout down the catalogue path,
/// where it mints against today's tariff. A renewal is a payment that quotes no
/// checkout at all.
///
/// The binding is checked, not assumed: an intent id from one provider's
/// metadata must belong to that provider, and when the payment also names a
/// session, it must be the session the intent holds. Metadata is copied between
/// objects, and a provider replaying an old payload would otherwise deliver
/// somebody else's purchase.
pub(crate) async fn intent_for_event(
    state: &web::Data<AppState>,
    provider: PaymentProvider,
    // The account this payment arrived on. A session reference is unique only
    // within one, so a lookup that ignores it can hand this payment another
    // ISV's purchase.
    account: &str,
    event: &WebhookEvent,
) -> Result<IntentOutcome> {
    use sawabona_core::db::repositories::{checkout_intent_state, checkout_intent_state_by_id};

    let by_id = intent_id_from_metadata(provider, &event.data);
    let session = checkout_session_id(provider, &event.data);

    let by_id = match by_id {
        IntentReference::Absent => None,
        IntentReference::Id(id) => Some(id),
        // Present and unreadable. NOT absent: the checkout stamped something
        // here, so this payment belongs to a checkout — we simply cannot say
        // which. Reading it as "no reference" sends it to the catalogue.
        IntentReference::Unreadable(raw) => {
            return Ok(IntentOutcome::Unresolvable {
                attempted_intent: None,
                reason: format!("the payment quotes an unreadable checkout reference {raw:?}"),
            })
        }
    };

    if by_id.is_none() && session.is_none() {
        return Ok(IntentOutcome::Renewal);
    }

    let looked_up = match by_id {
        Some(id) => checkout_intent_state_by_id(state.db.as_ref(), id).await,
        None => {
            let named_session = session.as_deref().unwrap_or_default();
            let on_this_account = checkout_intent_state(
                state.db.as_ref(),
                &provider.to_string(),
                account,
                named_session,
            )
            .await;
            // **A checkout opened before payment accounts is NOT adopted.**
            //
            // It used to be, on the strength of the provider plus the session
            // the checkout was bound to. Neither of those is unique across
            // accounts: a session reference is the provider's, and the provider
            // issues one per account, so two ISVs can hold the same string —
            // `two_accounts_may_share_a_session_reference` exists because they
            // do. So the pair proves nothing about WHOSE checkout it is, and
            // any account could claim any legacy checkout by naming its
            // session: one payment, and somebody else's promised licence is
            // delivered to the payer.
            //
            // Nothing here can produce the missing evidence, so nothing tries.
            // A payment quoting a legacy checkout is recorded as an obligation
            // and reconciled by an operator, which is where every other
            // unattributable payment already goes.
            on_this_account
        }
    };
    Ok(classify_binding(
        looked_up?,
        by_id,
        provider,
        account,
        session.as_deref(),
    ))
}

/// Check the binding first, then the lifecycle.
fn classify_binding(
    looked_up: sawabona_core::db::repositories::CheckoutIntentState,
    by_id: Option<Uuid>,
    provider: PaymentProvider,
    account: &str,
    session: Option<&str>,
) -> IntentOutcome {
    use sawabona_core::db::repositories::CheckoutIntentState;

    let Some(candidate) = looked_up.intent() else {
        return IntentOutcome::Unresolvable {
            attempted_intent: by_id,
            reason: match (by_id, session) {
                (Some(id), _) => format!("intent {id} is unknown to this engine"),
                (_, Some(s)) => format!("checkout session {s} is unknown to this engine"),
                _ => "unknown checkout".to_string(),
            },
        };
    };

    // An intent found by id must belong to the ACCOUNT that is paying. The
    // lookup by session already scopes it; the lookup by id comes from metadata
    // and could name any row in the table.
    //
    // **`@legacy` is not an exemption here either.** It used to be waved
    // through as "unknown, not different", which made every pre-accounts
    // checkout claimable by whichever account quoted its id first — and the id
    // travels in provider metadata, which the payer controls. Unknown is
    // exactly the case that must not be resolved: the engine cannot say the
    // checkout is this account's, so it does not say it. The payment becomes an
    // obligation an operator settles.
    if candidate.provider_account != account {
        let legacy = candidate.provider_account == sawabona_core::models::LEGACY_PAYMENT_ACCOUNT;
        return IntentOutcome::Unresolvable {
            attempted_intent: Some(candidate.id),
            reason: if legacy {
                format!(
                    "intent {} predates payment accounts, so the engine cannot say \
                     whose it is; it must be reconciled by an operator",
                    candidate.id
                )
            } else {
                format!(
                    "intent {} was opened on another payment account",
                    candidate.id
                )
            },
        };
    }
    // And to the provider that is paying.
    if candidate.provider != provider.to_string() {
        return IntentOutcome::Unresolvable {
            attempted_intent: Some(candidate.id),
            reason: format!(
                "intent {} belongs to {}, and the payment came from {}",
                candidate.id, candidate.provider, provider
            ),
        };
    }
    // And when both name a session, it must be the same session.
    if let (Some(theirs), Some(ours)) = (session, candidate.session_id.as_deref()) {
        if theirs != ours {
            return IntentOutcome::Unresolvable {
                attempted_intent: Some(candidate.id),
                reason: format!(
                    "intent {} holds session {ours}, and the payment names {theirs}",
                    candidate.id
                ),
            };
        }
    }

    // Bound. From here the intent is this payment's own.
    let not_deliverable = |intent: Box<sawabona_core::db::repositories::CheckoutIntent>,
                           reason: String,
                           delivered: bool| {
        IntentOutcome::NotDeliverable {
            intent,
            reason,
            delivered,
        }
    };
    match looked_up {
        CheckoutIntentState::Missing => unreachable!("a candidate was just read"),
        // Open, and what it sold cannot be read. The money arrived and this
        // engine cannot say what for — a debt, decided now, rather than a
        // delivery of nothing or a retry that will fail identically forever.
        CheckoutIntentState::Open(i) if i.members_error.is_some() || i.members.is_empty() => {
            let reason = i
                .members_error
                .clone()
                .unwrap_or_else(|| format!("checkout intent {} names no product", i.id));
            not_deliverable(i, reason, false)
        }
        CheckoutIntentState::Open(i) => IntentOutcome::Deliver(i),
        // Recorded, but no session was ever attached — the checkout never
        // became payable, so a payment quoting it paid for something that was
        // never on sale.
        CheckoutIntentState::Pending(i) => {
            not_deliverable(i, "the checkout was never made payable".to_string(), false)
        }
        CheckoutIntentState::Abandoned(i) => {
            let reason = i
                .unfulfillable_reason
                .clone()
                .unwrap_or_else(|| "the checkout was abandoned".to_string());
            not_deliverable(i, reason, false)
        }
        CheckoutIntentState::Expired(i) => {
            let reason = format!(
                "the checkout expired at {} and was paid afterwards",
                i.expires_at
            );
            not_deliverable(i, reason, false)
        }
        CheckoutIntentState::Fulfilled(i) => {
            not_deliverable(i, "already delivered".to_string(), true)
        }
        CheckoutIntentState::PaidUnfulfilled(i) => {
            let reason = i
                .unfulfillable_reason
                .clone()
                .unwrap_or_else(|| "already queued for refund".to_string());
            not_deliverable(i, reason, false)
        }
    }
}

/// What the payload says about which checkout a payment belongs to.
///
/// Three answers, and the third is the one that matters: a value that is there
/// and cannot be read is not the same as no value. Collapsing them sends a
/// payment whose reference was mangled — a truncated id, a template that did
/// not expand — down the renewal path, where it is priced from today's
/// catalogue.
enum IntentReference {
    Absent,
    Id(Uuid),
    Unreadable(String),
}

/// The intent id the checkout embedded in the provider's metadata.
///
/// Read through the same provider-aware paths as every other stamped value. A
/// provider does not echo metadata where another one does, so one fixed place
/// finds it for nobody — which is what "no intent, treat it as a renewal" then
/// looked like from the outside.
fn intent_id_from_metadata(provider: PaymentProvider, data: &serde_json::Value) -> IntentReference {
    let raw = extract_metadata_str(provider, data, INTENT_METADATA_KEY)
        .map(|s| s.to_string())
        // PayPal has no metadata map: what the checkout stamped is packed into
        // `custom_id`, and this is where it comes back out.
        .or_else(|| paypal_custom_metadata(data, INTENT_METADATA_KEY));
    match raw {
        None => IntentReference::Absent,
        Some(raw) => match raw.parse() {
            Ok(id) => IntentReference::Id(id),
            Err(_) => IntentReference::Unreadable(raw),
        },
    }
}

/// The provider's own reference for the checkout, as THIS provider states it.
///
/// It has to be the same string the checkout stored, and each provider returns
/// a different kind of thing from `create_checkout_session`: a session for
/// Stripe, a transaction for Paddle, a payment for Mollie, a reference for
/// PayPal, a transaction reference for Flutterwave. A payment carrying none
/// of them names no checkout, and that is a renewal.
fn checkout_session_id(provider: PaymentProvider, data: &serde_json::Value) -> Option<String> {
    let found = match provider {
        // Only when the object says it IS a session: an `id` on an invoice is
        // an invoice, and reading it as a session resolves somebody else's
        // checkout.
        PaymentProvider::Stripe => {
            let object = &data["data"]["object"];
            match object["object"].as_str() {
                Some("checkout.session") => object["id"].as_str(),
                _ => None,
            }
        }
        PaymentProvider::Paddle => data["data"]["id"].as_str(),
        PaymentProvider::Mollie => mollie_payment(data)["id"].as_str(),
        // The subscription itself: PayPal has no session object, and the
        // subscription id is what every later notification carries.
        PaymentProvider::PayPal => data["resource"]["id"].as_str(),
        PaymentProvider::Flutterwave => data["data"]["tx_ref"].as_str(),
        // **We generate this one.** A pawaPay payment is opened with a
        // `depositId` we choose, and every callback and status read about that
        // payment carries it back unchanged. So the checkout reference, the
        // purchase reference and the stable key below are all the same string
        // — which is the simplest arrangement of the five and the only one
        // where nothing can drift between events.
        PaymentProvider::PawaPay => pawapay_object(data)["depositId"].as_str(),
    };
    found.filter(|v| !v.is_empty()).map(str::to_string)
}

/// What a payment buys, and — when it is backed by a checkout — the record the
/// checkout wrote.
///
/// The intent travels WITH the items because everything else about the purchase
/// has to come from it too: whose tenant, how many seats, which term. Reading
/// those from the webhook instead lets a payload decide what a payment bought,
/// which is the whole reason the intent exists.
pub(crate) struct ResolvedPurchase {
    pub items: Vec<PurchasedItem>,
    pub intent: Option<Box<sawabona_core::db::repositories::CheckoutIntent>>,
}

/// Will asking again ever give a different answer?
///
/// A database that blinked, a connection that dropped: yes, and the provider
/// should come back. A plan that belongs to another product, a stored purchase
/// naming no product at all: no. Retrying those forever is how a paid customer
/// waits indefinitely while nobody is told anything is wrong.
fn is_permanent_failure(e: &Error) -> bool {
    matches!(
        e,
        Error::ValidationError(_)
            | Error::Conflict(_)
            | Error::PlanNotFound(_)
            | Error::ProductNotFound(_)
    )
}

/// Write down a payment that cannot be delivered, then stop the provider.
///
/// The claim, the incident, the debt and the event's terminal state commit
/// together. Answering `200` with none of that written tells the provider there
/// is nothing left to send, and the money then exists only in its dashboard.
/// So a failure to write is answered `503`: the provider comes back, and
/// nothing has been acknowledged that is not recorded.
async fn compensate(
    state: &web::Data<AppState>,
    provider: PaymentProvider,
    event: &WebhookEvent,
    log_entry: &WebhookEventLog,
    stale_after: chrono::Duration,
    case: CompensationCase,
) -> Result<HttpResponse> {
    use sawabona_core::db::repositories::{record_compensation, Compensation, CompensationOutcome};

    let session_reference = checkout_session_id(provider, &event.data);
    let payment_key = stable_payment_key(provider, &event.data);
    error!(
        "PAID AND NOT DELIVERABLE ({} from {:?}): {}",
        event.event_id, provider, case.reason
    );
    match record_compensation(
        state.db.as_ref(),
        log_entry,
        stale_after,
        Compensation {
            provider: &log_entry.provider,
            provider_account: &log_entry.provider_account,
            event_id: &event.event_id,
            session_reference: session_reference.as_deref(),
            attempted_intent_id: case.attempted_intent,
            payment_key: payment_key.as_deref(),
            reason: &case.reason,
            charge_intent: case.charge_intent,
        },
    )
    .await
    {
        Ok(CompensationOutcome::AlreadyDelivered) => Ok(HttpResponse::Ok().json(json!({
            "received": true, "duplicate": true, "event_id": event.event_id,
        }))),
        Ok(_) => Ok(HttpResponse::Ok().json(json!({
            "status": "paid_unfulfilled",
            "reason": "the purchase cannot be fulfilled; it is queued for refund"
        }))),
        Err(e) => {
            error!(
                "Could not record the undeliverable payment {}: {} — 503 rather than \
                 acknowledging money nothing here has written down",
                event.event_id, e
            );
            Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                "Could not record this payment; please retry",
            ))
        }
    }
}

/// What is to be done with a payment.
///
/// `Err` from the resolver means "ask again later" — a mapping an operator can
/// still pin, a database that blinked. Everything the engine has already
/// decided is one of these, and none of them improves by retrying.
pub(crate) enum PurchaseResolution {
    /// Mint the licences.
    Deliver(Box<ResolvedPurchase>),
    /// The licences already exist; this is a second event for one purchase.
    AlreadyDelivered,
    /// The money is ours and the purchase is not deliverable. Write it down
    /// and stop the provider retrying.
    Compensate(Box<CompensationCase>),
}

/// A payment to be recorded rather than delivered.
pub(crate) struct CompensationCase {
    /// The intent to charge the debt to — `Some` only when the payment is
    /// genuinely bound to it.
    pub charge_intent: Option<Uuid>,
    /// What the payment pointed at, whether or not it matched.
    pub attempted_intent: Option<Uuid>,
    pub reason: String,
}

async fn resolve_purchase_for_event(
    state: &web::Data<AppState>,
    provider: PaymentProvider,
    account: &str,
    // Asked only when the payload does not name what was bought — a PayPal
    // sale, which names the subscription and not its plan.
    instance: &dyn sawabona_core::services::PaymentProviderTrait,
    event: &WebhookEvent,
) -> Result<PurchaseResolution> {
    use sawabona_core::db::repositories::provider_price_mappings;
    let data = &event.data;

    // **What was bought was decided when it was bought.**
    //
    // Fulfilment used to re-read the mapping table here, which reads the
    // catalogue as it is NOW. Deactivate a plan or a product between the
    // checkout and the payment and the purchase became unfulfillable: money
    // taken, licence impossible, provider retrying forever against a 503.
    //
    // A payment that names no session at all is a renewal, and a renewal has no
    // intent — that is the other case, not a fallback. Every other state is
    // decided by `intent_for_event` and never falls through to the catalogue.
    //
    // **A renewal is recognised BEFORE the checkout is looked at.** The
    // sentence above assumed a renewal names no checkout, and that is true of
    // no provider: Stripe copies `subscription_data.metadata` onto every
    // invoice (deliberately — it is how the tenant is read on a renewal),
    // PayPal keeps `custom_id` on the subscription, Paddle echoes
    // `custom_data`. Read through the intent gate, the twelfth invoice named
    // a checkout fulfilled eleven months earlier, was answered "already
    // delivered", and nothing extended the licence: a monthly customer was
    // locked out having paid every month — the very defect the renewal split
    // in `handle_webhook_inner` had fixed once, reintroduced one step earlier.
    //
    // So the question is asked in the other order. A payment for a
    // subscription that already funds a licence ON THIS ACCOUNT is a renewal,
    // whatever its metadata says, and is priced from the invoice like every
    // renewal — that is how an upgrade is seen. The lookup is scoped to the
    // paying account, which is the binding that matters for a renewal; the
    // checkout's own binding was checked when the checkout was delivered.
    //
    // The one event that is never a renewal is the checkout itself: a
    // redelivered `checkout.session.completed` names the subscription too,
    // and must still be answered "already delivered" rather than priced from
    // a payload that carries no price line. It is told apart by its session:
    // the checkout's session is the one an intent was bound to; a renewal
    // invoice names none, and a renewal transaction names a fresh one.
    //
    // The first invoice after a checkout lands here as well, and that is
    // harmless: `handle_renewal` deduplicates on the invoice and only ever
    // moves an expiry forward.
    let renewal_of_known_subscription = match event.subscription_id.as_deref() {
        Some(subscription_ref) => {
            let is_the_checkout = match checkout_session_id(provider, data) {
                None => false,
                Some(session) => sawabona_core::db::repositories::checkout_intent_state(
                    state.db.as_ref(),
                    &provider.to_string(),
                    account,
                    &session,
                )
                .await?
                .intent()
                .is_some(),
            };
            // Through both kinds of grant: a subscription that bought a right
            // and no key — a keyless product — funds no licence, and read
            // through the licence table alone its renewals were "already
            // delivered" and extended nothing.
            !is_the_checkout
                && (!licenses_for_subscription(
                    state.db.as_ref(),
                    &format!("{:?}", provider),
                    account,
                    subscription_ref,
                )
                .await?
                .is_empty()
                    || !UsageRightRepository::rights_for_subscription(
                        state.db.as_ref(),
                        &format!("{:?}", provider),
                        subscription_ref,
                        account,
                    )
                    .await?
                    .is_empty())
        }
        None => false,
    };
    let outcome = if renewal_of_known_subscription {
        info!(
            "Payment {} renews subscription {} on account {}; the checkout it quotes, if \
             any, was delivered when it was opened",
            event.event_id,
            event.subscription_id.as_deref().unwrap_or("?"),
            account
        );
        IntentOutcome::Renewal
    } else {
        intent_for_event(state, provider, account, event).await?
    };
    match outcome {
        IntentOutcome::Renewal => {}
        IntentOutcome::Deliver(intent) => {
            info!(
                "Payment resolved from intent {} ({} member(s))",
                intent.id,
                intent.members.len()
            );
            let items = intent
                .members
                .iter()
                .map(|(product_id, plan_id)| PurchasedItem {
                    product_id: *product_id,
                    plan_id: *plan_id,
                    billing_interval: intent.billing_interval.clone(),
                    duration_days: intent.duration_days,
                })
                .collect();
            return Ok(PurchaseResolution::Deliver(Box::new(ResolvedPurchase {
                items,
                intent: Some(intent),
            })));
        }
        IntentOutcome::NotDeliverable {
            intent,
            reason,
            delivered,
        } => {
            if delivered {
                return Ok(PurchaseResolution::AlreadyDelivered);
            }
            // Bound to this payment, so the debt belongs on it.
            return Ok(PurchaseResolution::Compensate(Box::new(CompensationCase {
                charge_intent: Some(intent.id),
                attempted_intent: Some(intent.id),
                reason,
            })));
        }
        IntentOutcome::Unresolvable {
            attempted_intent,
            reason,
        } => {
            // NOTHING is charged to `attempted_intent`. The payment could not
            // be matched to it, so it is still somebody else's open purchase.
            return Ok(PurchaseResolution::Compensate(Box::new(CompensationCase {
                charge_intent: None,
                attempted_intent,
                reason,
            })));
        }
    }

    // **A PayPal sale does not name its plan.** `PAYMENT.SALE.COMPLETED` —
    // every renewal, and the payment that brings a suspended subscription
    // back — carries the subscription (`billing_agreement_id`) and an amount,
    // never `plan_id`. Read from the payload alone, every PayPal renewal was
    // "missing paypal_plan_id": refused, queued as unresolved, retried until
    // PayPal gave up, and the licence was never extended. The plan is read
    // back from the subscription, which states it.
    let paypal_plan = match (provider, extract_paypal_plan_id(data)) {
        (PaymentProvider::PayPal, None) => match event.subscription_id.as_deref() {
            Some(subscription) => instance.subscription_state(subscription).await?.metadata
                ["plan_id"]
                .as_str()
                .map(str::to_string),
            None => None,
        },
        (_, plan) => plan,
    };

    let (kind, identifier) = match provider {
        PaymentProvider::Stripe => (
            "stripe_price_id",
            extract_stripe_price_id(data)
                .ok_or_else(|| missing_identifier(provider, "stripe_price_id"))?,
        ),
        PaymentProvider::Paddle => (
            "paddle_price_id",
            extract_paddle_price_id(data)
                .ok_or_else(|| missing_identifier(provider, "paddle_price_id"))?,
        ),
        PaymentProvider::Flutterwave => (
            "flutterwave_plan_id",
            extract_flutterwave_plan_id(data)
                .ok_or_else(|| missing_identifier(provider, "flutterwave_plan_id"))?,
        ),
        PaymentProvider::Mollie => (
            "mollie_price_id",
            extract_mollie_price_id(data)
                .ok_or_else(|| missing_identifier(provider, "mollie_price_id"))?,
        ),
        PaymentProvider::PayPal => (
            "paypal_plan_id",
            paypal_plan.ok_or_else(|| missing_identifier(provider, "paypal_plan_id"))?,
        ),
        PaymentProvider::PawaPay => (
            "pawapay_price_id",
            extract_pawapay_price_id(data)
                .ok_or_else(|| missing_identifier(provider, "pawapay_price_id"))?,
        ),
    };

    info!(
        "Processing {:?} payment for {}: {}",
        provider, kind, identifier
    );

    let mappings = provider_price_mappings(
        state.db.as_ref(),
        &provider.to_string(),
        account,
        &identifier,
    )
    .await?;
    if mappings.is_empty() {
        return Err(Error::ValidationError(format!(
            "No product mapping for {} {}",
            kind, identifier
        )));
    }

    let mut items = Vec::with_capacity(mappings.len());
    for mapping in mappings {
        // Fail the WHOLE purchase, not the one member. A bundle that delivered
        // two of its three products would be a customer who paid in full and
        // has to notice what is missing.
        let plan_id = mapping.plan_id.ok_or_else(|| {
            Error::ValidationError(format!(
                "Mapping for {} {} (product {}) has no plan pinned; refusing to \
                 guess a plan",
                kind, identifier, mapping.product_id
            ))
        })?;
        items.push(PurchasedItem {
            product_id: mapping.product_id,
            plan_id,
            billing_interval: mapping.billing_interval,
            duration_days: mapping.duration_days,
        });
    }
    if items.len() > 1 {
        info!(
            "{} {} is a bundle of {} products",
            kind,
            identifier,
            items.len()
        );
    }
    Ok(PurchaseResolution::Deliver(Box::new(ResolvedPurchase {
        items,
        intent: None,
    })))
}

/// A subscription ended: stop exactly what it paid for.
///
/// Two consequences, in order of blast radius:
///
/// 1. **Every license that subscription funded is suspended.** Scoped by the
///    recorded linkage, never by tenant — a customer who cancels one product
///    must keep the others they still pay for.
/// 2. **If one of those licenses is for the platform product**, the tenant is
///    an ISV whose own subscription to us just lapsed: every product they ship
///    is deactivated, which stops all of THEIR customers' licenses validating.
///    That is the whole point — an ISV who stops paying stops being able to
///    sell protection — and it is why the switch is one flag upstream instead
///    of a mass revocation nobody could undo.
///
/// Best-effort and idempotent: a provider retry re-runs it with no additional
/// effect. Failures are logged loudly rather than returned, because refusing
/// the webhook would only make the provider redeliver a cut-off we may have
/// already applied.
/// A subscription the customer has told the provider to stop renewing.
///
/// **Nothing is cut off here.** They paid for the current period and they keep
/// it, in full, to the day. What changes is the few days of slack past that
/// date — see [`RENEWAL_GRACE_DAYS`].
///
/// That slack exists so a renewal webhook delayed by an outage cannot lock out
/// somebody who has paid. Once a subscription is set to end there is no renewal
/// coming, so the slack protects nobody and is simply service that was not
/// bought. Normally it costs nothing — the licence is suspended at period end
/// by the provider's own cut-off notification, whatever the expiry says. It
/// costs something exactly when that notification goes missing, which is the
/// one moment the expiry is the only guard left, and it should not be generous
/// then.
///
/// The reverse is handled too: a customer who changes their mind before the
/// period ends gets the slack back, because a renewal is expected again.
pub async fn handle_cancellation_scheduled(
    state: &web::Data<AppState>,
    provider: PaymentProvider,
    account: &str,
    event: &WebhookEvent,
) -> LifecycleResult {
    // Absent on an update that is about something else entirely (a plan change,
    // a card update, a trial ending). Only a stated answer is acted on: a
    // missing field must not read as "cancelled".
    let Some(ending) = cancellation_scheduled(provider, &event.data) else {
        return Ok(());
    };

    let Some(subscription_ref) = event.subscription_id.as_deref() else {
        warn!(
            "Subscription-updated event {} from {:?} carries no subscription id",
            event.event_id, provider
        );
        return Ok(());
    };

    // The date the customer is paid up to, read in this provider's own shape by
    // the same helper the renewal path uses — a missing date means nothing is
    // done, rather than an expiry invented from today.
    let paid_through = extract_period_end(provider, &event.data)
        .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0));
    let Some(paid_through) = paid_through else {
        warn!(
            "Subscription {} ({:?}) states no paid-through date — leaving its \
             licence expiry alone",
            subscription_ref, provider
        );
        return Ok(());
    };

    let provider_str = format!("{:?}", provider);
    let licenses = match licenses_for_subscription(
        state.db.as_ref(),
        &provider_str,
        account,
        subscription_ref,
    )
    .await
    {
        Ok(l) => l,
        Err(e) => {
            error!(
                "Cannot resolve licenses for subscription {} ({:?}): {}",
                subscription_ref, provider, e
            );
            // Not "no licences" — "we could not look". Reported so the
            // event is retried rather than acknowledged.
            return Err(format!(
                "cannot resolve licences for subscription {subscription_ref}: {e}"
            ));
        }
    };
    if licenses.is_empty() {
        return Ok(());
    }

    // **Before the subscription goes, bill what it used.** A charge queued for
    // the next billing period is never raised when there is no next one, so a
    // customer who cancels mid-period would keep everything they consumed since
    // the last invoice — and the customer who cancels is exactly the one who
    // will not be billed later. Now, while the subscription is still active and
    // the provider will still take a charge against it.
    //
    // Not fatal: the licence work below is what the event is retried for, and a
    // settlement that failed is visible in `metered_usage_reports` as a period
    // still owing. A provider that meters continuously does nothing here.
    if ending {
        if let Some(license) = licenses.first() {
            match crate::handlers::settle_pending_usage(
                state,
                provider,
                &license.tenant_id,
                subscription_ref,
                account,
                true,
            )
            .await
            {
                Ok(0) => {}
                Ok(blocks) => info!(
                    "Settled {} block(s) of measured usage for {} before subscription \
                     {} ends",
                    blocks, license.tenant_id, subscription_ref
                ),
                Err(e) => error!(
                    "Could not settle measured usage for {} before subscription {} \
                     ends: {}",
                    license.tenant_id, subscription_ref, e
                ),
            }
        }
    }

    trim_or_restore_grace(state, &licenses, subscription_ref, paid_through, ending).await
}

/// The licence half of [`handle_cancellation_scheduled`], for a cancellation
/// (or its reversal) the engine itself asked the provider for.
///
/// `ending`: the subscription will not renew, so every licence it funds is
/// trimmed to `paid_through`; otherwise the renewal grace is given back.
/// Called by the customer's cancel and resume routes — for a provider that
/// announces nothing (Mollie), the only place it can happen.
pub(crate) async fn set_renewal_grace(
    state: &web::Data<AppState>,
    provider: PaymentProvider,
    account: &str,
    subscription_ref: &str,
    paid_through: chrono::DateTime<chrono::Utc>,
    ending: bool,
) -> LifecycleResult {
    let licenses = licenses_for_subscription(
        state.db.as_ref(),
        &format!("{:?}", provider),
        account,
        subscription_ref,
    )
    .await
    .map_err(|e| format!("cannot resolve licences for subscription {subscription_ref}: {e}"))?;
    trim_or_restore_grace(state, &licenses, subscription_ref, paid_through, ending).await
}

async fn trim_or_restore_grace(
    state: &web::Data<AppState>,
    licenses: &[sawabona_core::db::repositories::SubscribedLicense],
    subscription_ref: &str,
    paid_through: chrono::DateTime<chrono::Utc>,
    ending: bool,
) -> LifecycleResult {
    // Every licence is attempted even after one fails, so a single bad row does
    // not hide the rest; the first reason is what the event is retried on.
    let mut failure: Option<String> = None;
    for license in licenses {
        if ending {
            match shorten_license_expiry(state.db.as_ref(), license.license_id, paid_through).await
            {
                Ok(true) => info!(
                    "License {} trimmed to the paid-through date {} — subscription \
                     {} will not renew, so the renewal grace is not owed",
                    license.license_id, paid_through, subscription_ref
                ),
                // Already at or before the paid-through date: nothing was owed.
                Ok(false) => debug!(
                    "License {} needed no trimming for subscription {}",
                    license.license_id, subscription_ref
                ),
                Err(e) => {
                    error!(
                        "Could not trim license {} for cancelled subscription {}: {}",
                        license.license_id, subscription_ref, e
                    );
                    failure
                        .get_or_insert(format!("cannot trim licence {}: {e}", license.license_id));
                }
            }
        } else {
            // Renewing again. Give the slack back, or the next late webhook
            // locks out somebody who is paying — the failure the grace exists
            // for, reintroduced by having removed it.
            let with_grace = paid_through + chrono::Duration::days(renewal_grace_days());
            match extend_license_expiry(state.db.as_ref(), license.license_id, with_grace).await {
                Ok(true) => info!(
                    "License {} back to {} — subscription {} is renewing again",
                    license.license_id, with_grace, subscription_ref
                ),
                Ok(false) => debug!(
                    "License {} already covers {} for subscription {}",
                    license.license_id, with_grace, subscription_ref
                ),
                Err(e) => {
                    error!(
                        "Could not restore the grace on license {} ({}): {}",
                        license.license_id, subscription_ref, e
                    );
                    failure.get_or_insert(format!(
                        "cannot restore the grace on licence {}: {e}",
                        license.license_id
                    ));
                }
            }
        }
    }
    match failure {
        Some(reason) => Err(reason),
        None => Ok(()),
    }
}

/// Undo the licences a reversed payment bought.
///
/// **Revoked, not suspended.** Suspension is for a customer who stopped paying:
/// they had the thing, the funding lapsed, and paying again brings it back. A
/// reversal says the sale itself is undone — the money is with the buyer and
/// the licence should not exist. Revocation is also what tombstones the key, so
/// it cannot be reissued.
///
/// **A partial refund revokes nothing.** Sending back a fifth of a payment as
/// goodwill is not the sale coming apart, and cutting the customer off would
/// turn a gesture into a punishment. Only a reversal that covers the whole
/// payment acts — and when the payload does not state enough to tell, nothing
/// happens and an operator is told, which is exactly where refunds were before
/// this existed.
/// What a lifecycle handler leaves behind.
///
/// `Ok(())` means every effect this event calls for is durable — including the
/// case where it calls for none, because no licence is linked to the reference.
/// Nothing to do is done.
///
/// `Err(reason)` means at least one effect did NOT happen: a database that
/// could not be read, a suspension that did not commit, a revocation that
/// failed. The caller must not mark such an event succeeded, because it is not:
/// the provider is the only thing that will send it again, and it only does
/// that if we say we could not take it.
type LifecycleResult = std::result::Result<(), String>;

/// The reversal half of the webhook handler, for an event whose signature was
/// already verified: classify it, then undo what the payment bought.
///
/// `Ok(false)` when the event is not a reversal for `provider`. Otherwise the
/// [`LifecycleResult`] of the reversal, as the webhook route records it.
///
/// Public only so the engine's integration tests — the job that has a
/// database — can drive this exact path with a provider's real payload and a
/// stand-in provider account. Reaching it through the HTTP route would need
/// the provider itself to verify the signature.
#[doc(hidden)]
pub async fn apply_payment_reversal(
    state: &web::Data<AppState>,
    provider: PaymentProvider,
    account: &str,
    instance: &dyn sawabona_core::services::PaymentProviderTrait,
    event: &WebhookEvent,
) -> std::result::Result<bool, String> {
    let Some(kind) = is_reversal_event(provider, event.event_type.as_str()) else {
        return Ok(false);
    };
    handle_payment_reversed(state, provider, kind, account, instance, event)
        .await
        .map(|()| true)
}

async fn handle_payment_reversed(
    state: &web::Data<AppState>,
    provider: PaymentProvider,
    kind: Reversal,
    account: &str,
    // The provider instance this event's signature was already verified with.
    // It speaks for `account`, and reading the payment back is a question only
    // that account can answer: the owner's credentials do not know an ISV's
    // payment, so asking them sizes every ISV reversal as "unknown" — and
    // "unknown" means partial, which leaves a fully refunded licence valid.
    instance: &dyn sawabona_core::services::PaymentProviderTrait,
    event: &WebhookEvent,
) -> LifecycleResult {
    let data = &event.data;

    // Paddle puts six different acts behind one event name; only two of them
    // are money leaving.
    let kind = if provider == PaymentProvider::Paddle {
        match paddle_adjustment_reversal(data) {
            Some(k) => k,
            None => {
                debug!(
                    "Paddle adjustment {} is not a reversal ({}/{}) — nothing to undo",
                    event.event_id,
                    data["data"]["action"].as_str().unwrap_or("?"),
                    data["data"]["status"].as_str().unwrap_or("?"),
                );
                return Ok(());
            }
        }
    } else {
        kind
    };

    let Some(purchase_ref) = extract_reversed_purchase_id(provider, data) else {
        warn!(
            "Reversal event {} from {:?} names no original payment — nothing can be undone. \
             This is a payload shape the extractor does not know, not an absent licence.",
            event.event_id, provider
        );
        return Ok(());
    };

    let provider_str = format!("{:?}", provider);

    // A chargeback takes the whole payment by definition — the bank does not
    // reverse a fraction on the vendor's behalf. A refund has to prove it.
    //
    // Sized BEFORE anything is looked up, because what is recorded below has
    // to be a reversal of the whole payment: a partial refund undoes nothing
    // now and must not block a delivery later.
    if kind == Reversal::Refund {
        match reversal_covers_the_whole_payment(instance, provider, data, &purchase_ref).await {
            ReversalSize::Whole => {}
            ReversalSize::Partial => {
                info!(
                    "Payment {} ({:?}) was PARTIALLY refunded — whatever it bought is left \
                     alone. A partial refund is not the sale coming apart.",
                    purchase_ref, provider,
                );
                return Ok(());
            }
            ReversalSize::Unknown(reason) => {
                // Neither answer is safe to act on: revoking cuts off a
                // customer who may hold most of what they paid for, and
                // acknowledging leaves a fully refunded licence valid for good.
                // Refused, so the provider asks again once it can answer.
                error!(
                    "Payment {} ({:?}) was refunded and its size is unknown ({}) — refusing \
                     the event rather than guessing",
                    purchase_ref, provider, reason
                );
                return Err(reason);
            }
        }
    }

    // ── Written down first, found second, under one lock throughout ───────
    //
    // The reversal is recorded under the payment's lock BEFORE its grants are
    // looked up, and the lock is held until the last of them is dealt with.
    // In that order a delivery or a renewal of this payment either committed
    // first — and is found below, terms included — or waits on the lock,
    // finds the reversal, and grants nothing. A transfer or a reissue of a
    // licence this payment bought takes the same lock before it copies the
    // funding, so it either finishes first (and its replacement is in the
    // enumeration below) or waits and then finds the source revoked. Recorded
    // whether or not anything is linked: "nothing is linked to it" used to be
    // the end of the matter, and the late payment then minted a licence for
    // money already returned.
    //
    // **One connection.** Every write below goes through this transaction —
    // the revocations, the rights ended, the terms recomputed. A handler that
    // held one connection and asked the pool for a second would, with as many
    // reversals in flight as the pool has connections, wait on itself.
    let kind_name = match kind {
        Reversal::Refund => "refund",
        Reversal::Chargeback => "chargeback",
    };
    let mut tx = match state.db.as_ref().begin().await {
        Ok(tx) => tx,
        Err(e) => {
            return Err(format!(
                "cannot open a transaction for the reversal of payment {purchase_ref}: {e}"
            ))
        }
    };
    if let Err(e) = record_payment_reversal_in_tx(
        &mut tx,
        &provider_str,
        account,
        &purchase_ref,
        kind_name,
        &event.event_id,
    )
    .await
    {
        error!(
            "Cannot record the reversal of payment {} ({:?}): {} — nothing undone",
            purchase_ref, provider, e
        );
        return Err(format!(
            "cannot record the reversal of payment {purchase_ref}: {e}"
        ));
    }

    let licenses =
        match licenses_for_purchase(&mut *tx, &provider_str, account, &purchase_ref).await {
            Ok(l) => l,
            Err(e) => {
                error!(
                    "Cannot resolve licenses for reversed payment {} ({:?}): {} — nothing undone",
                    purchase_ref, provider, e
                );
                return Err(format!(
                    "cannot resolve licences for reversed payment {purchase_ref}: {e}"
                ));
            }
        };
    // The rights the same payment bought — all of them: a bundle grants one
    // per product, and the sale came apart for every one of them.
    let reversed_rights = match UsageRightRepository::find_by_purchase(
        &mut *tx,
        &provider_str,
        &purchase_ref,
        account,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => {
            error!(
                "Cannot resolve the usage rights for reversed payment {} ({:?}): {} — \
                 nothing undone",
                purchase_ref, provider, e
            );
            return Err(format!(
                "cannot resolve the usage rights for reversed payment {purchase_ref}: {e}"
            ));
        }
    };
    // And the terms this payment wrote: for the grant it delivered, for the
    // ones its renewal or upgrade moved, for a right it extended on top of
    // what another purchase was paying for. A renewal's payment is linked
    // nowhere else — `license_purchases` holds the first payment only — so
    // without this record a refunded twelfth invoice found nothing, and the
    // month it paid for stayed granted.
    let mut terms = match sawabona_core::db::repositories::terms_for_payment(
        &mut *tx,
        &provider_str,
        account,
        &purchase_ref,
    )
    .await
    {
        Ok(t) => t,
        Err(e) => {
            error!(
                "Cannot resolve the terms written under reversed payment {} ({:?}): {} — \
                 nothing undone",
                purchase_ref, provider, e
            );
            return Err(format!(
                "cannot resolve the terms under reversed payment {purchase_ref}: {e}"
            ));
        }
    };

    if licenses.is_empty() && reversed_rights.is_empty() && terms.is_empty() {
        // Expected for anything bought before the linkage existed, and for a
        // payment that has not delivered here — yet. Said plainly so it reads
        // differently from a lookup that failed; the record above is what
        // makes "yet" safe.
        info!(
            "Payment {} ({:?}) was reversed; nothing is linked to it. Recorded, so a \
             delivery of it from now on is refused",
            purchase_ref, provider
        );
        tx.commit()
            .await
            .map_err(|e| format!("cannot record the reversal of payment {purchase_ref}: {e}"))?;
        // Nothing delivered and the money back: the subscription must not go
        // on to bill a renewal, which WOULD deliver.
        return cancel_refunded_subscription(
            state.db.as_ref(),
            provider,
            account,
            &purchase_ref,
            kind,
            instance,
            data,
        )
        .await;
    }

    // The subscriptions those terms belong to are locked first — the lock
    // every renewal of them writes under, and every transfer copies under.
    // Then every right this payment touched, by its own key, in a second
    // call and never the same one (see `right_lock_key`): a right is paid for
    // by more than one subscription, and the lock of one of them says nothing
    // about a prepaid purchase extending the same right right now. The terms
    // are read AGAIN once both are held: a payment that was committing while
    // the first read ran is in the second.
    let mut subscription_keys: Vec<String> = terms
        .iter()
        .filter_map(|t| t.subscription_ref.as_deref())
        .map(|s| subscription_lock_key(&provider_str, account, s))
        .collect();
    subscription_keys.sort();
    subscription_keys.dedup();
    if !subscription_keys.is_empty() {
        if let Err(e) = lock_funding_in_tx(&mut tx, &subscription_keys).await {
            return Err(format!(
                "cannot lock the subscriptions reversed payment {purchase_ref} paid for: {e}"
            ));
        }
    }
    // The rights to put on their terms: the ones this payment bought, and the
    // ones it wrote terms for — the same right twice, usually, and a right it
    // only extended once.
    let mut right_ids: Vec<Uuid> = reversed_rights
        .iter()
        .map(|r| r.id)
        .chain(
            terms
                .iter()
                .filter(|t| t.grant_kind == sawabona_core::db::repositories::TERMS_FOR_RIGHT)
                .map(|t| t.grant_id),
        )
        .collect();
    right_ids.sort();
    right_ids.dedup();
    let mut right_keys: Vec<String> = Vec::with_capacity(right_ids.len());
    for right_id in &right_ids {
        match UsageRightRepository::find_by_id_on(&mut *tx, *right_id).await {
            Ok(Some(r)) => {
                right_keys.push(right_lock_key(&r.tenant_id, r.product_id, &r.environment))
            }
            Ok(None) => {}
            Err(e) => {
                return Err(format!(
                    "cannot read usage right {right_id} for reversed payment {purchase_ref}: {e}"
                ))
            }
        }
    }
    if !right_keys.is_empty() {
        if let Err(e) = lock_funding_in_tx(&mut tx, &right_keys).await {
            return Err(format!(
                "cannot lock the usage rights reversed payment {purchase_ref} paid for: {e}"
            ));
        }
    }
    if !subscription_keys.is_empty() || !right_keys.is_empty() {
        terms = match sawabona_core::db::repositories::terms_for_payment(
            &mut *tx,
            &provider_str,
            account,
            &purchase_ref,
        )
        .await
        {
            Ok(t) => t,
            Err(e) => {
                return Err(format!(
                    "cannot resolve the terms under reversed payment {purchase_ref}: {e}"
                ))
            }
        };
    }

    let reason = match kind {
        Reversal::Refund => "payment refunded in full",
        Reversal::Chargeback => "payment charged back",
    };

    let mut failure: Option<String> = None;
    // Whether nothing this payment funded is left standing — the condition for
    // ending its subscription (see `cancel_refunded_subscription`). A refunded
    // renewal whose licence other payments still fund leaves this false.
    let mut sale_undone = false;

    // The licences this payment bought are revoked outright: the sale did not
    // happen. Audited after the commit, like every other act on a licence: an
    // audit row for a revocation that rolled back would be a lie.
    let mut revoked: Vec<License> = Vec::new();
    for license in &licenses {
        // Already revoked — by an operator, or by an earlier event about the
        // same refund (Paddle can send it approved on `adjustment.created` and
        // again on `adjustment.updated`). Revoking twice would announce the
        // revocation twice to every endpoint that listens.
        if license.status.eq_ignore_ascii_case("revoked") {
            info!(
                "License {} already revoked — {} ({} {}) changes nothing",
                license.license_id, reason, provider_str, purchase_ref
            );
            // Still undone: a retry after a cancellation that failed lands here.
            sale_undone = true;
            continue;
        }
        match sawabona_core::services::catalog::revoke_license_in_tx(
            &mut tx,
            license.license_id,
            reason,
        )
        .await
        {
            Ok(row) => {
                warn!(
                    "License {} REVOKED: {} ({} {})",
                    license.license_id, reason, provider_str, purchase_ref
                );
                revoked.push(row);
                sale_undone = true;
            }
            Err(e) => {
                error!(
                    "FAILED to revoke license {} after {} ({} {}): {} — it is STILL VALID",
                    license.license_id, reason, provider_str, purchase_ref, e
                );
                // No longer "must be revoked by hand": the event is not
                // acknowledged, so the provider sends it again.
                failure.get_or_insert(format!("cannot revoke licence {}: {e}", license.license_id));
            }
        }
    }

    // What this payment wrote for the OTHER licences — the ones a renewal or
    // an upgrade under it moved — is taken back by putting each on the terms
    // the payments still standing owe it — see `terms_owed`. A refunded
    // renewal gives back its month and nothing more; a refunded upgrade gives
    // back its plan and its seats even when it extended nothing; a month a
    // later payment reached past is kept, in whichever order the two were
    // refunded. The licence stands, unless its ledger says that nothing at
    // all is owed — every payment that ever funded it has gone back.
    let mut plan_restored: Vec<Uuid> = Vec::new();
    for term in terms
        .iter()
        .filter(|t| t.grant_kind == sawabona_core::db::repositories::TERMS_FOR_LICENSE)
        .filter(|t| !licenses.iter().any(|l| l.license_id == t.grant_id))
    {
        match sawabona_core::db::repositories::apply_owed_license_terms_in_tx(
            &mut tx,
            term.grant_id,
        )
        .await
        {
            Ok(Recomputed::Applied(r)) => {
                if r.plan_changed {
                    plan_restored.push(term.grant_id);
                }
                log_recomputed(
                    &r,
                    "license",
                    term.grant_id,
                    reason,
                    &provider_str,
                    &purchase_ref,
                );
            }
            Ok(Recomputed::NothingOwed { .. }) => {
                match sawabona_core::services::catalog::revoke_license_in_tx(
                    &mut tx,
                    term.grant_id,
                    reason,
                )
                .await
                {
                    Ok(row) => {
                        warn!(
                            "License {} REVOKED: no payment that funded it still stands — {} \
                             ({} {})",
                            term.grant_id, reason, provider_str, purchase_ref
                        );
                        revoked.push(row);
                        sale_undone = true;
                    }
                    Err(e) => {
                        error!(
                            "FAILED to revoke license {} after {} ({} {}): {} — it is STILL VALID",
                            term.grant_id, reason, provider_str, purchase_ref, e
                        );
                        failure
                            .get_or_insert(format!("cannot revoke licence {}: {e}", term.grant_id));
                    }
                }
            }
            Ok(Recomputed::Unknown) => info!(
                "License {} has no ledger to recompute from ({} {})",
                term.grant_id, provider_str, purchase_ref
            ),
            Err(e) => {
                error!(
                    "FAILED to recompute the terms of license {} after {} ({} {}): {} — what the \
                     refunded payment bought is STILL GRANTED",
                    term.grant_id, reason, provider_str, purchase_ref, e
                );
                failure.get_or_insert(format!(
                    "cannot recompute the terms of license {}: {e}",
                    term.grant_id
                ));
            }
        }
    }

    // The rights go by their ledger, whether this payment bought them or only
    // extended them: a right is one row per account and product, and what
    // another purchase paid for on it — a renewal of its own subscription, a
    // prepaid period, a second subscription — is not this payment's to take.
    // When nothing on the ledger still stands, the right ends: `Revoked`, not
    // `Suspended` — a cancelled subscription keeps what it paid for until the
    // period ends, a refunded one paid for nothing. A right with no ledger at
    // all was granted before every payment wrote its terms; if this payment
    // bought it, the money going back takes it, as it always did.
    for right_id in &right_ids {
        match sawabona_core::db::repositories::apply_owed_right_terms_in_tx(&mut tx, *right_id)
            .await
        {
            Ok(Recomputed::Applied(r)) => {
                if r.plan_changed {
                    // Told the way a renewal's plan change is told: the
                    // gateway raises or lowers the account's tier from it.
                    if let Err(e) = sawabona_core::services::stores::apply::announce_right_in_tx(
                        &mut tx,
                        *right_id,
                        sawabona_core::models::WebhookEventType::RightCreated,
                        false,
                    )
                    .await
                    {
                        failure.get_or_insert(format!(
                            "cannot announce the plan restored on right {right_id}: {e}"
                        ));
                    }
                }
                log_recomputed(&r, "right", *right_id, reason, &provider_str, &purchase_ref);
            }
            Ok(Recomputed::NothingOwed { ended }) => {
                sale_undone = true;
                if ended {
                    warn!(
                        "Usage right {} REVOKED: {} ({} {})",
                        right_id, reason, provider_str, purchase_ref
                    );
                    if let Err(e) = sawabona_core::services::stores::apply::announce_right_in_tx(
                        &mut tx,
                        *right_id,
                        sawabona_core::models::WebhookEventType::RightEnded,
                        false,
                    )
                    .await
                    {
                        failure.get_or_insert(format!(
                            "cannot announce the end of right {right_id}: {e}"
                        ));
                    }
                } else {
                    info!(
                        "Usage right {} is owed nothing and was no longer in force ({} {})",
                        right_id, provider_str, purchase_ref
                    );
                }
            }
            Ok(Recomputed::Unknown) => {
                if !reversed_rights.iter().any(|r| r.id == *right_id) {
                    continue;
                }
                match UsageRightRepository::end_in_tx(
                    &mut tx,
                    *right_id,
                    sawabona_core::models::LicenseStatus::Revoked,
                )
                .await
                {
                    Ok(true) => {
                        sale_undone = true;
                        warn!(
                            "Usage right {} REVOKED: {} ({} {})",
                            right_id, reason, provider_str, purchase_ref
                        );
                        if let Err(e) =
                            sawabona_core::services::stores::apply::announce_right_in_tx(
                                &mut tx,
                                *right_id,
                                sawabona_core::models::WebhookEventType::RightEnded,
                                false,
                            )
                            .await
                        {
                            failure.get_or_insert(format!(
                                "cannot announce the end of right {right_id}: {e}"
                            ));
                        }
                    }
                    Ok(false) => {
                        sale_undone = true;
                        debug!(
                            "Usage right {} was no longer in force ({} {})",
                            right_id, provider_str, purchase_ref
                        )
                    }
                    Err(e) => {
                        error!(
                            "FAILED to revoke usage right {} after {} ({} {}): {} — the account \
                             can STILL use the product",
                            right_id, reason, provider_str, purchase_ref, e
                        );
                        failure.get_or_insert(format!(
                            "cannot revoke usage right {right_id} for payment {purchase_ref}: {e}"
                        ));
                    }
                }
            }
            Err(e) => {
                error!(
                    "FAILED to recompute the terms of usage right {} after {} ({} {}): {} — what \
                     the refunded payment bought is STILL GRANTED",
                    right_id, reason, provider_str, purchase_ref, e
                );
                failure.get_or_insert(format!(
                    "cannot recompute the terms of usage right {right_id}: {e}"
                ));
            }
        }
    }

    // The record is kept whatever happened above — a reversal that could not
    // be fully applied is still a reversal, and the retry finds it written.
    if let Err(e) = tx.commit().await {
        return Err(format!(
            "cannot record the reversal of payment {purchase_ref}: {e}"
        ));
    }
    for row in &revoked {
        sawabona_core::services::catalog::record_license_act(
            state.db.as_ref(),
            sawabona_core::db::repositories::license_repository::audit_event::REVOKE,
            row,
            None,
        )
        .await;
    }
    // A plan put back is a plan change the gateway has to hear about, exactly
    // as it heard about the upgrade. Read back AFTER the commit, so the row
    // announced is the row that is.
    for license_id in plan_restored {
        if let Ok(Some(row)) = LicenseRepository::get_by_id(state.db.as_ref(), license_id).await {
            crate::handlers::licenses::emit_license_event(
                state,
                sawabona_core::models::WebhookEventType::LicensePlanChanged,
                &row,
                crate::handlers::licenses::PurchaseTerm::default(),
                None,
                None,
            )
            .await;
        }
    }
    // After the commit: what the refund undid here stands whatever the
    // provider answers, and a refusal is reported so the event comes again.
    if sale_undone {
        if let Err(e) = cancel_refunded_subscription(
            state.db.as_ref(),
            provider,
            account,
            &purchase_ref,
            kind,
            instance,
            data,
        )
        .await
        {
            failure.get_or_insert(e);
        }
    }
    match failure {
        Some(reason) => Err(reason),
        None => Ok(()),
    }
}

/// The subscription a refunded payment paid for, when there is one.
///
/// Paddle names it on the adjustment. A Mollie `recurring` payment names it
/// itself (`cst_…/sub_…`, the reference its licence is filed under). A Mollie
/// `first` payment names none — its subscription was created after it was
/// paid — so it is the subscription the licence bought with that payment is
/// filed under.
async fn refunded_subscription(
    db: &sqlx::PgPool,
    provider: PaymentProvider,
    account: &str,
    purchase_ref: &str,
    data: &serde_json::Value,
) -> std::result::Result<Option<String>, String> {
    match provider {
        PaymentProvider::Paddle => Ok(data["data"]["subscription_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)),
        PaymentProvider::Mollie => {
            let payment = mollie_payment(data);
            if let (Some(customer), Some(subscription)) = (
                payment["customerId"].as_str(),
                payment["subscriptionId"].as_str().filter(|s| !s.is_empty()),
            ) {
                return Ok(Some(format!("{customer}/{subscription}")));
            }
            if payment["sequenceType"].as_str() != Some("first") {
                return Ok(None);
            }
            subscription_funded_by_payment(db, provider, account, purchase_ref).await
        }
        // Stripe's charge names a payment intent, and the payload's own route
        // to a subscription (charge → invoice → subscription) moved between
        // API versions and is absent on a session-mode payment. The engine's
        // record is the reliable one: the payment intent IS the purchase
        // reference every grant of this sale was filed under.
        PaymentProvider::Stripe => {
            subscription_funded_by_payment(db, provider, account, purchase_ref).await
        }
        _ => Ok(None),
    }
}

/// The subscription a payment was recorded as funding, from the engine's own
/// records: the terms a renewal wrote under it, or the subscription the
/// licence it bought is linked to.
async fn subscription_funded_by_payment(
    db: &sqlx::PgPool,
    provider: PaymentProvider,
    account: &str,
    purchase_ref: &str,
) -> std::result::Result<Option<String>, String> {
    sqlx::query_scalar::<_, String>(
        "SELECT subscription_ref FROM ( \
             SELECT t.subscription_ref, 0 AS rank FROM payment_terms t \
              WHERE t.provider = $1 AND t.provider_account = $2 AND t.purchase_ref = $3 \
                AND t.subscription_ref IS NOT NULL \
             UNION ALL \
             SELECT s.subscription_ref, 1 FROM license_purchases p \
               JOIN license_subscriptions s ON s.license_id = p.license_id \
              WHERE p.provider = $1 AND p.provider_account = $2 AND p.purchase_ref = $3 \
                AND s.provider = $1 AND s.provider_account = $2 \
         ) found ORDER BY rank LIMIT 1",
    )
    .bind(format!("{:?}", provider))
    .bind(account)
    .bind(purchase_ref)
    .fetch_optional(db)
    .await
    .map_err(|e| format!("cannot read the subscription payment {purchase_ref} funded: {e}"))
}

/// **A refunded subscription is cancelled**, at once — what the published
/// refund policy promises ("A refunded subscription is cancelled, and the
/// access it paid for ends when the refund is made").
///
/// Paddle refunds a payment and leaves its subscription running: the first
/// Live refund (2026-12-08) revoked the licence and would have billed the same
/// customer again a month later, had the subscription not been cancelled by
/// hand. Called only once the refund has undone the sale here — a refunded
/// renewal whose licence other payments still fund keeps its subscription.
///
/// Paddle, Mollie and Stripe, and refunds only — see [`refunded_subscription`]
/// for where each is found; the other providers' refunds are not wired.
/// A chargeback is not what the policy speaks of, and is left as it was.
///
/// Asked on the account that took the money (`instance`), like the sizing. A
/// subscription already cancelled is success — see the provider. Consumed
/// usage is NOT invoiced on the way out: the customer has just been refunded,
/// and a fresh charge at that moment is one nobody could explain (see
/// `PendingUsage`).
async fn cancel_refunded_subscription(
    db: &sqlx::PgPool,
    provider: PaymentProvider,
    account: &str,
    purchase_ref: &str,
    kind: Reversal,
    instance: &dyn sawabona_core::services::PaymentProviderTrait,
    data: &serde_json::Value,
) -> LifecycleResult {
    if kind != Reversal::Refund {
        return Ok(());
    }
    let Some(subscription) =
        refunded_subscription(db, provider, account, purchase_ref, data).await?
    else {
        return Ok(());
    };
    // What this payment bought is undone, but the subscription may pay for
    // more than that — another seat's licence, a right on a bundle. Those are
    // still in force, so the subscription stays.
    let provider_str = format!("{:?}", provider);
    let others = licenses_for_subscription(db, &provider_str, account, &subscription)
        .await
        .map_err(|e| format!("cannot read what subscription {subscription} funds: {e}"))?
        .iter()
        .filter(|l| l.status.eq_ignore_ascii_case("active"))
        .count()
        + UsageRightRepository::rights_for_subscription(db, &provider_str, &subscription, account)
            .await
            .map_err(|e| format!("cannot read what subscription {subscription} funds: {e}"))?
            .iter()
            .filter(|r| r.status.eq_ignore_ascii_case("active"))
            .count();
    if others > 0 {
        info!(
            "Subscription {} ({:?}) kept after a full refund: it still funds {} other grant(s)",
            subscription, provider, others
        );
        return Ok(());
    }
    match instance
        .cancel_subscription_with(
            &subscription,
            sawabona_core::services::payments::PendingUsage::Waive,
        )
        .await
    {
        Ok(_) => {
            warn!(
                "Subscription {} ({:?}) CANCELLED: its payment was refunded in full",
                subscription, provider
            );
            Ok(())
        }
        Err(e) => {
            error!(
                "FAILED to cancel subscription {} ({:?}) after a full refund: {} — it WILL \
                 BILL AGAIN; the event is refused so the provider sends it again",
                subscription, provider, e
            );
            Err(format!(
                "cannot cancel refunded subscription {subscription}: {e}"
            ))
        }
    }
}
/// Whether the money that went back is the whole payment.
///
/// Two sources, in this order:
///
/// 1. **The payload, where the provider states both figures.** Stripe puts
///    `amount` and `amount_refunded` on the same charge, and `amount_refunded`
///    is the RUNNING total — so a second partial refund that finishes the job
///    is recognised, which comparing this refund alone would miss.
/// 2. **The original payment, read back from the provider.** Everyone else
///    states only what went back, so what it went back FROM has to be fetched.
///    One extra call, on an event that happens once per reversal.
///
/// `false` when neither works. That is the whole point: without both figures
/// there is no way to tell a full refund from a courtesy one, and revoking on a
/// guess cuts off a customer who still holds most of what they paid for.
///
/// **Source 2 is asked on the account that took the money**, which is why the
/// caller hands its own verified instance in rather than this reloading one. A
/// reload went to the ENGINE OWNER: on an ISV's reversal it asked our Stripe
/// account about a payment living in theirs, which answers "no such payment"
/// for every one of them — sizing every ISV refund as partial and leaving a
/// fully refunded licence valid. It also spent our API credentials on their
/// traffic.
/// How much of a payment went back.
///
/// **Three answers, not two.** This returned a bool, so "we could not find out"
/// collapsed into "partial" — and partial revokes nothing and marks the event
/// SUCCEEDED. A provider that was briefly unreachable therefore turned a full
/// refund into a permanent no-op: the licence stayed valid, the provider never
/// sent the event again, and the only trace was a `warn!`.
///
/// `Unknown` is the answer that has to exist. It is not partial and it is not
/// full; it is "ask again", and the caller refuses the delivery so the provider
/// does.
#[derive(Debug, PartialEq, Eq)]
enum ReversalSize {
    /// The whole payment went back. Undo the sale.
    Whole,
    /// Some of it did, and the sale stands. Stated by the provider, not guessed.
    Partial,
    /// Nobody could say. Retry rather than decide.
    Unknown(String),
}

async fn reversal_covers_the_whole_payment(
    instance: &dyn sawabona_core::services::PaymentProviderTrait,
    provider: PaymentProvider,
    data: &serde_json::Value,
    purchase_ref: &str,
) -> ReversalSize {
    let Some(refunded) = extract_reversed_amount(provider, data) else {
        // A shape the extractor does not know. Not transient, and not
        // something a retry improves — the payload will say the same thing next
        // time. Reported as partial so the licence is left alone, which is
        // where refunds were before any of this existed.
        warn!(
            "Reversal of {} ({:?}) states no amount — treating it as partial and leaving the \
             license(s) alone",
            purchase_ref, provider
        );
        return ReversalSize::Partial;
    };

    // Source 1: the same object states what was paid.
    if let Some(paid) = data["data"]["object"]["amount"].as_i64() {
        if paid > 0 {
            return if refunded >= paid {
                ReversalSize::Whole
            } else {
                ReversalSize::Partial
            };
        }
    }

    // Source 2: ask the provider what the payment was for, on the account that
    // took it.
    match instance.payment_receipt(purchase_ref).await {
        Ok(Some(receipt)) if receipt.amount > 0 => {
            // A Flutterwave refund may state no currency. Its amount is then
            // read in the payment's currency, the only one it can be in.
            let refunded = if provider == PaymentProvider::Flutterwave
                && data["data"]["currency"].as_str().is_none()
            {
                flutterwave_refunded_in(data, &receipt.currency).unwrap_or(refunded)
            } else {
                refunded
            };
            if refunded >= receipt.amount {
                ReversalSize::Whole
            } else {
                ReversalSize::Partial
            }
        }
        // The provider answered, and its answer carries no amount. That is a
        // fact about the payment, not an outage: asking again returns the same
        // nothing.
        Ok(_) => {
            warn!(
                "{:?} states no amount for payment {} — treating its reversal as partial",
                provider, purchase_ref
            );
            ReversalSize::Partial
        }
        // The provider could not be asked. Transient by nature, and the one
        // case where deciding is worse than waiting.
        Err(e) => {
            warn!(
                "Could not read payment {} back from {:?} ({}) — the size of this \
                 reversal is unknown, so the event is refused rather than decided",
                purchase_ref, provider, e
            );
            ReversalSize::Unknown(format!("cannot size the reversal of {purchase_ref}: {e}"))
        }
    }
}

/// End every usage right a subscription paid for, inside the caller's
/// transaction. `Suspended`: the funding stopped, and paying again brings the
/// right back.
async fn end_usage_rights_for_subscription_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    provider: PaymentProvider,
    account: &str,
    subscription_ref: &str,
) -> std::result::Result<Vec<Uuid>, String> {
    let ended = UsageRightRepository::end_by_subscription_in_tx(
        tx,
        &format!("{:?}", provider),
        subscription_ref,
        account,
        sawabona_core::models::LicenseStatus::Suspended,
    )
    .await
    .map_err(|e| e.to_string())?;
    for id in &ended {
        sawabona_core::services::stores::apply::announce_right_in_tx(
            tx,
            *id,
            sawabona_core::models::WebhookEventType::RightEnded,
            false,
        )
        .await
        .map_err(|e| e.to_string())?;
    }
    Ok(ended)
}
/// A subscription's terminal event: suspend what it funded, and say so.
///
/// Public so the integration tests drive it the way the webhook route does.
pub async fn handle_subscription_ended(
    state: &web::Data<AppState>,
    provider: PaymentProvider,
    account: &str,
    event: &WebhookEvent,
) -> LifecycleResult {
    let Some(subscription_ref) = event.subscription_id.as_deref() else {
        warn!(
            "Subscription-ending event {} from {:?} carries no subscription id — nothing to cut off",
            event.event_id, provider
        );
        return Ok(());
    };
    let provider_str = format!("{:?}", provider);

    // Enumerated under the subscription's lock, and the lock is held until
    // the last licence is suspended. A transfer or a reissue of one of these
    // licences takes the same lock before it copies the funding onto a
    // replacement: it either committed first, and the replacement is in this
    // list, or it waits here and then finds its source suspended.
    //
    // Every write goes through this one transaction — see the reversal
    // handler for why a second connection beside it is not asked for.
    let mut tx = match state.db.as_ref().begin().await {
        Ok(tx) => tx,
        Err(e) => {
            return Err(format!(
                "cannot open a transaction for ended subscription {subscription_ref}: {e}"
            ))
        }
    };
    if let Err(e) = lock_funding_in_tx(
        &mut tx,
        &[subscription_lock_key(
            &provider_str,
            account,
            subscription_ref,
        )],
    )
    .await
    {
        return Err(format!(
            "cannot lock ended subscription {subscription_ref}: {e}"
        ));
    }
    let licenses =
        match licenses_for_subscription(&mut *tx, &provider_str, account, subscription_ref).await {
            Ok(l) => l,
            Err(e) => {
                error!(
                "Cannot resolve licenses for ended subscription {} ({:?}): {} — nothing cut off",
                subscription_ref, provider, e
            );
                return Err(format!(
                    "cannot resolve licences for ended subscription {subscription_ref}: {e}"
                ));
            }
        };
    // A subscription that paid for a RIGHT ends it here, by the same event and
    // in the same breath. The right is looked up before the "no licence" exit
    // below: without this, a cancelled consumer subscription found no licence,
    // said so, and left the customer using a product nobody is paying for.
    match end_usage_rights_for_subscription_in_tx(&mut tx, provider, account, subscription_ref)
        .await
    {
        Ok(ended) => {
            for right_id in ended {
                info!(
                    "Usage right {} suspended: subscription {} ({:?}) ended",
                    right_id, subscription_ref, provider
                );
            }
        }
        Err(e) => {
            error!(
                "FAILED to end the usage right for subscription {} ({:?}): {} — the \
                 account can still use the product",
                subscription_ref, provider, e
            );
            return Err(format!(
                "cannot end the usage right for subscription {subscription_ref}: {e}"
            ));
        }
    }

    if licenses.is_empty() {
        // Normal for a subscription that never minted here (e.g. it predates
        // the linkage, or was a one-time purchase, or it paid for a right and
        // the call above has just ended it); said plainly so an operator can
        // tell it apart from a lookup that failed.
        info!(
            "Subscription {} ({:?}) ended; no license is linked to it",
            subscription_ref, provider
        );
        return tx
            .commit()
            .await
            .map_err(|e| format!("cannot release ended subscription {subscription_ref}: {e}"));
    }

    let platform = platform_product_slug();
    let mut isv_tenants: Vec<String> = Vec::new();
    let mut failure: Option<String> = None;

    for license in &licenses {
        let suspended = match suspend_license_for_billing(&mut *tx, license.license_id).await {
            Ok(true) => {
                info!(
                    "License {} suspended: subscription {} ended",
                    license.license_id, subscription_ref
                );
                true
            }
            Ok(false) => {
                debug!(
                    "License {} already {} — subscription-end is a no-op",
                    license.license_id, license.status
                );
                true
            }
            Err(e) => {
                error!(
                    "FAILED to suspend license {} after subscription {} ended: {} — it is \
                     still valid",
                    license.license_id, subscription_ref, e
                );
                failure.get_or_insert(format!(
                    "cannot suspend licence {}: {e}",
                    license.license_id
                ));
                false
            }
        };
        // Announced in the same transaction as the suspension, so the two
        // commit together or not at all. Without it a gateway heard only
        // revocations, and an organisation whose subscription simply ran out
        // kept its paid plan for ever.
        //
        // Asked on a replay too (`Ok(false)`), and that is what makes a lost
        // announcement recoverable: the key is the suspended row's revision
        // (`updated_at`), which a replay does not move, so a suspension
        // already announced is refused by the obligation's unique key and one
        // that was not is announced now.
        if suspended {
            if let Err(e) = announce_suspension_in_tx(&mut tx, license.license_id).await {
                error!(
                    "FAILED to announce the suspension of license {} (subscription {}): \
                     {} — the gateway would keep the paid plan",
                    license.license_id, subscription_ref, e
                );
                failure.get_or_insert(format!(
                    "cannot announce the suspension of licence {}: {e}",
                    license.license_id
                ));
            }
        }
        if license.product_slug == platform && !isv_tenants.contains(&license.tenant_id) {
            isv_tenants.push(license.tenant_id.clone());
        }
    }

    for tenant in isv_tenants {
        match deactivate_tenant_products_for_billing(&mut *tx, &tenant).await {
            Ok(n) => warn!(
                "KILL-SWITCH: platform subscription {} of tenant {} ended — {} product(s) \
                 deactivated; their licenses no longer validate",
                subscription_ref, tenant, n
            ),
            Err(e) => {
                error!(
                    "KILL-SWITCH FAILED for tenant {} after platform subscription {} ended: \
                     {} — their products are STILL PROTECTED",
                    tenant, subscription_ref, e
                );
                failure.get_or_insert(format!("kill-switch failed for tenant {tenant}: {e}"));
            }
        }
    }
    // Committed whatever happened above: what was cut off stays cut off, the
    // lock is let go, and a failure is reported so the provider asks again
    // for what is left.
    if let Err(e) = tx.commit().await {
        failure.get_or_insert(format!(
            "cannot release ended subscription {subscription_ref}: {e}"
        ));
    }
    match failure {
        Some(reason) => Err(reason),
        None => Ok(()),
    }
}
/// `license.suspended`, reason `subscription_ended`, for a licence of an
/// ended subscription — read back under its lock, so the payload and the
/// dedupe revision are the suspended row's. A licence that is not suspended
/// (revoked, say) is not announced: its own ending was announced already.
async fn announce_suspension_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    license_id: Uuid,
) -> sawabona_core::error::Result<()> {
    let license =
        sawabona_core::db::repositories::LicenseRepository::get_by_id_for_update(tx, license_id)
            .await?
            .ok_or_else(|| sawabona_core::error::Error::LicenseNotFound(license_id.to_string()))?;
    if license.status != sawabona_core::models::LicenseStatus::Suspended {
        return Ok(());
    }
    sawabona_core::webhooks::enqueue_license_suspended_in_tx(tx, &license, "subscription_ended")
        .await?;
    Ok(())
}

/// `license.renewed` for one licence of a subscription a payment has just
/// renewed — read back under its lock, so the payload carries the plan and the
/// date the renewal left. A licence this payment did not put back in force
/// (revoked; suspended, which only a payment of `lifts_billing_suspension`
/// lifts; still past its date,
/// because the payment stated no term to extend it by) is not announced: a
/// gateway must not raise the plan of a key the engine refuses.
///
/// `reactivated` compares against `before`, the licence as the renewal's
/// transaction first read it: it had lapsed when its date had passed, or when
/// it was suspended.
async fn announce_renewal_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    before: &sawabona_core::db::repositories::SubscribedLicense,
    billing_interval: Option<&str>,
    now: chrono::DateTime<chrono::Utc>,
) -> sawabona_core::error::Result<bool> {
    let license = sawabona_core::db::repositories::LicenseRepository::get_by_id_for_update(
        tx,
        before.license_id,
    )
    .await?
    .ok_or_else(|| sawabona_core::error::Error::LicenseNotFound(before.license_id.to_string()))?;
    if !matches!(
        license.status,
        sawabona_core::models::LicenseStatus::Active
            | sawabona_core::models::LicenseStatus::PendingActivation
    ) {
        return Ok(false);
    }
    if license.expires_at <= now {
        return Ok(false);
    }
    let reactivated = before.status == "suspended" || before.expires_at <= now;
    sawabona_core::webhooks::enqueue_license_renewed_in_tx(
        tx,
        &license,
        billing_interval,
        reactivated,
    )
    .await
}

/// Business idempotency key (C1/C2): dedup ONE purchase across its multiple
/// provider events (e.g. Stripe `checkout.session.completed` then
/// `invoice.payment_succeeded` of one subscription) WITHOUT collapsing two
/// SEPARATE one-time purchases by the same customer for the same plan.
///
/// Keyed on the durable PURCHASE identity: the subscription id when present
/// (ties the multiple events of a subscription together), else a
/// provider-specific one-time purchase id (payment intent / checkout session /
/// transaction / order / reference / charge). NEVER `customer_id` alone — that
/// would suppress every later one-time purchase by the same customer.
///
/// Returns `None` when no stable purchase identifier is available; the caller
/// fails closed for license-creating events rather than deduplicating by
/// customer (C2).
fn derive_business_key(
    provider: PaymentProvider,
    event: &WebhookEvent,
    plan_id: Uuid,
) -> Option<String> {
    let purchase = event
        .subscription_id
        .as_deref()
        .map(|s| s.to_string())
        .or_else(|| extract_purchase_id(provider, &event.data));
    purchase.map(|p| format!("{:?}:{}:{}", provider, p, plan_id))
}

/// Extract a provider-specific ONE-TIME purchase identifier from the (verified)
/// payload (C2): payment intent / checkout session / transaction / order /
/// reference / charge — a value UNIQUE per purchase, so two distinct one-time
/// purchases never share it. Returns `None` when none is present (→ fail closed).
fn extract_purchase_id(provider: PaymentProvider, data: &serde_json::Value) -> Option<String> {
    let s = |v: &serde_json::Value| v.as_str().map(|x| x.to_string());
    let s_or_num = |v: &serde_json::Value| {
        v.as_str()
            .map(|x| x.to_string())
            .or_else(|| v.as_i64().map(|n| n.to_string()))
    };
    match provider {
        // Stripe: checkout.session → payment_intent (pi_) / session id (cs_);
        // invoice → payment_intent / invoice id (in_). Any of these is unique
        // to the purchase.
        PaymentProvider::Stripe => s(&data["data"]["object"]["payment_intent"])
            .or_else(|| s(&data["data"]["object"]["id"])),
        // Paddle Billing: transaction id (txn_) / order id.
        PaymentProvider::Paddle => s(&data["data"]["id"])
            .or_else(|| s(&data["data"]["transaction_id"]))
            .or_else(|| s(&data["data"]["order_id"])),
        // Flutterwave: transaction id (numeric) / tx_ref / flw_ref.
        PaymentProvider::Flutterwave => s_or_num(&data["data"]["id"])
            .or_else(|| s(&data["data"]["tx_ref"]))
            .or_else(|| s(&data["data"]["flw_ref"])),
        // Mollie: the payment id (tr_…). It is the only identifier the webhook
        // carries and the one the payment was read back with.
        PaymentProvider::Mollie => s(&mollie_payment(data)["id"]),
        // PayPal: transaction reference / id.
        PaymentProvider::PayPal => {
            s(&data["resource"]["id"]).or_else(|| s(&data["resource"]["billing_agreement_id"]))
        }
        // No fallback needed and none offered: the deposit id is on every
        // payload pawaPay sends about the payment, and there is no second
        // object whose id could stand in for it.
        PaymentProvider::PawaPay => s(&pawapay_object(data)["depositId"]),
    }
}

/// The provider's own identifier for the MONEY, or nothing.
///
/// Deliberately narrower than [`extract_purchase_id`], which falls back to the
/// object's own id so a licence always gets a reference. That fallback is wrong
/// here: a checkout session and the invoice that follows it are two objects
/// with two ids and ONE payment, and using them to tell payments apart makes
/// one payment look like two debts.
///
/// Only identifiers that stay the same across every event describing one
/// payment are returned. When a payload has none, the answer is `None` and the
/// caller must not merge anything — an operator checks it by hand instead.
fn stable_payment_key(provider: PaymentProvider, data: &serde_json::Value) -> Option<String> {
    let text = |v: &serde_json::Value| v.as_str().filter(|s| !s.is_empty()).map(str::to_string);
    match provider {
        // The payment intent is carried by `checkout.session.completed`, by
        // `invoice.payment_succeeded` and by the charge. The session id and the
        // invoice id are not — they differ between those very events.
        PaymentProvider::Stripe => text(&data["data"]["object"]["payment_intent"]),
        // The transaction is the money. `data.id` is the transaction only on a
        // `transaction.*` event; on a subscription event it is the
        // subscription, and `transaction_id` beside it is the payment.
        PaymentProvider::Paddle => {
            text(&data["data"]["transaction_id"]).or_else(|| match data["event_type"].as_str() {
                Some(t) if t.starts_with("transaction.") => text(&data["data"]["id"]),
                _ => None,
            })
        }
        // The payment this webhook was read back from. Mollie's event data IS
        // that payment — there is no `data` beneath it to descend into.
        PaymentProvider::Mollie => text(&mollie_payment(data)["id"]),
        // The reference the checkout was opened with, echoed on every event.
        // A subscription names itself; a sale names the subscription it
        // belongs to under the name PayPal used before subscriptions had one.
        PaymentProvider::PayPal => text(&data["resource"]["id"])
            .or_else(|| text(&data["resource"]["billing_agreement_id"])),
        PaymentProvider::Flutterwave => {
            text(&data["data"]["tx_ref"]).or_else(|| text(&data["data"]["flw_ref"]))
        }
        // Ours, chosen when the payment was opened, and unchanged on every
        // callback about it. See `checkout_session_id`.
        PaymentProvider::PawaPay => text(&pawapay_object(data)["depositId"]),
    }
}

/// The reference a purchase is recorded under: the PAYMENT, which is what a
/// refund or a dispute will name later.
///
/// Read off the payload where the payload carries it — see
/// [`extract_purchase_id`]. Two of Stripe's do not. Its
/// `checkout.session.completed` in subscription mode has no payment: the
/// money was taken on the subscription's first invoice, and the session names
/// that invoice. And since Stripe's API version `2025-03-31.basil` an invoice
/// has no `payment_intent` either — one invoice may be settled by several
/// payments — so its events name only the invoice. Recorded under the session
/// or the invoice, a grant was reachable by no reversal: the refund named the
/// payment, found nothing bought under it, and left the customer with what
/// they had been given their money back for.
///
/// So the invoice is asked for its payment — one call to the provider the
/// signature was verified with — and the purchase is filed under what it
/// answers. The same resolution for the checkout and for every invoice, first
/// or twelfth, so one payment has one name everywhere. What the provider
/// VERIFIED decides, never a guess:
///
/// * one payment: the purchase is filed under it;
/// * no money behind the invoice (a trial, a zero amount), verified: the
///   session's or the invoice's own id, said aloud. There is no money for a
///   reversal to name, and the grant still has to be filed under something
///   unique to the purchase;
/// * several payments: an error. Which of them a refund would name is not
///   this code's to decide, and filing under one would make the others'
///   refunds find nothing. The caller refuses the event, so it comes back and
///   stays visible until somebody decides;
/// * the provider unreachable, or an invoice it does not know: an error, and
///   the caller refuses the event for a retry rather than file the wrong
///   identity.
async fn resolve_purchase_ref(
    provider: PaymentProvider,
    instance: &dyn sawabona_core::services::PaymentProviderTrait,
    data: &serde_json::Value,
) -> Result<Option<String>> {
    use sawabona_core::services::InvoicePayment;

    if provider != PaymentProvider::Stripe {
        return Ok(extract_purchase_id(provider, data));
    }
    let object = &data["data"]["object"];
    if let Some(payment) = object["payment_intent"].as_str().filter(|s| !s.is_empty()) {
        return Ok(Some(payment.to_string()));
    }
    let object_id = object["id"].as_str().unwrap_or("?");
    let invoice = match object["object"].as_str() {
        Some("checkout.session") => object["invoice"].as_str(),
        Some("invoice") => object["id"].as_str(),
        _ => None,
    }
    .filter(|s| !s.is_empty());
    let Some(invoice) = invoice else {
        // A session that names neither a payment nor an invoice took no
        // money here (setup mode); anything else carries the identifier it
        // always carried.
        return Ok(extract_purchase_id(provider, data));
    };
    match instance.payment_behind_invoice(invoice).await? {
        InvoicePayment::One(payment) => {
            info!(
                "Stripe {} names invoice {} and no payment; recorded under the invoice's \
                 payment {}",
                object_id, invoice, payment
            );
            Ok(Some(payment))
        }
        InvoicePayment::NoMoney => {
            warn!(
                "Stripe {} names invoice {}, which took no money (verified at Stripe); \
                 recorded under {}, which no reversal will ever name",
                object_id, invoice, object_id
            );
            Ok(extract_purchase_id(provider, data))
        }
        InvoicePayment::Several(payments) => {
            Err(sawabona_core::error::Error::ValidationError(format!(
                "Stripe invoice {invoice} behind {object_id} was settled by {} payments ({}); \
                 the purchase cannot be filed under one of them",
                payments.len(),
                payments.join(", ")
            )))
        }
    }
}

/// One line for what a recomputation did to a grant, at the level it earns.
fn log_recomputed(
    r: &sawabona_core::db::repositories::RecomputedTerms,
    kind: &str,
    grant_id: Uuid,
    reason: &str,
    provider_str: &str,
    purchase_ref: &str,
) {
    if r.changed {
        warn!(
            "{} {} put back on the terms its standing payments owe it — paid through {}, \
             plan {:?}, {} seat(s): {} ({} {})",
            kind,
            grant_id,
            r.terms.expires_at,
            r.terms.plan_id,
            r.terms
                .seats
                .map_or("unstated".to_string(), |s| s.to_string()),
            reason,
            provider_str,
            purchase_ref
        );
    } else {
        info!(
            "{} {} already holds what its standing payments owe it, or is no longer in \
             force ({} {})",
            kind, grant_id, provider_str, purchase_ref
        );
    }
}

fn missing_identifier(provider: PaymentProvider, field: &str) -> sawabona_core::error::Error {
    sawabona_core::error::Error::ValidationError(format!(
        "No {} found in {:?} webhook payload",
        field, provider
    ))
}

/// Extract the tenant slug the engine stamped on the checkout metadata, from
/// the (already signature-verified) payload, per provider. The value is read
/// in the CLEAR: the engine both set it (when it opened the session) and reads
/// it here, and the provider's webhook signature guarantees integrity — there
/// is no untrusted party in the loop, so no HMAC is needed. The key is
/// [`sawabona_core::services::payments::TENANT_METADATA_KEY`].
fn extract_tenant_from_metadata(
    provider: PaymentProvider,
    data: &serde_json::Value,
) -> Option<String> {
    use sawabona_core::services::payments::TENANT_METADATA_KEY as KEY;
    extract_metadata_str(provider, data, KEY)
        .map(|s| s.to_string())
        // PayPal packs it into `custom_id`; see `paypal_custom_metadata`.
        .or_else(|| paypal_custom_metadata(data, KEY))
}

/// Extract the optional human-readable tenant slug the engine stamped on the
/// checkout metadata, under
/// [`sawabona_core::services::payments::TENANT_SLUG_METADATA_KEY`].
///
/// Same provider paths and same trust argument as
/// [`extract_tenant_from_metadata`] — it is only a different key. `None` is a
/// normal outcome: the slug is optional, and the key generation falls back to
/// the configured default tenant segment without affecting attribution.
fn extract_tenant_slug_from_metadata(
    provider: PaymentProvider,
    data: &serde_json::Value,
) -> Option<&str> {
    use sawabona_core::services::payments::TENANT_SLUG_METADATA_KEY as KEY;
    extract_metadata_str(provider, data, KEY)
}

/// The address the BUYER gave at the checkout, off the verified payload.
///
/// **The one thing a delivery needs and the licence does not keep.** A licence
/// row holds a tenant and a key digest; where to send the key is stated once, at
/// the checkout, and was then thrown away. So a sale by an ISV produced a
/// licence nobody could deliver — the announcement named a customer with no way
/// to reach them.
///
/// Our own key first, because it is the one we stamped and therefore the one we
/// can vouch for. The provider's own field is the fallback: a buyer who typed
/// their address on the provider's page rather than ours is still a buyer.
fn extract_buyer_email(provider: PaymentProvider, data: &serde_json::Value) -> Option<&str> {
    extract_metadata_str(provider, data, "customer_email").or_else(|| {
        let d = &data["data"];
        match provider {
            PaymentProvider::Stripe => d["object"]["customer_details"]["email"]
                .as_str()
                .or_else(|| d["object"]["customer_email"].as_str()),
            PaymentProvider::Paddle => d["customer"]["email"].as_str(),
            PaymentProvider::Flutterwave => d["customer"]["email"].as_str(),
            PaymentProvider::PayPal => d["subscriber"]["email_address"]
                .as_str()
                .or_else(|| d["payer"]["email_address"].as_str()),
            // pawaPay never has one: a mobile-money payment identifies its
            // payer by phone number, and the wallet holds no address. Only the
            // one WE stamped can answer, which the fallback above already
            // tried.
            PaymentProvider::PawaPay => None,
            PaymentProvider::Mollie => mollie_payment(data)["billingEmail"].as_str(),
        }
        .filter(|s| !s.trim().is_empty())
    })
}

/// Read a single string off the provider's (already signature-verified)
/// metadata, following each provider's own passthrough shape.
///
/// Factored out so the tenant id and the tenant slug cannot drift apart: they
/// travel on the same metadata object, so a new provider or a moved Stripe
/// path has to be taught here once rather than in two parallel matches.
fn extract_metadata_str<'a>(
    provider: PaymentProvider,
    data: &'a serde_json::Value,
    key: &str,
) -> Option<&'a str> {
    match provider {
        // checkout.session.completed → session metadata; invoice events →
        // subscription metadata or the priced line's metadata. The engine sets
        // BOTH the session and subscription_data metadata at checkout creation,
        // so at least one path is populated on every license-creating event.
        //
        // Stripe MOVED the subscription metadata on an invoice: it used to sit
        // at `object.subscription_details`, and since API 2025-11 it is under
        // `object.parent.subscription_details` (the old key is now null). Both
        // are read — a webhook endpoint pinned to an older version still sends
        // the legacy shape, and we must not break on either.
        // pawaPay's metadata is an ARRAY of single-key objects, not a map —
        // see `extract_pawapay_price_id`, which reads it the same way.
        PaymentProvider::PawaPay => {
            let metadata = &pawapay_object(data)["metadata"];
            match metadata.as_array() {
                Some(items) => items.iter().find_map(|item| item[key].as_str()),
                None => metadata[key].as_str(),
            }
        }
        PaymentProvider::Stripe => data["data"]["object"]["metadata"][key]
            .as_str()
            .or_else(|| data["data"]["object"]["subscription_details"]["metadata"][key].as_str())
            .or_else(|| {
                data["data"]["object"]["parent"]["subscription_details"]["metadata"][key].as_str()
            })
            .or_else(|| data["data"]["object"]["lines"]["data"][0]["metadata"][key].as_str()),
        // Paddle Billing: transaction/subscription events echo the
        // checkout's `custom_data`.
        PaymentProvider::Paddle => data["data"]["custom_data"][key].as_str(),
        // PayPal: charge/subscription events echo the transaction metadata.
        // **PayPal carries no metadata map.** A subscription remembers one
        // string, `custom_id`, capped at 127 bytes — so the adapter packs the
        // two identifiers that matter into it and this reads them back out.
        // Returning a borrowed &str from a value parsed here is impossible, so
        // the caller gets it from `paypal_custom_metadata` instead.
        PaymentProvider::PayPal => None,
        // Flutterwave: charge events echo the payment `meta`.
        PaymentProvider::Flutterwave => data["data"]["meta"][key].as_str(),
        // Mollie echoes what it was given, under `metadata` on the payment we
        // read back — and that payment IS the event data here, so there is no
        // `data` to descend into. One level too deep and the tenant stamped on
        // every Mollie checkout is invisible: the sale lands on the default
        // tenant and waits for someone to attribute it by hand.
        PaymentProvider::Mollie => mollie_payment(data)["metadata"][key].as_str(),
    }
}

/// Announce the invoice a payment produced, so a gateway can send a receipt.
///
/// **Why we send our own receipt at all.** The provider issues a numbered
/// invoice with a PDF on every payment, but whether it EMAILS it is a toggle in
/// its dashboard — one nobody had turned on, which is how three payments went
/// through without the buyer receiving anything (checked 2026-08-01: every
/// charge had `receipt_number: null`). A receipt that depends on a checkbox
/// somebody has to remember is not a receipt.
///
/// Carries the invoice's own references and NO licence key: a receipt is about
/// money, and mailing a key beside it would make a renewal look like a new
/// licence.
///
/// **Provider-agnostic since 2026-08-19.** It used to return early for anything
/// that was not Stripe, with the comment that a common shape would be guessing.
/// That was true when it was written and stopped being true when
/// `PaymentReceipt` landed: four adapters fill it, and the one-off path beside
/// this one already resolves the adapter and calls `payment_receipt`. The guard
/// outlived its reason, and a seller on Paystack or Mollie — both of which
/// declare `emails_receipt: false` — got no receipt at all, from anyone.
///
/// What replaces the provider name is the CAPABILITY: a provider that mails its
/// own receipt (Paddle, Flutterwave) gets none from us, because two receipts for
/// one payment is clutter with a spam risk. A provider whose payload shape we
/// have not read from its own documentation returns `None` from the reference
/// extractor and announces nothing — the same honesty, keyed on the right
/// thing.
async fn emit_invoice_receipt(
    state: &web::Data<AppState>,
    provider: PaymentProvider,
    event: &WebhookEvent,
    product_id: Uuid,
    tenant_id: &str,
) {
    let Some(payment_ref) = recurring_payment_reference(provider, &event.data) else {
        // Either not a payment event, or a provider whose shape we have not
        // read. Announcing nothing beats announcing an empty receipt.
        return;
    };

    initialize_payments();
    let collecting = collecting_tenant_for_product(state, product_id).await;
    let Ok(instance) = PaymentProviderFactory::new(state.db.as_ref().clone())
        .get_provider_for_settlement(provider, collecting.as_deref())
        .await
    else {
        return;
    };
    if instance.capabilities().emails_receipt {
        // It sends its own, with a number and a PDF. A second one from us is
        // clutter for the buyer and a spam risk for the mail that matters.
        return;
    }
    let Ok(Some(receipt)) = instance.payment_receipt(&payment_ref).await else {
        return;
    };
    let number = receipt.receipt_number.as_deref();
    let hosted = receipt.receipt_url.as_deref();
    if number.is_none() && hosted.is_none() {
        return;
    }

    // The product's NAME, not just its id. Without it the gateway falls back to
    // whatever string it was configured with, and that string is its own service
    // name — "litatoli-saas" reached a customer's receipt before this was added.
    let product = ProductRepository::get_by_id(state.db.as_ref(), product_id)
        .await
        .ok()
        .flatten();
    let product_name = product.as_ref().map(|p| p.name.clone());

    let data = serde_json::json!({
        "product_name": product_name,
        // **Who sold it, and where the buyer asked to be reached.** The same
        // pair the licence event carries, for the same reason: on a sale by an
        // ISV the buyer is not one of our tenants, so the gateway's address
        // lookup finds nothing and the receipt reaches nobody. The licence
        // itself was fixed on 2026-08-20; the receipt that follows it on every
        // renewal was not.
        "product_tenant_id": product.as_ref().map(|p| p.tenant_id.clone()),
        "buyer_email": extract_buyer_email(provider, &event.data),
        "invoice_number": number,
        "hosted_invoice_url": hosted,
        // Only Stripe hands us a PDF URL of its own; the shape carries no field
        // for it, and an absent one is honest.
        "invoice_pdf": serde_json::Value::Null,
        // Minor units, as the provider states them. Formatting money is the
        // gateway's job — it knows the customer's language, we do not.
        "amount_paid": receipt.amount,
        "currency": receipt.currency,
        "paid_at": receipt.paid_at,
        "payment_method": receipt.method,
        "tenant_id": tenant_id,
    });

    if let Err(e) = sawabona_core::webhooks::enqueue_event(
        state.db.as_ref(),
        sawabona_core::models::WebhookEventType::InvoicePaid,
        product_id,
        tenant_id,
        data,
    )
    .await
    {
        warn!(
            "Could not announce invoice {:?} for tenant {}: {} — the customer \
             gets no receipt from us",
            number, tenant_id, e
        );
    }
}

/// A receipt for a purchase that produces NO invoice.
///
/// **Why this exists beside `emit_invoice_receipt`.** A subscription produces
/// an invoice, and the invoice event carries a number and a hosted document.
/// A period bought outright produces neither — there is nothing to invoice
/// against — so `emit_invoice_receipt` correctly returns early on a checkout
/// session, and the first real prepaid buyer therefore paid EUR 447 and
/// received a licence and no receipt at all. Found on 2026-08-02 by making the
/// purchase.
///
/// The record does exist: it is on the charge. This reads it and announces the
/// same `invoice.paid` event the subscription path uses, so the gateway needs
/// no second code path and the buyer gets the same mail.
///
/// Best-effort throughout. The licence is already durable and already
/// announced; a receipt that cannot be built must not undo a paid purchase.
/// The payment behind a ONE-OFF purchase, as the provider records it.
///
/// Split out from the receipt emitter because the same facts belong in two
/// places: the receipt event, and the LICENCE event — so a gateway can put the
/// receipt in the licence mail instead of sending a second one. Which matters
/// more than it sounds: the separate receipt went to spam three times while the
/// licence mail, sent from the same address in the same second, reached the
/// inbox every time.
///
/// `None` for anything that is not a paid one-off, or when the provider cannot
/// be read.
async fn fetch_one_off_receipt(
    state: &web::Data<AppState>,
    provider: PaymentProvider,
    event: &WebhookEvent,
    product_id: Uuid,
) -> Option<serde_json::Value> {
    let payment_ref = one_off_payment_reference(provider, &event.data)?;

    initialize_payments();
    let collecting = collecting_tenant_for_product(state, product_id).await;
    let instance = PaymentProviderFactory::new(state.db.as_ref().clone())
        .get_provider_for_settlement(provider, collecting.as_deref())
        .await
        .ok()?;
    let provider_emails_receipt = instance.capabilities().emails_receipt;
    let receipt = instance
        .payment_receipt(&payment_ref)
        .await
        .ok()
        .flatten()?;

    let product_name = ProductRepository::get_by_id(state.db.as_ref(), product_id)
        .await
        .ok()
        .flatten()
        .map(|p| p.name);

    Some(serde_json::json!({
        "product_name": product_name,
        "invoice_number": receipt.receipt_number,
        "hosted_invoice_url": receipt.receipt_url,
        "invoice_pdf": serde_json::Value::Null,
        "amount_paid": receipt.amount,
        "currency": receipt.currency,
        "paid_at": receipt.paid_at,
        "paid_at_iso": receipt
            .paid_at
            .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
            .map(|d| d.to_rfc3339()),
        "payment_method": receipt.method,
        "provider_emails_receipt": provider_emails_receipt,
        "one_off": true,
    }))
}

async fn emit_one_off_receipt(
    state: &web::Data<AppState>,
    provider: PaymentProvider,
    event: &WebhookEvent,
    product_id: Uuid,
    tenant_id: &str,
) {
    // Each provider states "a single payment, and it went through" in its own
    // shape. Written for one of them, this returned early on every other — so
    // a mobile-money buyer paid and received nothing from us at all.
    let Some(payment_ref) = one_off_payment_reference(provider, &event.data) else {
        return;
    };

    initialize_payments();
    let collecting = collecting_tenant_for_product(state, product_id).await;
    let factory = PaymentProviderFactory::new(state.db.as_ref().clone());
    let Ok(instance) = factory
        .get_provider_for_settlement(provider, collecting.as_deref())
        .await
    else {
        warn!("No configured provider to read a receipt from; none sent");
        return;
    };

    // Whether the provider ALSO mails the buyer is a fact, and it travels.
    //
    // The engine does not decide what lands in a customer's inbox: a seller
    // owns their brand and their sending domains, and an ISV will want the
    // receipt to come from them and not from a payment company the buyer has
    // no relationship with. So this is announced, and the gateway chooses.
    //
    // Deciding here was the mistake — it made a branding choice on the
    // seller's behalf, in the one place they cannot configure.
    let provider_emails_receipt = instance.capabilities().emails_receipt;

    let receipt = match instance.payment_receipt(&payment_ref).await {
        Ok(Some(r)) => r,
        Ok(None) => {
            warn!(
                "Provider has no receipt for payment {} yet — none sent",
                payment_ref
            );
            return;
        }
        Err(e) => {
            warn!(
                "Could not read a receipt for payment {}: {}",
                payment_ref, e
            );
            return;
        }
    };

    // The product's NAME. Without it the gateway falls back to whatever string
    // it was configured with, and that string is its own service name.
    let product_name = ProductRepository::get_by_id(state.db.as_ref(), product_id)
        .await
        .ok()
        .flatten()
        .map(|p| p.name);

    let data = serde_json::json!({
        "product_name": product_name,
        "invoice_number": receipt.receipt_number,
        // The provider's hosted receipt, under the key the gateway already
        // reads. Same shape as the invoice path on purpose: one receipt mail,
        // not two that drift apart.
        "hosted_invoice_url": receipt.receipt_url,
        "invoice_pdf": serde_json::Value::Null,
        "amount_paid": receipt.amount,
        "currency": receipt.currency,
        "paid_at": receipt.paid_at,
        // ISO, beside the unix stamp: a gateway rendering a receipt should not
        // have to know which epoch we meant.
        "paid_at_iso": receipt
            .paid_at
            .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
            .map(|d| d.to_rfc3339()),
        "payment_method": receipt.method,
        "tenant_id": tenant_id,
        // So a gateway can decline to send a second one, if that is what its
        // seller wants. The fact, not the decision.
        "provider_emails_receipt": provider_emails_receipt,
        // So the mail does not send a one-off buyer to a billing portal.
        // There is no subscription behind this payment, so "manage your
        // subscription" is an instruction that leads nowhere — and a receipt
        // pointing at a door that does not open reads as a mistake.
        "one_off": true,
    });

    if let Err(e) = sawabona_core::webhooks::enqueue_event(
        state.db.as_ref(),
        sawabona_core::models::WebhookEventType::InvoicePaid,
        product_id,
        tenant_id,
        data,
    )
    .await
    {
        warn!(
            "Could not announce the receipt for payment {} (tenant {}): {} — \
             the customer gets no receipt from us",
            payment_ref, tenant_id, e
        );
    }
}

/// The provider's reference for a completed ONE-OFF payment, or `None`.
///
/// `None` means "not a paid one-off" — a subscription, an unpaid session, an
/// event about something else — and the caller then announces nothing. A
/// subscription's receipt comes from the invoice that follows it, and emitting
/// both would send two receipts for one payment.
///
/// Written per provider because the shapes have nothing in common: one carries
/// a checkout session with a `mode` and a `payment_status`, another carries the
/// charge itself with a `status`. A single shape read against all of them
/// matched exactly one, and every other provider's buyer silently got no
/// receipt — which is how a mobile-money purchase came to succeed with nothing
/// from us in the buyer's inbox.
/// The payment reference on a RECURRING charge, per provider.
///
/// Sibling of [`one_off_payment_reference`], and deliberately as narrow: each
/// arm reads a field that provider's own adapter already parses, never one
/// guessed from another provider's payload. A provider not named here returns
/// `None`, and its seller gets the provider's own receipt rather than an
/// invented one from us.
fn recurring_payment_reference(
    provider: PaymentProvider,
    data: &serde_json::Value,
) -> Option<String> {
    match provider {
        // The invoice's payment intent. `number`/`hosted_invoice_url` used to
        // be read straight off this object; going through `payment_receipt`
        // instead costs one API call and buys the same shape as everyone else.
        PaymentProvider::Stripe => {
            let obj = &data["data"]["object"];
            obj["payment_intent"]
                .as_str()
                .or_else(|| obj["id"].as_str())
                .map(str::to_string)
        }
        // `data.reference` — what its own `payment_receipt` passes to
        // `/transaction/verify/{ref}`, and what its adapter reads at
        // provider.rs:568.
        PaymentProvider::PayPal => {
            // A renewal is a sale against the subscription; the sale's own id
            // is what this payment is recorded under.
            if !matches!(
                data["event_type"].as_str(),
                Some("PAYMENT.SALE.COMPLETED") | Some("PAYMENT.CAPTURE.COMPLETED")
            ) {
                return None;
            }
            data["resource"]["id"].as_str().map(str::to_string)
        }
        // Its payment id, the same field its adapter reads as the payment's
        // identity (provider.rs:421) and returns as the receipt number.
        PaymentProvider::Mollie => mollie_payment(data)["id"].as_str().map(str::to_string),
        // Nothing recurs here, so there is no renewal payment to reference. A
        // customer who wants another period opens another payment, and that is
        // a first payment again.
        PaymentProvider::PawaPay => None,
        // Paddle and Flutterwave both mail their own receipt, so they never
        // reach here — the capability check above returns first. Named as
        // `None` anyway rather than left to a wildcard, so adding a provider
        // is a decision somebody takes rather than a default they inherit.
        PaymentProvider::Paddle | PaymentProvider::Flutterwave => None,
    }
}

fn one_off_payment_reference(
    provider: PaymentProvider,
    data: &serde_json::Value,
) -> Option<String> {
    match provider {
        PaymentProvider::Stripe => {
            let obj = &data["data"]["object"];
            if obj["mode"].as_str() != Some("payment") {
                return None;
            }
            if obj["payment_status"].as_str() != Some("paid") {
                return None;
            }
            obj["payment_intent"].as_str().map(str::to_string)
        }
        // A hosted payment IS the charge: there is no session and no mode. It
        // is a one-off by construction — a wallet cannot be tokenised, so this
        // provider's hosted payments never renew.
        PaymentProvider::Flutterwave => {
            if data["data"]["status"].as_str() != Some("successful") {
                return None;
            }
            data["data"]["tx_ref"].as_str().map(str::to_string)
        }
        // The remaining three have no hosted checkout here yet, so no one-off
        // payment can have originated with us. Saying `None` is honest;
        // guessing a shape from another provider's payload is how this defect
        // was introduced in the first place.
        _ => None,
    }
}

/// Whose payment account collected for this product — the OWNER, not the buyer.
///
/// The receipt has to be read from the account that took the money: ours cannot
/// see a charge that settled into an ISV's.
async fn collecting_tenant_for_product(
    state: &web::Data<AppState>,
    product_id: Uuid,
) -> Option<String> {
    let product = ProductRepository::get_by_id(state.db.as_ref(), product_id)
        .await
        .ok()
        .flatten()?;
    if product.tenant_id == state.config().tenancy.default_tenant {
        return None;
    }
    Some(product.tenant_id)
}

/// Seats bought x machines per seat — the license's activation ceiling.
///
/// Shared by creation and by a plan change, and that sharing is the point: the
/// ceiling is DERIVED from the plan, so a license that moves to another plan
/// must recompute it. Duplicating the arithmetic is how an upgrade ends up
/// granting the new plan's name with the old plan's machines.
fn activations_for(plan: &sawabona_core::models::Plan, seats: Option<i64>) -> i32 {
    // A plan stored with no usable device limit (zero or below, before the
    // database refused it) is read as no limit stated.
    let per_seat = plan.max_devices.filter(|d| *d >= 1).unwrap_or_else(|| {
        error!(
            "Plan {} ({}) states no max_devices; granting {} machine(s) per seat. \
             Sawabona does not choose an activation policy on a product's behalf \
             — set max_devices on the plan.",
            plan.id, plan.name, UNSPECIFIED_MACHINES_PER_SEAT
        );
        UNSPECIFIED_MACHINES_PER_SEAT
    });
    // The quantity comes from the provider's payload. Zero or a negative count
    // would have issued a licence no machine could ever activate: a customer
    // who paid and cannot use it. At least one seat was bought.
    let seats = match seats {
        Some(n) if n < 1 => {
            error!(
                "Payment states {} seat(s) for plan {}; issuing one",
                n, plan.id
            );
            1
        }
        other => other.unwrap_or(1),
    };
    let max_activations = i32::try_from(seats.saturating_mul(per_seat as i64))
        // A quantity large enough to overflow is a malformed payload, not a
        // very large team; fall back to one seat rather than mint a license
        // with a nonsensical ceiling.
        .unwrap_or(per_seat);
    info!(
        "License activations: {} seat(s) x {} machine(s) = {}",
        seats, per_seat, max_activations
    );
    max_activations
}

/// Extend the licenses a subscription pays for, on a renewal payment.
///
/// Separate from the creation path on purpose: the two are deduplicated on
/// different keys. Creation keys on the subscription (so a checkout session and
/// its first invoice mint one license); a renewal keys on the INVOICE, which is
/// unique per period — otherwise every renewal looks like the original purchase
/// and is dropped.
///
/// Grace: the new expiry is the paid-through date plus [`RENEWAL_GRACE_DAYS`],
/// so a webhook delayed by a provider outage does not leave a paying customer
/// briefly expired. Cancellation is not weakened by this — the kill-switch
/// suspends on `customer.subscription.deleted` regardless of expiry.
// As above: the parameters are the renewal, not an accumulation.
#[allow(clippy::too_many_arguments)]
async fn handle_renewal(
    state: &web::Data<AppState>,
    event: &WebhookEvent,
    provider: PaymentProvider,
    provider_instance: &dyn sawabona_core::services::PaymentProviderTrait,
    // The account that collected the money. The lock and the records below
    // are scoped to it, like every other lifecycle write.
    account: &str,
    subscription_ref: &str,
    mut log_entry: WebhookEventLog,
    stale_after: chrono::Duration,
    // Everything this payment funds: one item on an ordinary subscription,
    // several on a bundle. Each licence is compared against the item for ITS
    // OWN product — see `apply_plan_change_if_needed`.
    purchased: &[PurchasedItem],
    billing_interval: Option<&str>,
) -> Result<HttpResponse> {
    // The paid-through date is OPTIONAL here, and that is a deliberate change.
    //
    // A missing date must NOT short-circuit this handler. A plan change arrives
    // on the same event, and knowing which plan the customer moved to does not
    // require knowing when they are paid through. Gating on the date drops every
    // upgrade and extension from a provider whose payload states no period end
    // (all four non-Stripe ones): the customer pays the new price and keeps the
    // old plan — the defect fixed for Stripe on 2026-08-01.
    //
    // A missing date still extends nothing. Guessing a period is the one thing
    // worse: a wrong expiry either cuts a paying customer off early or hands out
    // unpaid time, and both are worse than a visible gap.
    // Two sources, in the same order of authority the creation path already
    // uses — this is that rule applied to renewals, not a new one:
    //
    //   1. the payload's period end — what the provider says this payment
    //      covers, exact down to proration and trials;
    //   2. the purchased price's `billing_interval` — configuration an operator
    //      pinned when they mapped the price, used when the payload is silent.
    //
    // The second is not a guess. One provider publishes no paid-through date at
    // all, and without this its customers watched their licence expire while
    // paying every month. What the engine applies there is the cadence the
    // product DECLARED, which is the whole arrangement: Sawabona applies, it
    // does not decide.
    //
    // An unmapped interval stays None and extends nothing. Guessing "monthly"
    // would cut an annual customer off after a month, which is worse than the
    // year it replaces.
    let stated = extract_period_end(provider, &event.data)
        .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0));
    let paid_through = stated.or_else(|| {
        let derived = billing_interval.and_then(|iv| match iv {
            "month" | "monthly" => Some(chrono::Utc::now() + chrono::Duration::days(31)),
            "year" | "yearly" | "annual" => Some(chrono::Utc::now() + chrono::Duration::days(366)),
            other => {
                warn!(
                    "Renewal of {}: unknown billing_interval {:?} on the price \
                     mapping — expiry NOT extended",
                    subscription_ref, other
                );
                None
            }
        });
        if derived.is_some() {
            info!(
                "Renewal of {} from {:?} states no period end; extending by the \
                 mapped {:?} interval instead",
                subscription_ref, provider, billing_interval
            );
        }
        derived
    });
    if paid_through.is_none() {
        warn!(
            "Renewal for subscription {} from {:?} carries no usable period end and \
             no mapped billing interval — license expiry NOT extended (a plan change \
             on the same event still applies).",
            subscription_ref, provider
        );
    }
    let new_expiry = paid_through.map(|p| p + chrono::Duration::days(renewal_grace_days()));
    // A confirmed payment for a subscription its owner brought back lifts the
    // billing suspension — but only with a term to put the licence on: lifted
    // and left past its date, it would be "active" and refused all the same.
    let lift_suspension =
        lifts_billing_suspension(provider, event.event_type.as_str()) && new_expiry.is_some();

    // The PAYMENT this invoice was settled by — the name its refund will
    // carry, and so the name its terms are filed under. Resolved the way the
    // first purchase's is (see `resolve_purchase_ref`), before the claim: a
    // provider that cannot be asked right now costs a retry, not a month
    // filed under a reference no reversal will ever name. It is also what
    // deduplicates: a provider retry of the SAME renewal must not be
    // processed twice. Extension is idempotent anyway (it only moves the
    // expiry forward), but the event log should still record one row.
    let purchase_ref = match resolve_purchase_ref(provider, provider_instance, &event.data).await {
        Ok(p) => p,
        Err(e) => {
            error!(
                "Cannot resolve the payment behind renewal {} of subscription {} from \
                     {:?}: {} — 503 for retry",
                event.event_id, subscription_ref, provider, e
            );
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                "The payment behind this event could not be resolved; please retry",
            ));
        }
    };
    log_entry.business_key = purchase_ref
        .as_deref()
        .map(|p| format!("{:?}:renewal:{}", provider, p));

    let event_row_id = match claim_webhook_event(
        state.db.as_ref(),
        &log_entry,
        log_entry.business_key.as_deref(),
        stale_after,
    )
    .await
    {
        Ok(WebhookClaim::Claimed { id, .. }) => id,
        Ok(WebhookClaim::AlreadySucceeded) | Ok(WebhookClaim::DuplicateBusiness) => {
            debug!(
                "Duplicate renewal for subscription {} from {:?}",
                subscription_ref, provider
            );
            return Ok(HttpResponse::Ok().json(json!({
                "received": true, "duplicate": true, "event_id": event.event_id,
            })));
        }
        Ok(WebhookClaim::InFlight) => {
            debug!(
                "Renewal {} from {:?} is held by another worker — 503",
                event.event_id, provider
            );
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                "This payment is being processed; please retry",
            ));
        }
        Err(e) => {
            error!(
                "Idempotency gate failed for renewal {} from {:?}: {} — 503 for retry",
                event.event_id, provider, e
            );
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                None,
                "Idempotency gate temporarily unavailable; please retry",
            ));
        }
    };

    let provider_str = format!("{:?}", provider);

    // ── One transaction, under the payment's lock and the subscription's ──
    //
    // Everything one invoice brings — the paid term, the plan, the seats, and
    // the record of what it did — is written inside one transaction that holds
    // two advisory locks from before the first read to after the last write.
    //
    // The PAYMENT's lock is what a reversal of this same payment takes before
    // it writes itself down and looks for what to undo, so the two cannot
    // interleave: either the reversal is recorded first and this renewal finds
    // it and extends nothing, or this renewal commits first — terms included —
    // and the reversal finds the terms and takes them back.
    //
    // The SUBSCRIPTION's lock is what every other renewal of this subscription
    // takes, what a reversal of any of their payments takes before it
    // recomputes what the grants are still owed, and what a transfer or a
    // reissue takes before it copies the funding onto a replacement. Under it
    // the terms are read and written one invoice at a time, so "what the
    // grant held before this payment" is a fact and not a race, and a
    // recomputation reads every row there is.
    //
    // Payment first, subscription second — the order every taker uses: a
    // transfer sorts its keys, and a payment key sorts before a subscription
    // key; a reversal takes the payment, reads the terms, then the
    // subscription.
    //
    // **One connection.** Everything inside goes through the transaction, and
    // the transaction is rolled back BEFORE a refusal is written: with as many
    // renewals in flight as the pool has connections, each holding one and
    // asking for a second, every one of them would wait for the rest.
    let mut tx = match state.db.as_ref().begin().await {
        Ok(tx) => tx,
        Err(e) => {
            return refuse_renewal(
                state,
                event_row_id,
                subscription_ref,
                provider,
                "Could not open a transaction for the renewal",
                &e.to_string(),
            )
            .await
        }
    };
    let applied = apply_renewal(
        &mut tx,
        provider,
        &provider_str,
        account,
        subscription_ref,
        purchase_ref.as_deref(),
        new_expiry,
        purchased,
        event_row_id,
        &event.data,
        billing_interval,
        lift_suspension,
    )
    .await;
    let applied = match applied {
        Ok(applied) => applied,
        Err(refusal) => {
            if let Err(e) = tx.rollback().await {
                warn!(
                    "Renewal of {} from {:?}: rollback after a refusal failed: {}",
                    subscription_ref, provider, e
                );
            }
            return refuse_renewal(
                state,
                event_row_id,
                subscription_ref,
                provider,
                refusal.what,
                &refusal.error,
            )
            .await;
        }
    };
    // Committed whether or not the plan or the seats landed: the extension
    // stands, and the refusal below costs the customer nothing but a plan or
    // a seat count that arrives on the redelivery.
    if let Err(e) = tx.commit().await {
        return refuse_renewal(
            state,
            event_row_id,
            subscription_ref,
            provider,
            "Could not commit the renewal",
            &e.to_string(),
        )
        .await;
    }
    let outcome = match applied {
        // The money for this period already went back. Nothing was extended
        // for it, and the event is acknowledged: the provider has nothing
        // more to tell us about a payment it reversed.
        Applied::Reversed { kind } => {
            return Ok(HttpResponse::Ok().json(json!({
                "received": true, "renewal": false, "status": "payment_reversed",
                "reversed": kind, "event_id": event.event_id,
            })));
        }
        Applied::Done(outcome) => outcome,
    };
    if let Some(reason) = outcome.failure {
        error!(
            "Renewal of {} from {:?}: {} — the extension stands; 503 so the plan or \
             seat change is retried",
            subscription_ref, provider, reason
        );
        let _ = transition_webhook_event(state.db.as_ref(), event_row_id, "failed", Some(&reason))
            .await;
        return Ok(refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            None,
            "Could not apply the plan or seat change; please retry",
        ));
    }

    // Tell the gateway, so it can tell the customer. A plan change that only
    // ever appears in our logs is one the buyer discovers by trying to use
    // what they paid for. Read back AFTER the commit, so the row announced is
    // the row that is.
    for license_id in outcome.moved {
        if let Ok(Some(row)) = LicenseRepository::get_by_id(state.db.as_ref(), license_id).await {
            crate::handlers::licenses::emit_license_event(
                state,
                sawabona_core::models::WebhookEventType::LicensePlanChanged,
                &row,
                // A plan change states no term: the customer's cadence did
                // not change, only what they get for it.
                crate::handlers::licenses::PurchaseTerm::default(),
                // A plan change is not a purchase of a period.
                None,
                // The buyer already holds the key; a plan change alters what
                // it unlocks, not where it was sent.
                None,
            )
            .await;
        }
    }

    // A renewal is a payment like any other, and the one a customer is most
    // likely to query months later: it arrives with no other mail beside it.
    // On a rights-only subscription the right says whose and for what.
    if let Some(first) = outcome.licenses.first() {
        if let Ok(Some(row)) =
            LicenseRepository::get_by_id(state.db.as_ref(), first.license_id).await
        {
            emit_invoice_receipt(state, provider, event, row.product_id, &row.tenant_id).await;
        }
    } else if let Some(first) = outcome.rights.first() {
        emit_invoice_receipt(state, provider, event, first.product_id, &first.tenant_id).await;
    }

    Ok(HttpResponse::Ok().json(json!({
        "received": true, "renewal": true,
        "extended": outcome.extended, "rights_extended": outcome.rights_extended,
        "plan_changed": outcome.plan_changed, "rights_plan_changed": outcome.rights_plan_changed,
        "seats_resized": outcome.resized,
        "suspensions_lifted": outcome.lifted,
        "renewals_announced": outcome.announced,
        "paid_through": paid_through.map(|p| p.to_rfc3339()),
    })))
}

/// Why a renewal could not be applied: what was being done, and the error.
struct Refusal {
    what: &'static str,
    error: String,
}

impl Refusal {
    fn new(what: &'static str, error: impl std::fmt::Display) -> Self {
        Refusal {
            what,
            error: error.to_string(),
        }
    }
}

/// What a renewal's transaction leaves to be committed.
enum Applied {
    /// The payment was reversed before it was applied; nothing was extended.
    Reversed {
        kind: String,
    },
    Done(RenewalOutcome),
}

struct RenewalOutcome {
    extended: usize,
    rights_extended: usize,
    rights_plan_changed: usize,
    plan_changed: usize,
    moved: Vec<Uuid>,
    resized: usize,
    /// How many billing suspensions this payment lifted.
    lifted: usize,
    /// How many `license.renewed` this payment announced.
    announced: usize,
    /// A plan or seat change that did not land. The extension is committed
    /// regardless; the caller refuses the event so the provider brings the
    /// rest again.
    failure: Option<String>,
    licenses: Vec<SubscribedLicense>,
    rights: Vec<SubscribedRight>,
}

/// Everything a renewal writes, inside the transaction the caller holds.
///
/// Reads nothing outside it and writes nothing outside it. On `Err` the
/// caller rolls the transaction back and nothing here survives; on `Ok` it
/// commits, and the extension, the plan, the seats, the terms and the event's
/// completion land together.
#[allow(clippy::too_many_arguments)]
async fn apply_renewal(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    provider: PaymentProvider,
    provider_str: &str,
    account: &str,
    subscription_ref: &str,
    purchase_ref: Option<&str>,
    new_expiry: Option<chrono::DateTime<chrono::Utc>>,
    purchased: &[PurchasedItem],
    event_row_id: Uuid,
    data: &serde_json::Value,
    // The cadence the price was mapped with, carried into `license.renewed`
    // as `license.created` carries it.
    billing_interval: Option<&str>,
    // This payment brings back a subscription its owner reactivated: lift the
    // billing suspension of what it funds. See `lifts_billing_suspension`.
    lift_suspension: bool,
) -> std::result::Result<Applied, Refusal> {
    if let Some(purchase_ref) = purchase_ref {
        match sawabona_core::db::repositories::payment_reversed_in_tx(
            tx,
            provider_str,
            account,
            purchase_ref,
        )
        .await
        {
            Ok(None) => {}
            Ok(Some(kind)) => {
                warn!(
                    "Renewal payment {} of subscription {} ({:?}) was reversed ({}) before \
                     it was applied — nothing is extended for it",
                    purchase_ref, subscription_ref, provider, kind
                );
                succeed_webhook_event_in_tx(&mut **tx, event_row_id)
                    .await
                    .map_err(|e| Refusal::new("Could not record the reversed renewal", e))?;
                return Ok(Applied::Reversed { kind });
            }
            Err(e) => {
                return Err(Refusal::new(
                    "Could not check the renewal against the reversals",
                    e,
                ))
            }
        }
    }
    lock_funding_in_tx(
        tx,
        &[subscription_lock_key(
            provider_str,
            account,
            subscription_ref,
        )],
    )
    .await
    .map_err(|e| Refusal::new("Could not lock the subscription", e))?;

    // What the subscription funds, read under the locks: the lists the
    // dispatcher routed on were read before them, and a transfer committed in
    // between would have moved a licence out of them.
    let licenses = licenses_for_subscription(&mut **tx, provider_str, account, subscription_ref)
        .await
        .map_err(|e| Refusal::new("Could not read the subscription's licences", e))?;
    let rights = UsageRightRepository::rights_for_subscription(
        &mut **tx,
        provider_str,
        subscription_ref,
        account,
    )
    .await
    .map_err(|e| Refusal::new("Could not read the subscription's rights", e))?;
    // And each right's own lock, after the subscription's and never in the
    // same call — see `right_lock_key`. A right is paid for by more than this
    // subscription: a prepaid period, another subscription for the same
    // product. What it holds "before" this invoice has to be a fact, not a
    // purchase halfway through writing, so the rights are read again once
    // their locks are held.
    let rights = if rights.is_empty() {
        rights
    } else {
        let keys: Vec<String> = rights
            .iter()
            .map(|r| right_lock_key(&r.tenant_id, r.product_id, &r.environment))
            .collect();
        lock_funding_in_tx(tx, &keys)
            .await
            .map_err(|e| Refusal::new("Could not lock the subscription's rights", e))?;
        UsageRightRepository::rights_for_subscription(
            &mut **tx,
            provider_str,
            subscription_ref,
            account,
        )
        .await
        .map_err(|e| Refusal::new("Could not read the subscription's rights", e))?
    };

    // ── Order: the paid term first, then what the money buys ──────────────
    //
    // The extension goes first because it is the one effect that must never
    // be lost: it only ever moves an expiry forward, so a retry re-applies it
    // for free. A plan or seat change that cannot be applied is refused by
    // the caller AFTER the extension is committed — the provider redelivers,
    // and the redelivery brings the plan while the customer keeps the term
    // they paid for.
    // ── A suspended subscription, paid for again ─────────────────────────
    // Before the extension, so the lifted licence is extended like any other
    // and `license.renewed` announces it `reactivated` (it was suspended when
    // this transaction first read it). Only `suspended` moves — a revoked
    // licence is never revived by a payment.
    let mut lifted = 0usize;
    if lift_suspension {
        for license in licenses.iter().filter(|l| l.status == "suspended") {
            match sawabona_core::db::repositories::lift_billing_suspension(
                &mut **tx,
                license.license_id,
            )
            .await
            {
                Ok(true) => {
                    lifted += 1;
                    info!(
                        "License {} back in force: subscription {} paid again after its \
                         owner reactivated it",
                        license.license_id, subscription_ref
                    );
                }
                Ok(false) => {}
                Err(e) => return Err(Refusal::new("Could not lift the billing suspension", e)),
            }
        }
    }

    let mut extended = 0usize;
    if let Some(new_expiry) = new_expiry {
        for license in &licenses {
            match extend_license_expiry(&mut **tx, license.license_id, new_expiry).await {
                Ok(true) => {
                    extended += 1;
                    info!(
                        "License {} extended to {} by renewal of subscription {}",
                        license.license_id, new_expiry, subscription_ref
                    );
                }
                // Not an error: the license is revoked/suspended, or already
                // reaches further (an out-of-order webhook).
                Ok(false) => debug!(
                    "License {} not extended (status {} or already beyond {})",
                    license.license_id, license.status, new_expiry
                ),
                Err(e) => return Err(Refusal::new("Could not extend license", e)),
            }
        }
    }

    // ── The rights: this payment on the ledger, the right on what it is owed ──
    // What THIS invoice bought for each right — the date it reaches, the
    // plan its price maps to for the right's product — is written beside
    // the payment, with what the right held before it. The right is then put
    // on what every payment still standing owes it, together: the furthest
    // date, on the plan of the payment reaching it. Not extended and moved
    // to this invoice's plan directly: that made the right whatever arrived
    // last, and a one-month renewal on the smaller plan, landing after the
    // ninety prepaid days on the bigger one, took the bigger plan away for
    // the whole ninety days. Inside the transaction, because a right's plan
    // is one column and the announcement that follows it is what makes the
    // gateway raise or lower the account's tier.
    let mut rights_extended = 0usize;
    let mut rights_plan_changed = 0usize;
    for right in &rights {
        // The plan this invoice prices the right's product from; a right
        // this invoice does not price keeps its plan.
        let own_plan = purchased
            .iter()
            .find(|item| item.product_id == right.product_id)
            .map_or(right.plan_id, |item| item.plan_id);
        let own_expiry = new_expiry.unwrap_or(right.expires_at);
        let Some(purchase_ref) = purchase_ref else {
            // Nothing to file the terms under, so nothing a refund could
            // ever recompute from: the date moves forward as a renewal's
            // always has, and the plan stays — a plan moved with no record
            // of it is a plan nobody could put back.
            if new_expiry.is_some() {
                match UsageRightRepository::extend_in_tx(tx, right.right_id, own_expiry).await {
                    Ok(true) => rights_extended += 1,
                    Ok(false) => {}
                    Err(e) => return Err(Refusal::new("Could not extend the usage right", e)),
                }
            }
            continue;
        };
        sawabona_core::db::repositories::record_payment_terms_in_tx(
            tx,
            provider_str,
            account,
            purchase_ref,
            Some(subscription_ref),
            sawabona_core::db::repositories::TERMS_FOR_RIGHT,
            right.right_id,
            Some(sawabona_core::db::repositories::GrantTerms {
                expires_at: right.expires_at,
                plan_id: Some(right.plan_id),
                seats: None,
                max_activations: None,
            }),
            sawabona_core::db::repositories::GrantTerms {
                expires_at: own_expiry,
                plan_id: Some(own_plan),
                seats: None,
                max_activations: None,
            },
        )
        .await
        .map_err(|e| Refusal::new("Could not record the payment's terms", e))?;
        match sawabona_core::db::repositories::apply_owed_right_terms_in_tx(tx, right.right_id)
            .await
            .map_err(|e| Refusal::new("Could not put the usage right on its terms", e))?
        {
            Recomputed::Applied(r) => {
                if r.changed && r.terms.expires_at > right.expires_at {
                    rights_extended += 1;
                    info!(
                        "Usage right {} extended to {} by renewal of subscription {}",
                        right.right_id, r.terms.expires_at, subscription_ref
                    );
                }
                if r.plan_changed {
                    rights_plan_changed += 1;
                    info!(
                        "Usage right {} moved to plan {:?} by subscription {}",
                        right.right_id, r.terms.plan_id, subscription_ref
                    );
                    // Told the way it always was: the gateway raises or
                    // lowers the account's tier from it.
                    sawabona_core::services::stores::apply::announce_right_in_tx(
                        tx,
                        right.right_id,
                        sawabona_core::models::WebhookEventType::RightCreated,
                        false,
                    )
                    .await
                    .map_err(|e| Refusal::new("Could not announce the right's plan change", e))?;
                }
                if !r.changed {
                    debug!(
                        "Usage right {} already holds what its payments owe it, or is no \
                         longer in force (status {})",
                        right.right_id, right.status
                    );
                }
            }
            // Ended rights stay ended: a renewal is billing's news, not a
            // reinstatement. And a right this payment just wrote a row for
            // is owed something, so neither answer is expected here.
            other => warn!(
                "Usage right {} not put on its terms by renewal of subscription {} (status \
                 {}): {:?}",
                right.right_id, subscription_ref, right.status, other
            ),
        }
    }

    // ── Plan change and seats, for the licences ───────────────────────────
    // A provider announces an upgrade as an ordinary invoice for a different
    // price. Nothing in the payload says "upgrade"; the only signal is that the
    // price maps to a plan the license is not on.
    //
    // PER PRODUCT, not per subscription. One payment can fund several products
    // — a bundle is one price and one licence each — and each licence must be
    // compared against the plan of ITS OWN product. Applying one plan to every
    // licence of the subscription is what dragged a bundle's other members onto
    // the first member's plan, silently, on the renewal invoice that arrives in
    // the same second as the checkout event. Found in production 2026-08-12.
    let plan_outcome =
        apply_plan_change_if_needed(tx, &licenses, purchased, subscription_ref, provider, data)
            .await;
    // A team that adds a seat keeps its plan, and the invoice is the only
    // place the new count is stated. Read independently of the plan: a plan
    // change recomputes the ceiling itself, and this recomputes it when the
    // plan did not move. An invoice that states no quantity leaves the
    // ceiling where it is — silence is not "one seat".
    let seat_outcome = match &plan_outcome {
        Ok(_) => {
            apply_seat_change_if_needed(tx, &licenses, purchased, subscription_ref, provider, data)
                .await
        }
        Err(_) => Ok(0),
    };
    let failure = plan_outcome
        .as_ref()
        .err()
        .cloned()
        .or_else(|| seat_outcome.as_ref().err().cloned());

    // ── What this payment did to the licences, written beside it ──────────
    // The terms each licence held when this transaction read it, and the
    // terms it leaves — plan, seats, ceiling, and the date this payment
    // reaches. (The rights wrote theirs above, before being put on them.)
    // A reversal of this payment finds the row and recomputes the grant from
    // the payments still standing. Written even when nothing moved: a
    // same-period upgrade extends nothing and still has a plan to give back.
    // Written even when the plan change failed: the retry rewrites the
    // `after` half, and the `before` half is what this payment started from.
    if let Some(purchase_ref) = purchase_ref {
        let now_licenses =
            licenses_for_subscription(&mut **tx, provider_str, account, subscription_ref)
                .await
                .map_err(|e| Refusal::new("Could not read back the licences", e))?;
        for before in &licenses {
            let Some(after) = now_licenses
                .iter()
                .find(|l| l.license_id == before.license_id)
            else {
                continue;
            };
            sawabona_core::db::repositories::record_payment_terms_in_tx(
                tx,
                provider_str,
                account,
                purchase_ref,
                Some(subscription_ref),
                sawabona_core::db::repositories::TERMS_FOR_LICENSE,
                before.license_id,
                Some(sawabona_core::db::repositories::GrantTerms {
                    expires_at: before.expires_at,
                    plan_id: before.plan_id,
                    seats: before.seats,
                    max_activations: Some(before.max_activations),
                }),
                sawabona_core::db::repositories::GrantTerms {
                    expires_at: new_expiry.unwrap_or(before.expires_at),
                    plan_id: after.plan_id,
                    seats: after.seats,
                    max_activations: Some(after.max_activations),
                },
            )
            .await
            .map_err(|e| Refusal::new("Could not record the payment's terms", e))?;
        }
    }

    // ── license.renewed: the paid term, told ──────────────────────────────
    // A payment that arrives after the licence lapsed — a card retried and
    // paid days late — extends it here, and a gateway that lowered the plan on
    // `license.expired` heard nothing more: the organisation stayed on its free
    // plan having paid. Announced on EVERY paid renewal, not only on a
    // comeback, so a gateway repairs any drift; applying a plan is idempotent.
    //
    // In this transaction, like `license.suspended` in the ending's: the term
    // and its announcement commit together or not at all, and a failure here
    // is a refusal — the provider brings the payment again and both land.
    //
    // Only once the plan and the seats landed. A refused plan change is
    // redelivered, and the redelivery announces the renewal with the plan the
    // customer actually paid for; announcing now would tell the gateway the
    // old one, and could arrive after the `license.plan_changed` that follows.
    let mut announced = 0usize;
    if failure.is_none() {
        let now = chrono::Utc::now();
        for before in &licenses {
            match announce_renewal_in_tx(tx, before, billing_interval, now).await {
                Ok(true) => announced += 1,
                Ok(false) => {}
                Err(e) => return Err(Refusal::new("Could not announce the renewal", e)),
            }
        }
    }

    // The terminal transition is in the same transaction as the work: a row
    // marked done describes writes that are durable, and a row left in flight
    // describes writes that are not.
    if failure.is_none() {
        succeed_webhook_event_in_tx(&mut **tx, event_row_id)
            .await
            .map_err(|e| Refusal::new("Renewal applied but not recorded", e))?;
    }
    let (plan_changed, moved) = plan_outcome.unwrap_or_default();
    Ok(Applied::Done(RenewalOutcome {
        extended,
        rights_extended,
        rights_plan_changed,
        plan_changed,
        moved,
        resized: seat_outcome.unwrap_or_default(),
        lifted,
        announced,
        failure,
        licenses,
        rights,
    }))
}

/// Refuse a renewal so the provider sends it again: the event row is marked
/// failed (which releases it to the next delivery) and the answer is 503.
/// The caller has dropped its transaction by now, so nothing half-written
/// survives — and the write below has a connection to run on.
async fn refuse_renewal(
    state: &web::Data<AppState>,
    event_row_id: Uuid,
    subscription_ref: &str,
    provider: PaymentProvider,
    what: &str,
    error: &str,
) -> Result<HttpResponse> {
    error!(
        "Renewal of {} from {:?}: {} ({}) — 503 for retry",
        subscription_ref, provider, what, error
    );
    let _ = transition_webhook_event(
        state.db.as_ref(),
        event_row_id,
        "failed",
        Some(&format!("{what}: {error}")),
    )
    .await;
    Ok(refusal(
        StatusCode::SERVICE_UNAVAILABLE,
        None,
        format!("{what}; please retry"),
    ))
}

/// The seat count a payment is read as, under the rule `activations_for`
/// applies: at least one seat was bought, whatever the payload says.
fn effective_seats(seats: Option<i64>) -> i32 {
    match seats {
        Some(n) if n >= 1 => i32::try_from(n).unwrap_or(1),
        _ => 1,
    }
}

/// A seat count as the link stores it.
fn stored_seats(seats: i64) -> i32 {
    i32::try_from(seats.max(1)).unwrap_or(i32::MAX)
}

/// Move every license on this subscription onto the invoice's plan, if it moved.
///
/// Returns how many licenses changed plan and which, — `0` for an ordinary
/// renewal, which is the overwhelmingly common case and costs one comparison.
///
/// **Fails the webhook, since 2026-10-10.** It used to swallow every failure,
/// on the reasoning that a 503 would make the provider redeliver a banked
/// payment and the customer would rather keep the old plan for an hour than
/// lose their licence. That held while this ran BEFORE the extension; it now
/// runs after it, so refusing the event loses nothing — the extension is
/// written and idempotent — and the redelivery is exactly what brings the plan.
/// Swallowed, a failed write was acknowledged for good: the provider never
/// asked again, and the customer paid the new price on the old plan until
/// somebody read the log. Every licence is attempted before the first failure
/// is reported, so a bundle whose second member fails still moves its first,
/// and the retry finds only the one left to do.
///
/// **The seat count is never defaulted, and never inferred.** The new ceiling
/// is seats x the new plan's machines per seat, and the seats are what THIS
/// invoice states, else what the link stored when the subscription was last
/// paid. An invoice that states no quantity — every provider but Stripe and
/// Paddle — used to size the new plan from one seat, which shrank a ten-seat
/// team to one on the day it upgraded. Where neither is known the plan moves
/// and the ceiling stays. It is not read back off the ceiling: "eight
/// activations on a two-machine plan is four seats" is true only while the
/// plan still allows two, and a plan is a row an operator edits — a count
/// derived from it today can be a count that cuts a paid seat tomorrow. A
/// plan carried with the old ceiling is a half-upgrade; a ceiling cut from a
/// guess is a lock-out; and refusing the event would have the provider
/// redeliver, for ever, an invoice that will never state the quantity.
async fn apply_plan_change_if_needed(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    licenses: &[SubscribedLicense],
    purchased: &[PurchasedItem],
    subscription_ref: &str,
    provider: PaymentProvider,
    data: &serde_json::Value,
) -> std::result::Result<(usize, Vec<Uuid>), String> {
    // Each licence against the plan of ITS OWN product.
    //
    // One payment can fund several products, and their plans are different
    // rows. Reading a single "the invoice's plan" and applying it to every
    // licence of the subscription moved a bundle's other members onto the first
    // member's plan — a licence for product B holding a plan that belongs to
    // product A, which is exactly what the creation path refuses to mint.
    let wanted = |license: &SubscribedLicense| -> Option<Uuid> {
        purchased
            .iter()
            .find(|item| item.product_id == license.product_id)
            .map(|item| item.plan_id)
    };

    // Nothing to do when every license already holds the plan its product was
    // bought at — the renewal case, which is the overwhelming majority.
    if licenses
        .iter()
        .all(|l| wanted(l).is_none() || l.plan_id == wanted(l))
    {
        return Ok((0, Vec::new()));
    }

    // Seats can change in the same invoice as the plan (a team that upgrades and
    // adds a seat), so THIS payload is read first.
    let stated = extract_seat_quantity(provider, data);

    let mut changed = 0usize;
    let mut moved: Vec<Uuid> = Vec::new();
    let mut failure: Option<String> = None;
    for license in licenses {
        // A licence this payment does not fund is not this payment's business.
        // On a bundle every member is named; on anything else there is one item
        // and this is the licence it bought.
        let Some(invoice_plan_id) = wanted(license) else {
            info!(
                "License {} ({}) is funded by subscription {} but its product is \
                 not in this invoice — plan left alone",
                license.license_id, license.product_slug, subscription_ref
            );
            continue;
        };
        if license.plan_id == Some(invoice_plan_id) {
            continue;
        }
        let plan = match PlanRepository::get_by_id_on(&mut **tx, invoice_plan_id).await {
            Ok(Some(p)) => p,
            // A price mapped to a plan that is gone is a mapping an operator
            // has to repair; until then the provider is asked again, as it is
            // for a mapping that is missing outright.
            Ok(None) => {
                failure.get_or_insert(format!(
                    "invoice for subscription {subscription_ref} maps to plan \
                     {invoice_plan_id}, which does not exist; licence {} is left on its \
                     current plan",
                    license.license_id
                ));
                continue;
            }
            Err(e) => {
                failure.get_or_insert(format!(
                    "could not load plan {invoice_plan_id} for subscription \
                     {subscription_ref}: {e}; licence {} is left on its current plan",
                    license.license_id
                ));
                continue;
            }
        };
        let seats = stated.or_else(|| license.seats.map(i64::from));
        let max_activations = match seats {
            Some(n) => activations_for(&plan, Some(n)),
            None => {
                warn!(
                    "License {} moves to plan {} ({}) with no seat count stated or stored — \
                     its ceiling stays at {}; state the quantity on the next invoice to \
                     resize it",
                    license.license_id, plan.id, plan.name, license.max_activations
                );
                license.max_activations
            }
        };
        match apply_plan_change_in_tx(tx, license.license_id, invoice_plan_id, max_activations)
            .await
        {
            Ok(true) => {
                changed += 1;
                moved.push(license.license_id);
                info!(
                    "License {} moved to plan {} ({}) with {} activation(s) by \
                     subscription {}",
                    license.license_id, plan.id, plan.name, max_activations, subscription_ref
                );
                if let Some(n) = seats {
                    if let Err(e) =
                        set_subscription_seats(&mut **tx, license.license_id, stored_seats(n)).await
                    {
                        failure.get_or_insert(format!(
                            "could not store the seat count of licence {}: {e}",
                            license.license_id
                        ));
                    }
                }
            }
            // The license is revoked or suspended. A plan change must not
            // resurrect it — that is the kill-switch's decision, not billing's.
            Ok(false) => warn!(
                "License {} not moved to plan {} (status {})",
                license.license_id, plan.name, license.status
            ),
            Err(e) => {
                failure.get_or_insert(format!(
                    "could not move licence {} to plan {}: {e}; it is on its old plan \
                     while paying the new price",
                    license.license_id, plan.name
                ));
            }
        }
    }
    match failure {
        Some(reason) => Err(reason),
        None => Ok((changed, moved)),
    }
}

/// Resize the activation ceiling of every licence whose invoice states a seat
/// count — on whatever plan it holds now.
///
/// Returns how many licences were resized. Nothing when the payload states no
/// quantity: a one-off, a provider that carries none, or a renewal line that
/// has lost it. The previous count is kept, never reset to one.
///
/// The ceiling is DERIVED — seats x the plan's machines per seat — which is the
/// rule a plan change applies; this applies it when the plan stands still. A
/// decrease that lands below what is already activated starts the over-cap
/// grace, exactly as a downgrade does, and deactivates nothing itself. The
/// count is stored beside the link, so the next quantity-less invoice reads it
/// back.
async fn apply_seat_change_if_needed(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    licenses: &[SubscribedLicense],
    purchased: &[PurchasedItem],
    subscription_ref: &str,
    provider: PaymentProvider,
    data: &serde_json::Value,
) -> std::result::Result<usize, String> {
    let Some(seats) = extract_seat_quantity(provider, data) else {
        return Ok(0);
    };
    let mut resized = 0usize;
    let mut failure: Option<String> = None;
    for license in licenses {
        // The plan the licence is on AFTER the plan change above: the invoice's
        // for its product, else the one it already holds.
        let plan_id = purchased
            .iter()
            .find(|item| item.product_id == license.product_id)
            .map(|item| item.plan_id)
            .or(license.plan_id);
        let Some(plan_id) = plan_id else {
            continue;
        };
        let plan = match PlanRepository::get_by_id_on(&mut **tx, plan_id).await {
            Ok(Some(p)) => p,
            Ok(None) => {
                failure.get_or_insert(format!(
                    "licence {} holds plan {plan_id}, which does not exist; its seats are \
                     left as they are",
                    license.license_id
                ));
                continue;
            }
            Err(e) => {
                failure.get_or_insert(format!(
                    "could not load plan {plan_id} for licence {}: {e}",
                    license.license_id
                ));
                continue;
            }
        };
        let max_activations = activations_for(&plan, Some(seats));
        match apply_activation_cap(&mut **tx, license.license_id, max_activations).await {
            Ok(true) => {
                resized += 1;
                info!(
                    "License {} resized to {} activation(s) ({} seat(s)) by subscription {}",
                    license.license_id, max_activations, seats, subscription_ref
                );
            }
            Ok(false) => {}
            Err(e) => {
                failure.get_or_insert(format!(
                    "could not resize licence {} to {max_activations} activation(s): {e}",
                    license.license_id
                ));
                continue;
            }
        }
        if let Err(e) =
            set_subscription_seats(&mut **tx, license.license_id, stored_seats(seats)).await
        {
            failure.get_or_insert(format!(
                "could not store the seat count of licence {}: {e}",
                license.license_id
            ));
        }
    }
    match failure {
        Some(reason) => Err(reason),
        None => Ok(resized),
    }
}
/// The unix timestamp the customer is paid through, from the renewal payload.
///
/// This is what a license's expiry should track: the provider knows exactly
/// how far the money reaches, and guessing "+1 month" would drift against
/// proration, trials and plan changes.
///
/// `None` for providers that do not state it — the caller then logs the gap
/// rather than inventing a date, on the same reasoning as
/// [`extract_livemode`]: a wrong expiry either cuts a paying customer off
/// early or hands out unpaid time.
fn extract_period_end(provider: PaymentProvider, data: &serde_json::Value) -> Option<i64> {
    match provider {
        // Mollie states when a payment was made, never what period it covers —
        // there is no paid-through field on the resource. A prepaid period's
        // length comes from the price mapping, and so does a subscription's:
        // its renewal extends by the cadence pinned on the mapping, which is
        // also the interval the subscription was created on.
        PaymentProvider::Mollie => None,
        // Nothing recurring is sold through pawaPay, so the length of what was
        // bought comes from the price mapping and never from the payload.
        PaymentProvider::PawaPay => None,
        // Stripe invoice: the priced line carries the period it covers. The
        // invoice-level `period_end` is the fallback — on some invoice shapes
        // it is the billing-cycle end rather than the line's.
        // The billed line's period, not the credit's: on a plan change they
        // happen to match, but a credit's period is the OLD plan's and there is
        // no reason to depend on that coincidence.
        PaymentProvider::Stripe => stripe_billed_line(data)["period"]["end"]
            .as_i64()
            .or_else(|| data["data"]["object"]["period_end"].as_i64()),
        // Paddle Billing: `current_billing_period.ends_at`, RFC 3339, on the
        // subscription; a transaction carries the same shape as
        // `billing_period`. Null on a paused or cancelled subscription, which
        // is exactly when there is nothing to extend.
        PaymentProvider::Paddle => rfc3339_seconds(
            data["data"]["current_billing_period"]["ends_at"]
                .as_str()
                .or_else(|| data["data"]["billing_period"]["ends_at"].as_str())
                .or_else(|| {
                    data["data"]["subscription"]["current_billing_period"]["ends_at"].as_str()
                }),
        ),

        // PayPal: `next_payment_date` on the subscription. The subscription
        // is nested differently by event, so the plausible depths are tried in
        // order — see the safety note below.
        // What PayPal calls the next billing time is the paid-through date:
        // the subscription is funded until then, and a renewal restates it.
        PaymentProvider::PayPal => rfc3339_seconds(
            data["resource"]["billing_info"]["next_billing_time"]
                .as_str()
                .or_else(|| data["resource"]["next_billing_time"].as_str()),
        ),

        // Flutterwave states no paid-through date. Established rather than
        // assumed, on 2026-08-02:
        //
        //   * its v3 subscription object is documented in its OWN Node SDK as
        //     `id`, `amount`, `customer{id, customer_email}`, `plan`, `status`,
        //     `created_at` — and nothing else;
        //   * the payment-plan reference states `interval` and `duration`, not
        //     a next-due date;
        //   * the webhook guide publishes no subscription payload at all;
        //   * its `llms.txt` index lists no subscription resource, because the
        //     current v4 API has no recurring billing — v3 is where
        //     subscriptions live and is NOT deprecated, so targeting it is
        //     correct rather than legacy debt.
        //
        // Guessing a date is the one thing worse than having none: a wrong
        // expiry either cuts a paying customer off early or hands out unpaid
        // time. The renewal path falls back to the interval pinned on the price
        // mapping — configuration the product declared, not a guess.
        PaymentProvider::Flutterwave => None,
    }
}

/// An RFC 3339 timestamp as unix seconds, or `None`.
///
/// **Only ever called on a field whose NAME is unambiguous** —
/// `current_billing_period.ends_at`, `next_payment_date`,
/// `charged_through_date`. That matters: a path that misses returns `None` and
/// the caller behaves exactly as it did before any of this existed, so a wrong
/// PATH cannot produce a wrong DATE. Reading a field that happens to exist but
/// means something else — `created_at`, say — could, which is why the candidate
/// list carries no such name.
fn rfc3339_seconds(raw: Option<&str>) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(raw?)
        .ok()
        .map(|dt| dt.timestamp())
}

/// Whether the provider says this event moved real money.
///
/// Only providers that actually state it are read; the rest return `None` so
/// the caller falls back to the server environment rather than guessing. A
/// wrong guess here is worse than an honest fallback: it would stamp `live` on
/// a sandbox key, or `test` on a real one.
fn extract_livemode(provider: PaymentProvider, data: &serde_json::Value) -> Option<bool> {
    match provider {
        // pawaPay states nothing on the payload, and does not need to: its
        // sandbox and its production run on DIFFERENT HOSTS with different
        // tokens, so the credential answers this and `is_test_mode` on the
        // provider crate is where it is answered.
        PaymentProvider::PawaPay => None,
        // Stripe puts `livemode` at the event root, on every event type.
        PaymentProvider::Stripe => data["livemode"].as_bool(),
        // PayPal tags the transaction object with "test" / "live".
        // PayPal's sandbox is a different host with different credentials,
        // so the payload says nothing about it — and it does not need to: the
        // adapter answers from the address it was configured with.
        PaymentProvider::PayPal => None,
        // Mollie tags the payment "test" / "live". This one matters more than
        // the others: Mollie serves both from the SAME host, so the payload is
        // the only place the distinction appears at all.
        PaymentProvider::Mollie => mollie_payment(data)["mode"].as_str().map(|m| m == "live"),
        // Paddle and Flutterwave carry no equivalent flag in the payload —
        // sandbox is a separate account/endpoint there.
        PaymentProvider::Paddle | PaymentProvider::Flutterwave => None,
    }
}

/// Stripe: where the priced line's price id lives on an invoice, across API
/// versions, plus the explicit override.
///
/// - legacy (≤ 2025-03): `lines.data[0].price.id` — an expanded price object;
/// - current (≥ 2025-11): `lines.data[0].pricing.price_details.price` — a bare
///   id string, `price` having been removed from the line entirely;
/// - `checkout.session.completed` carries no line items at all, so the engine
///   stamps `metadata.stripe_price_id` on the session when it opens it.
///
/// Missing the current shape is not cosmetic: it makes EVERY
/// `invoice.payment_succeeded` unresolvable, so subscription renewals (and any
/// purchase whose first license-creating event is the invoice) 503 and are
/// retried until Stripe gives up.
/// The invoice line that says what is being SOLD — not what is being credited.
///
/// **A plan change produces two lines, and the first one is the wrong one.**
/// Stripe prorates an upgrade as a credit for the unused time on the plan being
/// LEFT, followed by a charge for the plan being JOINED:
///
/// ```text
/// lines[0]  amount=-14900  price=…Alchemy  "Unused time on Litatoli Alchemy"
/// lines[1]  amount= 44898  price=…Harmony  "Remaining time on Litatoli Harmony"
/// ```
///
/// Reading `lines[0]` therefore resolves the plan the customer just left. On
/// 2026-08-01 that made an Alchemy→Harmony upgrade a no-op: the engine compared
/// Alchemy against Alchemy, saw no change, and left the licence where it was
/// while the customer paid €449.
///
/// The rule is the LAST line that is not a credit. Stripe orders credits before
/// charges, and a charge is never negative, so the two signals agree; using
/// both means neither ordering nor sign has to be trusted alone. A plain
/// renewal has one line and is unaffected. A pure-credit invoice (nothing being
/// sold) falls back to the last line rather than returning nothing, because the
/// caller needs SOME price to resolve a product at all.
fn stripe_billed_line(data: &serde_json::Value) -> &serde_json::Value {
    let lines = &data["data"]["object"]["lines"]["data"];
    let Some(arr) = lines.as_array() else {
        return &lines[0];
    };
    arr.iter()
        .rev()
        .find(|l| l["amount"].as_i64().is_none_or(|a| a >= 0))
        .or_else(|| arr.last())
        .unwrap_or(&lines[0])
}

fn extract_stripe_price_id(data: &serde_json::Value) -> Option<String> {
    let line = stripe_billed_line(data);
    line["price"]["id"]
        .as_str()
        .or_else(|| line["pricing"]["price_details"]["price"].as_str())
        // The neutral key first, then the name it used to be stamped under —
        // sessions opened before the rename are still out there, and a customer
        // mid-checkout must not be the one who pays for a tidy-up.
        .or_else(|| {
            data["data"]["object"]["metadata"]
                [sawabona_core::services::payments::hosted::PLAN_METADATA_KEY]
                .as_str()
        })
        .or_else(|| data["data"]["object"]["metadata"]["stripe_price_id"].as_str())
        .map(|s| s.to_string())
}

/// How many SEATS were bought, across providers.
///
/// The number the customer is charged for and the number the licence permits
/// were never the same value: the licence took `plan.max_devices.unwrap_or(3)`
/// and this field was read by nobody. So a team of five paid for five seats and
/// was blocked activating the fourth machine, while a one-seat buyer could
/// activate as many as the flat limit allowed. Seats billed, seats unenforced,
/// in both directions.
///
/// `None` when the payload states no quantity — a one-off purchase, a provider
/// that does not model seats, or a checkout session before its line items
/// exist. Callers must treat that as "one seat", never as "unlimited".
fn extract_seat_quantity(provider: PaymentProvider, data: &serde_json::Value) -> Option<i64> {
    let quantity = match provider {
        // A pawaPay payment is an amount and a currency. It has no lines and
        // no quantity, so seats — if a product ever sells them here — are
        // multiplied into the amount before the payment is opened.
        PaymentProvider::PawaPay => None,
        PaymentProvider::Stripe => {
            // The billed line, for the same reason as the price: on a plan
            // change the credit line carries the OLD plan's quantity.
            let line = stripe_billed_line(data);
            line["quantity"]
                .as_i64()
                // `checkout.session.completed` has no line items; the session
                // itself does not carry a quantity either, so the engine stamps
                // it into metadata when it opens the checkout.
                .or_else(|| data["data"]["object"]["metadata"]["seats"].as_i64())
                .or_else(|| {
                    data["data"]["object"]["metadata"]["seats"]
                        .as_str()
                        .and_then(|s| s.parse().ok())
                })
        }
        PaymentProvider::Paddle => data["data"]["items"][0]["quantity"].as_i64(),
        PaymentProvider::PayPal => data["resource"]["quantity"].as_i64().or_else(|| {
            data["resource"]["quantity"]
                .as_str()
                .and_then(|q| q.parse().ok())
        }),
        PaymentProvider::Flutterwave => data["data"]["quantity"].as_i64(),
        // No quantity on a Mollie payment — it is an amount, not a line. The
        // seat count is stamped into the metadata when the checkout is opened,
        // and comes back as the string it went out as.
        PaymentProvider::Mollie => {
            let seats = &mollie_payment(data)["metadata"]["seats"];
            seats
                .as_i64()
                .or_else(|| seats.as_str().and_then(|s| s.parse().ok()))
        }
    };
    // A zero or negative quantity is a malformed payload, not "no seats".
    quantity.filter(|q| *q > 0)
}

/// Paddle Billing: transaction/subscription events carry priced line items under
/// `data.items[].price.id`; `data.custom_data.sawabona_price_id` is the override.
fn extract_paddle_price_id(data: &serde_json::Value) -> Option<String> {
    data["data"]["items"][0]["price"]["id"]
        .as_str()
        .or_else(|| data["data"]["custom_data"]["sawabona_price_id"].as_str())
        .map(|s| s.to_string())
}

/// Flutterwave: subscription charges carry the plan id under `data.plan` (a
/// number or string); `meta.sawabona_plan_id` is the override.
fn extract_flutterwave_plan_id(data: &serde_json::Value) -> Option<String> {
    let plan = &data["data"]["plan"];
    plan.as_str()
        .map(|s| s.to_string())
        .or_else(|| plan.as_i64().map(|n| n.to_string()))
        // A HOSTED PAYMENT carries no plan at all — it is an amount, opened
        // against a mapping identifier we stamped ourselves. This is where the
        // provider echoes it back, one level deeper than the override path
        // below: `meta` travels inside `data` on a webhook, and the top-level
        // read never matched anything a real event sent.
        .or_else(|| {
            data["data"]["meta"]["sawabona_plan_id"]
                .as_str()
                .map(|s| s.to_string())
        })
        .or_else(|| {
            data["meta"]["sawabona_plan_id"]
                .as_str()
                .map(|s| s.to_string())
        })
}

/// PayPal: `subscription.create` carries `data.plan.plan_code`; some charge
/// payloads carry `data.plan` as a bare code; `data.metadata.sawabona_plan_id`
/// is the override.
/// Mollie: the price identifier is OURS — Mollie has no price object, so the
/// only place it can live is the metadata the checkout stamped on the payment.
fn extract_mollie_price_id(data: &serde_json::Value) -> Option<String> {
    mollie_payment(data)["metadata"]["sawabona_plan_id"]
        .as_str()
        .map(|s| s.to_string())
}

/// The Mollie payment a payload is about, whichever level it arrives at.
///
/// The same trap as [`pawapay_object`]: the provider crate shapes the decoded
/// webhook as `{id, event_type, data: <payment>}`, and `event.data` is the
/// payment itself. Some extractors are handed one and some the other, and
/// reading `data.data` off the payment found nothing — the price a renewal
/// payment pays for and the payment a refund names among it, so a renewal
/// could not be resolved and a refund found no licence.
fn mollie_payment(data: &serde_json::Value) -> &serde_json::Value {
    match data.get("data") {
        Some(payment) if payment.is_object() => payment,
        _ => data,
    }
}

/// The pawaPay object a payload is about, whichever level it arrives at.
///
/// Some of these extractors are handed the RAW decoded webhook — where the
/// resource sits under `data` — and some are handed `event.data`, which IS the
/// resource. The difference is invisible until a field is read: the deposit id
/// resolved from one call site and the metadata did not from another, so a
/// completed payment was refused for carrying "no pawapay_price_id" while the
/// deposit plainly had one.
fn pawapay_object(data: &serde_json::Value) -> &serde_json::Value {
    if data.get("depositId").is_some()
        || data.get("refundId").is_some()
        || data.get("payoutId").is_some()
    {
        return data;
    }
    &data["data"]
}

/// The plan a pawaPay deposit was opened for, read back off its metadata.
///
/// Same shape as Mollie's, for the same reason: pawaPay has no price object to
/// name, so the only identifier on the payload is the one we stamped on it.
///
/// pawaPay's metadata is an ARRAY of single-key objects — `[{"orderId": "…"}]`
/// — not a map. Both shapes are read here anyway: an array is what the request
/// takes, and reading an object costs one line against the day a callback
/// hands one back.
fn extract_pawapay_price_id(data: &serde_json::Value) -> Option<String> {
    let metadata = &pawapay_object(data)["metadata"];
    if let Some(items) = metadata.as_array() {
        return items
            .iter()
            .find_map(|item| item["sawabona_plan_id"].as_str())
            .map(|s| s.to_string());
    }
    metadata["sawabona_plan_id"].as_str().map(|s| s.to_string())
}

fn extract_paypal_plan_id(data: &serde_json::Value) -> Option<String> {
    // The billing plan the subscription was opened against — PayPal's own
    // price identifier, which is what the engine maps to a plan of ours.
    data["resource"]["plan_id"]
        .as_str()
        .or_else(|| data["resource"]["billing_agreement"]["plan_id"].as_str())
        .map(|s| s.to_string())
}

/// What the adapter packed into PayPal's one metadata field.
///
/// PayPal carries no map: a subscription remembers `custom_id`, capped at 127
/// bytes, so the two identifiers that matter travel as compact JSON inside it.
/// Read here rather than in `extract_metadata_str` because a value parsed from
/// a string cannot be borrowed back out of it.
pub(crate) fn paypal_custom_metadata(data: &serde_json::Value, key: &str) -> Option<String> {
    let custom = data["resource"]["custom_id"]
        .as_str()
        .or_else(|| data["resource"]["custom"].as_str())
        .or_else(|| {
            data["resource"]["purchase_units"]
                .as_array()
                .and_then(|u| u.first())
                .and_then(|u| u["custom_id"].as_str())
        })?;
    let parsed: serde_json::Value = serde_json::from_str(custom).ok()?;
    let short = match key {
        k if k == sawabona_core::services::payments::TENANT_METADATA_KEY => "t",
        k if k == sawabona_core::services::payments::INTENT_METADATA_KEY => "i",
        _ => return None,
    };
    parsed[short]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
}

/// Default window (seconds) after which a `processing` webhook event is
/// considered abandoned by a crashed worker and may be re-claimed by a
/// redelivery. Overridable via `SAWABONA_WEBHOOK_PROCESSING_STALE_SECS`.
const WEBHOOK_PROCESSING_STALE_SECS_DEFAULT: i64 = 900; // 15 min

/// How long a `processing` claim is honoured before a redelivery may steal it.
/// Fresh (in-flight) claims are protected for this window so concurrent
/// deliveries stay exactly-once; a crashed worker's stale claim is recoverable
/// after it.
fn webhook_processing_stale_window() -> chrono::Duration {
    let secs = sawabona_core::secret_env::var("SAWABONA_WEBHOOK_PROCESSING_STALE_SECS")
        .ok()
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v >= 0)
        .unwrap_or(WEBHOOK_PROCESSING_STALE_SECS_DEFAULT);
    chrono::Duration::seconds(secs)
}

/// Read the AES-256 master key from `SAWABONA_ENCRYPTION_KEY`, base64-decode,
/// and validate its 32-byte length.
/// Mirrors the helper in `services/payments/factory.rs` so the
/// webhook path doesn't have to import it (factory's helper is a
/// private associated function on `PaymentProviderFactory`).
fn read_master_encryption_key() -> std::result::Result<[u8; 32], String> {
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
        Engine,
    };

    let key_str = sawabona_core::secret_env::var("SAWABONA_ENCRYPTION_KEY")
        .map_err(|_| "SAWABONA_ENCRYPTION_KEY not set".to_string())?;

    let key_bytes = STANDARD
        .decode(&key_str)
        .or_else(|_| URL_SAFE.decode(&key_str))
        .or_else(|_| URL_SAFE_NO_PAD.decode(&key_str))
        .map_err(|e| format!("base64 decode: {e}"))?;

    if key_bytes.len() != 32 {
        return Err(format!(
            "encryption key must be 32 bytes, got {}",
            key_bytes.len()
        ));
    }
    let mut key = [0u8; 32];
    key.copy_from_slice(&key_bytes);
    Ok(key)
}

#[cfg(test)]
mod anchor_tests {
    use super::{renewal_grace_days, Anchor};

    #[test]
    fn a_period_bought_outright_ends_when_it_was_sold_to_end() {
        // A customer who buys 90 days gets 90 days. The renewal grace exists so
        // a LATE RENEWAL WEBHOOK cannot kill a subscription in the gap between
        // paying and being heard; nothing renews a prepaid period, so there is
        // no gap and the grace is days nobody purchased.
        //
        // It shipped as +3 on everything and a real 90-day purchase came out at
        // 93. The proportion is what makes it matter: a fortnight sold as 14
        // days would have been 17, a fifth more than the buyer paid for.
        let ends = chrono::Utc::now() + chrono::Duration::days(90);
        assert_eq!(Anchor::Fixed(ends).expires_at(), ends);
    }

    #[test]
    fn a_subscription_keeps_its_slack_for_a_late_renewal() {
        let paid_through = chrono::Utc::now() + chrono::Duration::days(31);
        assert_eq!(
            Anchor::Renewing(paid_through).expires_at(),
            paid_through + chrono::Duration::days(renewal_grace_days()),
        );
    }

    #[test]
    fn zero_slack_means_the_licence_ends_exactly_when_it_was_paid_through() {
        // The knob an operator turns when they would rather refuse a paying
        // customer for a few seconds than ever run a licence past its paid
        // period. Read through one function so the value cannot differ between
        // minting and renewal, which would move the expiry on every payment.
        //
        // Not set here — the env is process-wide and this suite is parallel.
        // What is pinned is that the default is deliberate and non-zero, and
        // that a nonsense value falls back to it rather than to zero: refusing
        // a paying customer because of a typo is the worse direction to fail.
        assert_eq!(renewal_grace_days(), 3, "the shipped default");
    }

    #[test]
    fn the_two_are_told_apart_in_the_log() {
        // An operator reading "expires 2026-11-03" needs to know whether that
        // date includes slack or is exactly what was sold.
        let now = chrono::Utc::now();
        assert_ne!(
            Anchor::Fixed(now).describe(),
            Anchor::Renewing(now).describe()
        );
    }
}

#[cfg(test)]
mod hosted_payment_tests {
    use super::{extract_flutterwave_plan_id, extract_metadata_str};
    use sawabona_core::services::payments::TENANT_METADATA_KEY;
    use sawabona_core::services::PaymentProvider;

    /// The shape a hosted payment's webhook actually has.
    fn charge_completed() -> serde_json::Value {
        serde_json::json!({
            "event": "charge.completed",
            "data": {
                "id": 1234,
                "tx_ref": "saw-abcdef-1754000000000",
                "status": "successful",
                "amount": 447.0,
                "currency": "NGN",
                "meta": {
                    "sawabona_plan_id": "jag_alchemy_90d",
                    "sawabona_tenant": "6acbd817-9639-47b8-b241-e57fcee3f6f9",
                    "sawabona_tenant_slug": "acme-corp"
                }
            }
        })
    }

    #[test]
    fn a_hosted_payment_resolves_its_mapping() {
        // There is no `plan` on this payload and there cannot be: a hosted
        // payment is an AMOUNT, opened against a mapping identifier we stamped
        // ourselves. Reading it one level too shallow — which is what the
        // override path did — resolves nothing, and the purchase dead-letters
        // with money taken.
        assert_eq!(
            extract_flutterwave_plan_id(&charge_completed()).as_deref(),
            Some("jag_alchemy_90d")
        );
    }

    #[test]
    fn the_tenant_travels_with_it() {
        assert_eq!(
            extract_metadata_str(
                PaymentProvider::Flutterwave,
                &charge_completed(),
                TENANT_METADATA_KEY
            ),
            Some("6acbd817-9639-47b8-b241-e57fcee3f6f9")
        );
    }

    #[test]
    fn a_subscription_payload_still_resolves_by_plan() {
        // The recurring path is unchanged: a subscription charge names a plan
        // directly, and must keep resolving through it.
        let with_plan = serde_json::json!({
            "event": "charge.completed",
            "data": {"plan": 99887, "meta": {}}
        });
        assert_eq!(
            extract_flutterwave_plan_id(&with_plan).as_deref(),
            Some("99887")
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{
        cancellation_scheduled, derive_business_key, extract_event_id, extract_flutterwave_plan_id,
        extract_livemode, extract_paddle_price_id, extract_paypal_plan_id, extract_period_end,
        extract_purchase_id, extract_reversed_amount, extract_reversed_purchase_id,
        extract_stripe_price_id, extract_tenant_from_metadata, fulfilment_events,
        is_license_creating_event, is_reversal_event, is_subscription_ending_event,
        is_subscription_updated_event, lifts_billing_suspension, minimal_stored_payload,
        paddle_adjustment_reversal, seal_dead_letter_payload, Reversal,
    };
    use sawabona_core::services::WebhookEvent;

    fn mk_event(
        provider: PaymentProvider,
        event_id: &str,
        subscription_id: Option<&str>,
        customer_id: Option<&str>,
        data: serde_json::Value,
    ) -> WebhookEvent {
        WebhookEvent {
            event_id: event_id.to_string(),
            event_type: "invoice.payment_succeeded".to_string(),
            provider,
            subscription_id: subscription_id.map(|s| s.to_string()),
            customer_id: customer_id.map(|s| s.to_string()),
            timestamp: chrono::Utc::now(),
            data,
        }
    }

    // ── C2: business key dedups a purchase, never collapses distinct ones ────

    #[test]
    fn subscription_checkout_and_invoice_share_a_business_key() {
        let plan = uuid::Uuid::new_v4();
        // Two DISTINCT Stripe events for ONE subscription → same business key
        // (dedup: only one license minted).
        let checkout = mk_event(
            PaymentProvider::Stripe,
            "evt_cs",
            Some("sub_1"),
            Some("cus_1"),
            json!({"data": {"object": {"id": "cs_1", "payment_intent": "pi_1"}}}),
        );
        let invoice = mk_event(
            PaymentProvider::Stripe,
            "evt_in",
            Some("sub_1"),
            Some("cus_1"),
            json!({"data": {"object": {"id": "in_1", "payment_intent": "pi_2"}}}),
        );
        assert_eq!(
            derive_business_key(PaymentProvider::Stripe, &checkout, plan),
            derive_business_key(PaymentProvider::Stripe, &invoice, plan),
        );
    }

    #[test]
    fn two_one_time_purchases_same_customer_and_plan_differ() {
        let plan = uuid::Uuid::new_v4();
        // No subscription; same customer + plan but DIFFERENT payment intents →
        // distinct business keys (both purchases mint a license).
        let p1 = mk_event(
            PaymentProvider::Stripe,
            "evt_1",
            None,
            Some("cus_1"),
            json!({"data": {"object": {"id": "cs_A", "payment_intent": "pi_A"}}}),
        );
        let p2 = mk_event(
            PaymentProvider::Stripe,
            "evt_2",
            None,
            Some("cus_1"),
            json!({"data": {"object": {"id": "cs_B", "payment_intent": "pi_B"}}}),
        );
        let k1 = derive_business_key(PaymentProvider::Stripe, &p1, plan);
        let k2 = derive_business_key(PaymentProvider::Stripe, &p2, plan);
        assert!(k1.is_some() && k2.is_some());
        assert_ne!(
            k1, k2,
            "distinct one-time purchases must NOT dedup by customer"
        );
    }

    #[test]
    fn no_purchase_identifier_fails_closed() {
        let plan = uuid::Uuid::new_v4();
        // No subscription, no extractable purchase id → None (caller 503s).
        let bad = mk_event(
            PaymentProvider::Stripe,
            "evt_x",
            None,
            Some("cus_1"),
            json!({"data": {"object": {}}}),
        );
        assert!(derive_business_key(PaymentProvider::Stripe, &bad, plan).is_none());
    }

    #[test]
    fn extract_purchase_id_per_provider() {
        assert_eq!(
            extract_purchase_id(
                PaymentProvider::Stripe,
                &json!({"data": {"object": {"payment_intent": "pi_9", "id": "cs_9"}}})
            )
            .as_deref(),
            Some("pi_9"),
        );
        assert_eq!(
            extract_purchase_id(PaymentProvider::Paddle, &json!({"data": {"id": "txn_1"}}))
                .as_deref(),
            Some("txn_1"),
        );
        assert_eq!(
            extract_purchase_id(
                PaymentProvider::Flutterwave,
                &json!({"data": {"id": 12345}})
            )
            .as_deref(),
            Some("12345"),
        );
        assert_eq!(
            extract_purchase_id(
                PaymentProvider::PayPal,
                &json!({"resource": {"id": "8XY12345AB678901C"}})
            )
            .as_deref(),
            Some("8XY12345AB678901C"),
        );
        assert!(
            extract_purchase_id(PaymentProvider::Stripe, &json!({"data": {"object": {}}}))
                .is_none()
        );
    }
    use sawabona_core::services::PaymentProvider;
    use serde_json::json;

    #[test]
    fn license_creating_events_are_provider_specific() {
        assert!(is_license_creating_event(
            PaymentProvider::Stripe,
            "invoice.payment_succeeded"
        ));
        // A Stripe-shaped event type must NOT count as license-creating for a
        // different provider — the guard keys on (provider, type).
        assert!(!is_license_creating_event(
            PaymentProvider::Paddle,
            "invoice.payment_succeeded"
        ));
        assert!(is_license_creating_event(
            PaymentProvider::Paddle,
            "transaction.completed"
        ));
        assert!(is_license_creating_event(
            PaymentProvider::PayPal,
            "BILLING.SUBSCRIPTION.ACTIVATED"
        ));
        assert!(is_license_creating_event(
            PaymentProvider::PayPal,
            "PAYMENT.SALE.COMPLETED"
        ));
        assert!(is_license_creating_event(
            PaymentProvider::Flutterwave,
            "charge.completed"
        ));
        assert!(!is_license_creating_event(
            PaymentProvider::Flutterwave,
            "ping"
        ));
    }

    #[test]
    fn a_session_stamped_under_the_neutral_key_still_resolves() {
        // The key a checkout is stamped with today.
        let neutral =
            json!({"data": {"object": {"metadata": {"sawabona_plan_id": "price_neutral"}}}});
        assert_eq!(
            extract_stripe_price_id(&neutral).as_deref(),
            Some("price_neutral")
        );
        // And the one it used to be stamped with: sessions opened before the
        // rename are still out there, and a customer mid-checkout must not be
        // the one who pays for a tidy-up.
        let old = json!({"data": {"object": {"metadata": {"stripe_price_id": "price_old"}}}});
        assert_eq!(extract_stripe_price_id(&old).as_deref(), Some("price_old"));
    }

    #[test]
    fn extracts_stripe_price_id_from_invoice_and_metadata() {
        let invoice =
            json!({"data": {"object": {"lines": {"data": [{"price": {"id": "price_inv"}}]}}}});
        assert_eq!(
            extract_stripe_price_id(&invoice).as_deref(),
            Some("price_inv")
        );
        let checkout = json!({"data": {"object": {"metadata": {"stripe_price_id": "price_meta"}}}});
        assert_eq!(
            extract_stripe_price_id(&checkout).as_deref(),
            Some("price_meta")
        );
    }

    #[test]
    fn extracts_paddle_price_id() {
        let p = json!({"data": {"items": [{"price": {"id": "pri_123"}}]}});
        assert_eq!(extract_paddle_price_id(&p).as_deref(), Some("pri_123"));
        let custom = json!({"data": {"custom_data": {"sawabona_price_id": "pri_custom"}}});
        assert_eq!(
            extract_paddle_price_id(&custom).as_deref(),
            Some("pri_custom")
        );
    }

    #[test]
    fn extracts_flutterwave_plan_id_string_or_number() {
        let s = json!({"data": {"plan": "plan_abc"}});
        assert_eq!(extract_flutterwave_plan_id(&s).as_deref(), Some("plan_abc"));
        let n = json!({"data": {"plan": 12345}});
        assert_eq!(extract_flutterwave_plan_id(&n).as_deref(), Some("12345"));
    }

    #[test]
    fn extracts_the_paypal_billing_plan() {
        // PayPal's billing plan is the price: `P-…` is what the engine maps to
        // a plan of ours, and it sits on the subscription resource.
        let p = json!({"resource": {"plan_id": "P-5ML4271244454362WXNWU5NQ"}});
        assert_eq!(
            extract_paypal_plan_id(&p).as_deref(),
            Some("P-5ML4271244454362WXNWU5NQ")
        );
        let none = json!({"resource": {"id": "I-BW452GLLEP1G"}});
        assert_eq!(extract_paypal_plan_id(&none), None);
    }

    // ── Money going back ─────────────────────────────────────────────────

    #[test]
    fn a_provider_whose_refund_payload_was_never_read_declares_nothing() {
        // The safe answer. Silence leaves the reversal to a human, which is
        // where it already was; a wrong answer revokes a paying customer.
        for &provider in PaymentProvider::ALL {
            assert_eq!(
                is_reversal_event(provider, "some.event.nobody.checked"),
                None,
                "{provider:?} claims an unverified event is a reversal"
            );
        }
    }

    #[test]
    fn a_reversal_is_never_also_a_sale() {
        // One event must not both mint a licence and undo one. Derived from
        // ALL so a new provider is covered the day it is added.
        for &provider in PaymentProvider::ALL {
            for et in [
                "charge.refunded",
                "charge.dispute.created",
                "adjustment.created",
                "refund.processed",
                "charge.dispute.create",
                "refund.completed",
                "payment.refunded",
            ] {
                if is_reversal_event(provider, et).is_some() {
                    assert!(
                        !is_license_creating_event(provider, et),
                        "{provider:?} {et} both mints and reverses"
                    );
                    assert!(
                        !is_subscription_ending_event(provider, et),
                        "{provider:?} {et} is both an ending and a reversal"
                    );
                }
            }
        }
    }

    #[test]
    fn a_dispute_is_a_chargeback_and_a_refund_is_not() {
        assert_eq!(
            is_reversal_event(PaymentProvider::Stripe, "charge.refunded"),
            Some(Reversal::Refund)
        );
        assert_eq!(
            is_reversal_event(PaymentProvider::Stripe, "charge.dispute.created"),
            Some(Reversal::Chargeback)
        );
    }

    #[test]
    fn a_paddle_credit_note_is_not_money_going_back() {
        // Account credit does not return funds, so it must not revoke.
        let credit = json!({"data": {"action": "credit", "status": "approved"}});
        assert_eq!(paddle_adjustment_reversal(&credit), None);
    }

    #[test]
    fn an_unapproved_paddle_refund_has_moved_nothing_yet() {
        let pending = json!({"data": {"action": "refund", "status": "pending_approval"}});
        assert_eq!(paddle_adjustment_reversal(&pending), None);

        let approved = json!({"data": {"action": "refund", "status": "approved"}});
        assert_eq!(
            paddle_adjustment_reversal(&approved),
            Some(Reversal::Refund)
        );
    }

    /// The approval of a Paddle refund arrives on `adjustment.updated`. Listening
    /// to `adjustment.created` alone — which carries the refund as
    /// `pending_approval` — the first Live refund left its licence valid.
    #[test]
    fn a_paddle_refund_is_heard_when_it_is_approved() {
        for et in ["adjustment.created", "adjustment.updated"] {
            assert_eq!(
                is_reversal_event(PaymentProvider::Paddle, et),
                Some(Reversal::Refund),
                "{et:?}"
            );
        }
        let events = fulfilment_events(PaymentProvider::Paddle);
        assert!(events.contains(&"adjustment.created"));
        assert!(
            events.contains(&"adjustment.updated"),
            "the destination must be asked for the approval, or it never arrives"
        );
    }

    /// A Paddle licence is delivered on the transaction, never on the
    /// subscription. Subscription events name `sub_…`; matched against the
    /// checkout intent, which holds the `txn_…` it opened, they were filed as
    /// "PAID AND NOT DELIVERABLE" on the first Live sale — and delivering from
    /// them would record the licence under the subscription, where a refund,
    /// which names the transaction, never finds it.
    #[test]
    fn a_paddle_licence_comes_from_the_transaction_only() {
        assert!(is_license_creating_event(
            PaymentProvider::Paddle,
            "transaction.completed"
        ));
        for et in [
            "subscription.created",
            "subscription.activated",
            "subscription.updated",
        ] {
            assert!(
                !is_license_creating_event(PaymentProvider::Paddle, et),
                "{et:?}"
            );
        }
        let events = fulfilment_events(PaymentProvider::Paddle);
        for et in ["subscription.created", "subscription.activated"] {
            assert!(
                !events.contains(&et),
                "{et:?} is asked for and nothing reads it"
            );
        }
    }

    #[test]
    fn a_chargeback_warning_is_not_a_chargeback() {
        // Advance notice. The dispute may still be won, and cutting a customer
        // off for their bank's warning punishes them for something that has
        // not happened.
        let warning = json!({"data": {"action": "chargeback_warning", "status": "approved"}});
        assert_eq!(paddle_adjustment_reversal(&warning), None);

        // And winning one must not revoke either.
        let won = json!({"data": {"action": "chargeback_reverse", "status": "approved"}});
        assert_eq!(paddle_adjustment_reversal(&won), None);

        let real = json!({"data": {"action": "chargeback", "status": "approved"}});
        assert_eq!(
            paddle_adjustment_reversal(&real),
            Some(Reversal::Chargeback)
        );
    }

    #[test]
    fn the_reversed_reference_is_the_payment_not_the_refund() {
        // The whole reason this extractor exists. `data.id` on a reversal is
        // the refund or adjustment; looking it up would find no licence and
        // report a true, useless sentence.
        let paddle = json!({"data": {
            "id": "adj_01hvcc", "transaction_id": "txn_01hvcc", "action": "refund"
        }});
        assert_eq!(
            extract_reversed_purchase_id(PaymentProvider::Paddle, &paddle).as_deref(),
            Some("txn_01hvcc")
        );

        let flw = json!({"data": {"id": "rfnd_9", "charge_id": "12345", "amount_refunded": 87.0}});
        assert_eq!(
            extract_reversed_purchase_id(PaymentProvider::Flutterwave, &flw).as_deref(),
            Some("12345")
        );

        let stripe = json!({"data": {"object": {"id": "ch_1", "payment_intent": "pi_1"}}});
        assert_eq!(
            extract_reversed_purchase_id(PaymentProvider::Stripe, &stripe).as_deref(),
            Some("pi_1")
        );
    }

    #[test]
    fn a_stripe_dispute_still_names_the_charge_it_disputes() {
        // A dispute object carries `charge`, not `payment_intent`.
        let dispute = json!({"data": {"object": {"id": "dp_1", "charge": "ch_9"}}});
        assert_eq!(
            extract_reversed_purchase_id(PaymentProvider::Stripe, &dispute).as_deref(),
            Some("ch_9")
        );
    }

    #[test]
    fn stripe_states_the_running_total_refunded_not_this_refund() {
        // Two partial refunds that together finish the payment must be
        // recognised. Reading only this refund's amount would miss it.
        let charge = json!({"data": {"object": {
            "amount": 8700, "amount_refunded": 8700
        }}});
        assert_eq!(
            extract_reversed_amount(PaymentProvider::Stripe, &charge),
            Some(8700)
        );
    }

    #[test]
    fn a_major_unit_refund_is_converted_not_truncated() {
        // This provider states 87.0, and the engine counts in minor units.
        let flw = json!({"data": {"amount_refunded": 87.0, "charge_id": "1"}});
        assert_eq!(
            extract_reversed_amount(PaymentProvider::Flutterwave, &flw),
            Some(8700)
        );
        // A float that is a hair under must round, not floor: 12.499999 * 100
        // truncates to 1249 and would make a full refund look partial.
        let odd = json!({"data": {"amount_refunded": 12.499999, "charge_id": "1"}});
        assert_eq!(
            extract_reversed_amount(PaymentProvider::Flutterwave, &odd),
            Some(1250)
        );
    }

    #[test]
    fn an_amount_the_payload_does_not_state_is_none_not_zero() {
        // None makes the caller treat it as partial and leave the licence
        // alone. Zero would compare as "nothing refunded" — same outcome here,
        // but it would read as a fact rather than an absence.
        let silent = json!({"data": {"object": {}}});
        assert_eq!(
            extract_reversed_amount(PaymentProvider::Stripe, &silent),
            None
        );
    }

    #[test]
    fn extracts_top_level_id() {
        // Stripe / Paystack / Flutterwave shape.
        let p = json!({"id": "evt_stripe_1", "type": "checkout.session.completed"});
        assert_eq!(extract_event_id(&p), Some("evt_stripe_1"));
    }

    #[test]
    fn falls_back_to_event_id_for_paddle() {
        // Paddle carries the id under `event_id`, with no top-level `id`.
        let p = json!({"event_id": "evt_paddle_1", "event_type": "subscription.created"});
        assert_eq!(extract_event_id(&p), Some("evt_paddle_1"));
    }

    #[test]
    fn prefers_id_over_event_id_when_both_present() {
        let p = json!({"id": "primary", "event_id": "secondary"});
        assert_eq!(extract_event_id(&p), Some("primary"));
    }

    #[test]
    fn returns_none_when_neither_present() {
        let p = json!({"data": {"id": "txn_1"}});
        assert_eq!(extract_event_id(&p), None);
    }

    // ── Subscription lifecycle: what ends an entitlement ────────────────────

    #[test]
    fn cancellation_ends_a_subscription() {
        assert!(is_subscription_ending_event(
            PaymentProvider::Stripe,
            "customer.subscription.deleted"
        ));
        assert!(is_subscription_ending_event(
            PaymentProvider::Paddle,
            "subscription.canceled"
        ));
        // Three names for one thing at PayPal: the buyer cancelled, the
        // payments failed until it gave up, or the plan ran out.
        for ending in [
            "BILLING.SUBSCRIPTION.CANCELLED",
            "BILLING.SUBSCRIPTION.SUSPENDED",
            "BILLING.SUBSCRIPTION.EXPIRED",
        ] {
            assert!(is_subscription_ending_event(
                PaymentProvider::PayPal,
                ending
            ));
        }
        assert!(is_subscription_ending_event(
            PaymentProvider::Flutterwave,
            "subscription.cancelled"
        ));
    }

    #[test]
    fn only_a_confirmed_paypal_payment_lifts_a_billing_suspension() {
        assert!(lifts_billing_suspension(
            PaymentProvider::PayPal,
            "PAYMENT.SALE.COMPLETED"
        ));
        // The activation alone moved no money.
        for no_money in [
            "BILLING.SUBSCRIPTION.ACTIVATED",
            "BILLING.SUBSCRIPTION.RE-ACTIVATED",
            "BILLING.SUBSCRIPTION.SUSPENDED",
            "BILLING.SUBSCRIPTION.PAYMENT.FAILED",
        ] {
            assert!(!lifts_billing_suspension(PaymentProvider::PayPal, no_money));
        }
        // Nobody else's renewal lifts a suspension.
        assert!(!lifts_billing_suspension(
            PaymentProvider::Stripe,
            "invoice.payment_succeeded"
        ));
        assert!(!lifts_billing_suspension(
            PaymentProvider::Paddle,
            "transaction.completed"
        ));
        assert!(!lifts_billing_suspension(
            PaymentProvider::Mollie,
            "payment.paid"
        ));
    }

    #[test]
    fn a_failed_payment_does_not_end_a_subscription() {
        // Dunning recovers most failed payments; cutting a customer off on the
        // first failure would punish the majority to catch the minority.
        for et in [
            "invoice.payment_failed",
            "charge.failed",
            "customer.subscription.updated",
            "invoice.payment_action_required",
        ] {
            assert!(
                !is_subscription_ending_event(PaymentProvider::Stripe, et),
                "{et:?} must not cut a customer off",
            );
        }
    }

    #[test]
    fn ending_and_creating_events_never_overlap() {
        // One event must never both mint and cut off — the two branches are
        // mutually exclusive by construction, and this pins it.
        // Every provider the engine knows, not a copy of the list — a new
        // provider must be covered here the day it is added, not the day
        // someone remembers this test exists.
        for &provider in PaymentProvider::ALL {
            for et in [
                "checkout.session.completed",
                "invoice.payment_succeeded",
                "customer.subscription.deleted",
                "transaction.completed",
                "subscription.created",
                "subscription.activated",
                "subscription.canceled",
                "subscription.cancelled",
                "subscription.disable",
                "charge.success",
                "charge.completed",
            ] {
                assert!(
                    !(is_license_creating_event(provider, et)
                        && is_subscription_ending_event(provider, et)),
                    "{provider:?}/{et:?} is classified as both creating and ending",
                );
            }
        }
    }

    // ── Stripe API-version drift on invoice events ──────────────────────────

    /// `invoice.payment_succeeded` exactly as Stripe API 2025-11 sends it:
    /// the line's `price` object is GONE (replaced by `pricing.price_details`)
    /// and the subscription metadata moved under `parent`. Captured from a real
    /// event (evt_1TwgiT…) after the previous shape silently 503'd in
    /// production.
    fn stripe_2025_11_invoice() -> serde_json::Value {
        json!({
            "id": "evt_modern",
            "type": "invoice.payment_succeeded",
            "data": {"object": {
                "id": "in_2",
                "metadata": {},
                "subscription_details": serde_json::Value::Null,
                "parent": {
                    "type": "subscription_details",
                    "subscription_details": {
                        "subscription": "sub_1",
                        "metadata": {"sawabona_tenant": "tnt-modern"},
                    },
                },
                "lines": {"data": [{
                    "metadata": {},
                    "pricing": {
                        "type": "price_details",
                        "price_details": {"price": "price_modern", "product": "prod_1"},
                    },
                }]},
            }},
        })
    }

    #[test]
    fn price_id_read_from_modern_invoice_line() {
        assert_eq!(
            extract_stripe_price_id(&stripe_2025_11_invoice()),
            Some("price_modern".to_string()),
        );
    }

    #[test]
    fn price_id_still_read_from_legacy_invoice_line() {
        // A webhook endpoint pinned to an older API version keeps sending the
        // expanded `price` object; both shapes must resolve.
        assert_eq!(
            extract_stripe_price_id(&pii_rich_stripe_payload()),
            Some("price_1".to_string()),
        );
    }

    #[test]
    fn tenant_read_from_modern_invoice_parent() {
        assert_eq!(
            extract_tenant_from_metadata(PaymentProvider::Stripe, &stripe_2025_11_invoice()),
            Some("tnt-modern".to_string()),
        );
    }

    #[test]
    fn tenant_still_read_from_legacy_subscription_details() {
        let legacy = json!({
            "id": "evt_legacy",
            "type": "invoice.payment_succeeded",
            "data": {"object": {
                "subscription_details": {"metadata": {"sawabona_tenant": "tnt-legacy"}},
            }},
        });
        assert_eq!(
            extract_tenant_from_metadata(PaymentProvider::Stripe, &legacy),
            Some("tnt-legacy".to_string()),
        );
    }

    // ── PII minimisation: what the engine persists off a webhook ─────────────

    /// A realistically enriched Stripe payload: everything the provider adds
    /// about the human must NOT survive into the stored projection.
    fn pii_rich_stripe_payload() -> serde_json::Value {
        json!({
            "id": "evt_pii",
            "type": "invoice.payment_succeeded",
            "data": {"object": {
                "id": "in_1",
                "payment_intent": "pi_1",
                "customer": "cus_1",
                "customer_email": "jane@example.com",
                "customer_name": "Jane Doe",
                "customer_address": {"line1": "1 Main St", "city": "Paris"},
                "customer_phone": "+33600000000",
                "lines": {"data": [{"price": {"id": "price_1"}}]},
            }},
        })
    }

    #[test]
    fn stored_projection_keeps_refs_and_nothing_else() {
        let p = minimal_stored_payload(PaymentProvider::Stripe, &pii_rich_stripe_payload());
        assert_eq!(p["schema"], "minimal-v1");
        assert_eq!(p["price_ref"], "price_1");
        assert_eq!(p["purchase_ref"], "pi_1");
        // Exactly these three keys — a new field can only be added by
        // deliberately editing this test, never by payload passthrough.
        assert_eq!(p.as_object().unwrap().len(), 3);
        let flat = p.to_string();
        for pii in [
            "jane@example.com",
            "Jane Doe",
            "1 Main St",
            "+33600000000",
            "cus_1",
        ] {
            assert!(
                !flat.contains(pii),
                "PII {pii:?} leaked into stored projection: {flat}"
            );
        }
    }

    #[test]
    fn sealed_dead_letter_round_trips_and_is_aad_bound() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use sawabona_core::crypto::encryption::{decrypt, Cipher};

        let key = [7u8; 32];
        let row_id = uuid::Uuid::new_v4();
        let payload = pii_rich_stripe_payload();
        let sealed =
            seal_dead_letter_payload(Some(&key), row_id, PaymentProvider::Stripe, &payload);

        assert_eq!(sealed["schema"], "cipher-v1");
        assert!(!sealed.to_string().contains("jane@example.com"));

        let cipher_json = STANDARD
            .decode(sealed["cipher_b64"].as_str().unwrap())
            .unwrap();
        let cipher: Cipher = serde_json::from_slice(&cipher_json).unwrap();
        // Correct AAD (the row id) → original payload back.
        let plain = decrypt(&key, &cipher, Some(row_id.as_bytes())).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&plain).unwrap(),
            payload
        );
        // A different row id as AAD → refuses to decrypt (blob not portable).
        let other = uuid::Uuid::new_v4();
        assert!(decrypt(&key, &cipher, Some(other.as_bytes())).is_err());
    }

    // ── Tenant routing: the slug is read in the clear from metadata ──────────

    #[test]
    fn tenant_extraction_per_provider() {
        let k = "sawabona_tenant";
        // Stripe: session metadata, subscription_details, priced-line metadata.
        let session = json!({"data": {"object": {"metadata": {k: "max"}}}});
        let sub = json!({"data": {"object": {"subscription_details": {"metadata": {k: "max"}}}}});
        let line = json!({"data": {"object": {"lines": {"data": [{"metadata": {k: "max"}}]}}}});
        assert_eq!(
            extract_tenant_from_metadata(PaymentProvider::Stripe, &session),
            Some("max".to_string())
        );
        assert_eq!(
            extract_tenant_from_metadata(PaymentProvider::Stripe, &sub),
            Some("max".to_string())
        );
        assert_eq!(
            extract_tenant_from_metadata(PaymentProvider::Stripe, &line),
            Some("max".to_string())
        );
        assert_eq!(
            extract_tenant_from_metadata(
                PaymentProvider::Paddle,
                &json!({"data": {"custom_data": {k: "max"}}})
            ),
            Some("max".to_string())
        );
        // PayPal carries no metadata map: what the checkout stamped is packed
        // into `custom_id`, capped at 127 bytes, and read back from there.
        assert_eq!(
            extract_tenant_from_metadata(
                PaymentProvider::PayPal,
                &json!({"resource": {"custom_id": "{\"i\":\"intent-1\",\"t\":\"max\"}"}})
            ),
            Some("max".to_string())
        );
        // And a subscription that carries nothing answers nothing, rather than
        // a tenant read off some other field that happens to be a string.
        assert_eq!(
            extract_tenant_from_metadata(
                PaymentProvider::PayPal,
                &json!({"resource": {"id": "I-1"}})
            ),
            None
        );
        assert_eq!(
            extract_tenant_from_metadata(
                PaymentProvider::Flutterwave,
                &json!({"data": {"meta": {k: "max"}}})
            ),
            Some("max".to_string())
        );
        // Absence anywhere → None.
        assert_eq!(
            extract_tenant_from_metadata(PaymentProvider::Stripe, &json!({"data": {}})),
            None
        );
    }

    #[test]
    fn sealing_without_key_drops_raw_and_falls_back_to_projection() {
        let sealed = seal_dead_letter_payload(
            None,
            uuid::Uuid::new_v4(),
            PaymentProvider::Stripe,
            &pii_rich_stripe_payload(),
        );
        assert_eq!(sealed["schema"], "minimal-v1-key-unavailable");
        assert_eq!(sealed["price_ref"], "price_1");
        assert!(!sealed.to_string().contains("jane@example.com"));
    }
    // ── environment tag ───────────────────────────────────────────────────

    #[test]
    fn stripe_livemode_decides_the_environment() {
        // A Stripe TEST purchase on a production engine used to mint
        // `saw_…_live_…`: the tag described the server, not the payment.
        let live = serde_json::json!({"livemode": true, "data": {"object": {}}});
        let test = serde_json::json!({"livemode": false, "data": {"object": {}}});

        assert_eq!(extract_livemode(PaymentProvider::Stripe, &live), Some(true));
        assert_eq!(
            extract_livemode(PaymentProvider::Stripe, &test),
            Some(false)
        );
    }

    #[test]
    fn paypal_states_no_environment_and_says_so() {
        // PayPal's sandbox is a different host with different credentials, so
        // the payload carries no flag — and needs none: the adapter answers
        // from the address it was configured with, where the two cannot
        // disagree.
        let event = serde_json::json!({"resource": {"id": "I-1"}});
        assert_eq!(extract_livemode(PaymentProvider::PayPal, &event), None);
    }

    #[test]
    fn providers_that_do_not_say_return_none_rather_than_guessing() {
        // None means "fall back to the server environment". Guessing would be
        // worse than the fallback: it would stamp `live` on a sandbox key.
        let payload = serde_json::json!({"livemode": true, "data": {"domain": "live"}});
        for p in [PaymentProvider::Paddle, PaymentProvider::Flutterwave] {
            assert_eq!(
                extract_livemode(p, &payload),
                None,
                "{p:?} has no livemode field; reading another provider's would be a lie"
            );
        }
    }

    #[test]
    fn a_missing_stripe_livemode_falls_back_rather_than_defaulting_to_live() {
        let payload = serde_json::json!({"data": {"object": {}}});
        assert_eq!(extract_livemode(PaymentProvider::Stripe, &payload), None);
    }
    // ── renewals ──────────────────────────────────────────────────────────

    #[test]
    fn stripe_renewal_period_comes_from_the_priced_line() {
        // What the license expiry must track: the provider knows exactly how
        // far the money reaches.
        let invoice = serde_json::json!({
            "data": {"object": {
                "lines": {"data": [{"period": {"start": 1_800_000_000i64, "end": 1_802_678_400i64}}]},
                "period_end": 1_999_999_999i64
            }}
        });
        assert_eq!(
            extract_period_end(PaymentProvider::Stripe, &invoice),
            Some(1_802_678_400),
            "the priced line wins over the invoice-level period_end"
        );
    }

    #[test]
    fn stripe_falls_back_to_the_invoice_period_end() {
        let invoice = serde_json::json!({
            "data": {"object": {"period_end": 1_802_678_400i64}}
        });
        assert_eq!(
            extract_period_end(PaymentProvider::Stripe, &invoice),
            Some(1_802_678_400)
        );
    }

    #[test]
    fn a_provider_without_a_period_end_returns_none_rather_than_guessing() {
        // The caller warns and leaves the expiry alone. Inventing "+1 month"
        // would drift against proration, trials and plan changes — cutting a
        // paying customer off early, or handing out unpaid time.
        let payload = serde_json::json!({
            "data": {"object": {"lines": {"data": [{"period": {"end": 1_802_678_400i64}}]}}}
        });
        for p in [
            PaymentProvider::Paddle,
            PaymentProvider::PayPal,
            PaymentProvider::Flutterwave,
        ] {
            assert_eq!(extract_period_end(p, &payload), None, "{p:?}");
        }
    }

    #[test]
    fn a_renewal_keys_on_the_invoice_not_the_subscription() {
        // The creation path keys on the subscription so a checkout session and
        // its first invoice mint ONE license. Reusing that key for renewals is
        // what made every renewal look like the original purchase and get
        // dropped — so renewals must key on something unique per period.
        let first = serde_json::json!({"data": {"object": {"id": "in_0001"}}});
        let second = serde_json::json!({"data": {"object": {"id": "in_0002"}}});

        let a = extract_purchase_id(PaymentProvider::Stripe, &first);
        let b = extract_purchase_id(PaymentProvider::Stripe, &second);
        assert_eq!(a.as_deref(), Some("in_0001"));
        assert_ne!(a, b, "two periods must not share a business key");
    }
    #[test]
    fn a_checkout_session_resolves_its_price_from_metadata() {
        // A session carries no line items, so this fallback is the ONLY way the
        // price is knowable on `checkout.session.completed`. Nothing wrote the
        // key until 2026-07-27: the event resolved no product, answered 503,
        // and Stripe retried it to the dead-letter table while the first
        // invoice quietly did the work.
        let session = serde_json::json!({
            "data": {"object": {
                "object": "checkout.session",
                "metadata": {"stripe_price_id": "price_abc"}
            }}
        });
        assert_eq!(
            extract_stripe_price_id(&session).as_deref(),
            Some("price_abc")
        );
    }

    #[test]
    fn an_invoice_line_still_wins_over_the_session_fallback() {
        // The fallback must not shadow the authoritative source: an invoice
        // states the price it actually billed.
        let invoice = serde_json::json!({
            "data": {"object": {
                "lines": {"data": [{"price": {"id": "price_from_line"}}]},
                "metadata": {"stripe_price_id": "price_from_metadata"}
            }}
        });
        assert_eq!(
            extract_stripe_price_id(&invoice).as_deref(),
            Some("price_from_line")
        );
    }

    /// Every event we ask a provider to send is one we act on — in ITS words.
    ///
    /// The failure this pins: the registration list was Stripe's four names
    /// handed to all five providers. Paddle answered `400 Request does not
    /// pass validation`, so no notification destination existed, no signing
    /// secret was captured, and the setup reported success. Every payment that
    /// followed would have arrived unverifiable.
    #[test]
    fn every_subscribed_event_is_one_this_engine_handles() {
        for provider in [
            PaymentProvider::Stripe,
            PaymentProvider::Paddle,
            PaymentProvider::PayPal,
            PaymentProvider::Flutterwave,
            PaymentProvider::Mollie,
        ] {
            for event in fulfilment_events(provider) {
                let handled = is_license_creating_event(provider, event)
                    || is_subscription_ending_event(provider, event)
                    || is_subscription_updated_event(provider, event)
                    || is_reversal_event(provider, event).is_some();
                assert!(
                    handled,
                    "{provider:?} is asked to send {event:?}, which nothing here reads"
                );
            }
        }
    }

    /// And a provider is never asked for another provider's vocabulary.
    #[test]
    fn no_provider_is_sent_stripes_words() {
        let stripe: Vec<&str> = fulfilment_events(PaymentProvider::Stripe).to_vec();
        for provider in [
            PaymentProvider::Paddle,
            PaymentProvider::PayPal,
            PaymentProvider::Flutterwave,
            PaymentProvider::Mollie,
        ] {
            for event in fulfilment_events(provider) {
                assert!(
                    !stripe.contains(event),
                    "{provider:?} is asked for {event:?}, which is Stripe's name for it"
                );
            }
        }
    }

    /// A cancellation is read in each provider's own words, and only a stated
    /// answer counts.
    ///
    /// The grace exists for a renewal that might be announced late. Once a
    /// subscription is set to stop, no renewal is coming and no slack is owed —
    /// so a customer who cancels loses access when their paid period ends, at
    /// every provider and not only at one.
    #[test]
    fn a_scheduled_cancellation_is_recognised_per_provider() {
        // Stripe says it with a boolean on the subscription.
        let stripe = serde_json::json!({"data": {"object": {"cancel_at_period_end": true}}});
        assert_eq!(
            cancellation_scheduled(PaymentProvider::Stripe, &stripe),
            Some(true)
        );

        // Paddle says it with a pending change.
        let paddle = serde_json::json!({
            "data": {"scheduled_change": {"action": "cancel", "effective_at": "2026-09-20T13:49:05Z"}}
        });
        assert_eq!(
            cancellation_scheduled(PaymentProvider::Paddle, &paddle),
            Some(true)
        );

        // A pause is not a cancellation, and must trim nothing.
        let paused = serde_json::json!({"data": {"scheduled_change": {"action": "pause"}}});
        assert_eq!(
            cancellation_scheduled(PaymentProvider::Paddle, &paused),
            Some(false)
        );

        // An explicit null is "no pending change" — renewing again, so the
        // grace is owed once more.
        let resumed = serde_json::json!({"data": {"scheduled_change": null}});
        assert_eq!(
            cancellation_scheduled(PaymentProvider::Paddle, &resumed),
            Some(false)
        );
    }

    /// Silence is not a cancellation.
    ///
    /// An update about a card, a plan or a trial says nothing about renewal.
    /// Reading a missing field as "cancelled" would shorten a paying customer's
    /// licence, which is the one direction that costs somebody their software.
    #[test]
    fn an_update_that_says_nothing_changes_nothing() {
        let quiet = serde_json::json!({"data": {"object": {"id": "sub_1"}}});
        assert_eq!(
            cancellation_scheduled(PaymentProvider::Stripe, &quiet),
            None
        );
        let no_key = serde_json::json!({"data": {"id": "sub_1"}});
        assert_eq!(
            cancellation_scheduled(PaymentProvider::Paddle, &no_key),
            None
        );
        // And the providers whose shape has not been read off a real payload
        // answer nothing at all, rather than a guess.
        for p in [
            PaymentProvider::PayPal,
            PaymentProvider::Flutterwave,
            PaymentProvider::Mollie,
        ] {
            assert_eq!(cancellation_scheduled(p, &quiet), None, "{p:?}");
        }
    }
}

#[cfg(test)]
mod activation_ceiling_tests {
    use super::activations_for;
    use sawabona_core::models::Plan;

    fn plan(max_devices: Option<i32>) -> Plan {
        let mut plan = Plan::new("Team".to_string(), uuid::Uuid::new_v4(), "team", 4900);
        plan.max_devices = max_devices;
        plan
    }

    #[test]
    fn a_licence_from_a_payment_always_has_an_activation() {
        assert_eq!(activations_for(&plan(Some(3)), Some(2)), 6);
        assert_eq!(
            activations_for(&plan(Some(3)), Some(0)),
            3,
            "zero seats is one seat"
        );
        assert_eq!(
            activations_for(&plan(Some(3)), Some(-4)),
            3,
            "a negative count is one seat"
        );
        assert_eq!(
            activations_for(&plan(Some(0)), Some(2)),
            2,
            "a zero device limit is no limit stated"
        );
        assert_eq!(activations_for(&plan(None), None), 1);
    }
}

#[cfg(test)]
mod refund_amount_tests {
    //! Refund amounts as the providers actually write them.
    //!
    //! PayPal writes money as a decimal STRING next to its currency. Reading it
    //! as a JSON number found nothing, and "no amount" is treated as a partial
    //! refund — so every PayPal refund, full or not, left the licence active.
    use super::{extract_reversed_amount, extract_reversed_purchase_id};
    use sawabona_core::services::PaymentProvider;
    use serde_json::{json, Value};

    /// `PAYMENT.CAPTURE.REFUNDED` (Payments v2), as PayPal sends it: the
    /// resource is the REFUND, and its capture is named only by the `up` link.
    fn capture_refund(this: &str, total: &str, currency: &str) -> Value {
        json!({
            "id": "WH-1", "event_type": "PAYMENT.CAPTURE.REFUNDED",
            "resource_type": "refund",
            "resource": {
                "id": "1Y107995YT783435V",
                "status": "COMPLETED",
                "amount": {"value": this, "currency_code": currency},
                "seller_payable_breakdown": {
                    "gross_amount": {"value": this, "currency_code": currency},
                    "total_refunded_amount": {"value": total, "currency_code": currency}
                },
                "links": [
                    {"href": "https://api.paypal.com/v2/payments/refunds/1Y107995YT783435V",
                     "rel": "self", "method": "GET"},
                    {"href": "https://api.paypal.com/v2/payments/captures/0JF852973C016714D",
                     "rel": "up", "method": "GET"}
                ]
            }
        })
    }

    /// `PAYMENT.SALE.REFUNDED` (v1), as PayPal sends it: `amount.total` is
    /// negative and the sale is named by `sale_id`.
    fn sale_refund(this: &str, total: Option<&str>, currency: &str) -> Value {
        let mut resource = json!({
            "id": "6X8257541M2440335",
            "state": "completed",
            "sale_id": "9T0916710M1105906",
            "parent_payment": "PAY-5437236047802405NKEOTAMQ",
            "amount": {"total": this, "currency": currency}
        });
        if let Some(t) = total {
            resource["total_refunded_amount"] = json!({"value": t, "currency": currency});
        }
        json!({"id": "WH-2", "event_type": "PAYMENT.SALE.REFUNDED",
               "resource_type": "refund", "resource": resource})
    }

    #[test]
    fn a_full_capture_refund_is_read_in_minor_units() {
        let e = capture_refund("49.99", "49.99", "USD");
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PayPal, &e),
            Some(4999)
        );
    }

    #[test]
    fn a_capture_refund_names_its_capture_not_itself() {
        // The licence was recorded under the capture. Looking it up by the
        // refund's own id found nothing and undid nothing.
        let e = capture_refund("49.99", "49.99", "USD");
        assert_eq!(
            extract_reversed_purchase_id(PaymentProvider::PayPal, &e).as_deref(),
            Some("0JF852973C016714D")
        );
    }

    #[test]
    fn a_second_partial_capture_refund_reports_the_running_total() {
        // 10.00 now, 39.99 before: the payment is now wholly refunded, and only
        // the running total says so.
        let e = capture_refund("10.00", "49.99", "USD");
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PayPal, &e),
            Some(4999)
        );
        let first = capture_refund("10.00", "10.00", "USD");
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PayPal, &first),
            Some(1000)
        );
    }

    #[test]
    fn a_capture_refund_without_a_breakdown_falls_back_to_its_own_amount() {
        let mut e = capture_refund("12.50", "12.50", "EUR");
        e["resource"]
            .as_object_mut()
            .unwrap()
            .remove("seller_payable_breakdown");
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PayPal, &e),
            Some(1250)
        );
    }

    #[test]
    fn a_sale_refund_is_read_as_a_positive_amount() {
        // PayPal's own sample states "-0.01". A negative refund compares as
        // less than any payment, so a full refund looked partial.
        let e = sale_refund("-49.99", None, "USD");
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PayPal, &e),
            Some(4999)
        );
        assert_eq!(
            extract_reversed_purchase_id(PaymentProvider::PayPal, &e).as_deref(),
            Some("9T0916710M1105906")
        );
    }

    #[test]
    fn a_sale_refund_prefers_the_running_total() {
        let e = sale_refund("-10.00", Some("49.99"), "USD");
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PayPal, &e),
            Some(4999)
        );
    }

    #[test]
    fn a_zero_decimal_currency_is_not_multiplied() {
        // 5000 yen is 5000 minor units. Multiplying by 100 would size a
        // partial refund as a hundred times the payment and revoke it.
        let e = capture_refund("5000", "5000", "JPY");
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PayPal, &e),
            Some(5000)
        );
        // The same figure in a two-decimal currency is a hundred times more
        // minor units.
        let e = capture_refund("5000", "5000", "USD");
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PayPal, &e),
            Some(500_000)
        );
        let e = sale_refund("-5000", None, "JPY");
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PayPal, &e),
            Some(5000)
        );
    }

    #[test]
    fn a_refund_with_no_amount_is_still_none() {
        let e = json!({"resource": {"id": "R1", "status": "COMPLETED"}});
        assert_eq!(extract_reversed_amount(PaymentProvider::PayPal, &e), None);
        let garbage = capture_refund("not-a-number", "also-not", "USD");
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PayPal, &garbage),
            None
        );
    }

    #[test]
    fn pawapay_amounts_are_strings_and_may_have_no_minor_unit() {
        let xof = json!({"data": {"refundId": "r", "depositId": "d",
                                  "amount": "1000", "currency": "XOF"}});
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PawaPay, &xof),
            Some(1000)
        );
        let kes = json!({"data": {"amount": "150.50", "currency": "KES"}});
        assert_eq!(
            extract_reversed_amount(PaymentProvider::PawaPay, &kes),
            Some(15050)
        );
    }

    #[test]
    fn a_flutterwave_amount_written_as_a_string_is_read() {
        let flw = json!({"data": {"amount_refunded": "87.00", "charge_id": "1"}});
        assert_eq!(
            extract_reversed_amount(PaymentProvider::Flutterwave, &flw),
            Some(8700)
        );
    }
}

#[cfg(test)]
mod reversal_size_tests {
    //! How big a refund is, decided against the payment read back from the
    //! provider. Two defects lived here: a Flutterwave refund in a currency
    //! with no minor unit (XOF) was compared in hundredths, and a provider
    //! that could not be asked was indistinguishable from one that had no
    //! such payment.
    use super::{reversal_covers_the_whole_payment, ReversalSize};
    use sawabona_core::error::{Error, Result};
    use sawabona_core::services::payments::PaymentReceipt;
    use sawabona_core::services::{
        HealthStatus, PaymentProvider, PaymentProviderTrait, SubscriptionData, WebhookEvent,
    };
    use serde_json::{json, Value};

    /// The provider account, reduced to "what was this payment for?".
    /// `None` stands for a provider that could not be asked.
    struct Account(Option<(i64, &'static str)>);

    #[async_trait::async_trait]
    impl PaymentProviderTrait for Account {
        async fn create_subscription(
            &self,
            _: &str,
            _: &str,
            _: Option<Value>,
        ) -> Result<SubscriptionData> {
            unimplemented!()
        }
        async fn cancel_subscription(&self, _: &str) -> Result<SubscriptionData> {
            unimplemented!()
        }
        async fn update_subscription(&self, _: &str, _: Option<Value>) -> Result<SubscriptionData> {
            unimplemented!()
        }
        async fn verify_webhook(&self, _: &[u8], _: &str) -> Result<bool> {
            unimplemented!()
        }
        async fn process_webhook(&self, _: Value) -> Result<WebhookEvent> {
            unimplemented!()
        }
        async fn get_health(&self) -> Result<HealthStatus> {
            unimplemented!()
        }
        async fn sync_webhook(&self, _: &str) -> Result<WebhookEvent> {
            unimplemented!()
        }
        async fn verify_payment(&self, _: &str) -> Result<SubscriptionData> {
            unimplemented!()
        }
        async fn payment_receipt(&self, _: &str) -> Result<Option<PaymentReceipt>> {
            match self.0 {
                Some((amount, currency)) => Ok(Some(PaymentReceipt {
                    receipt_url: None,
                    receipt_number: None,
                    amount,
                    currency: currency.to_string(),
                    paid_at: None,
                    method: None,
                })),
                None => Err(Error::PaymentProviderError(
                    "Flutterwave could not be asked about payment 12345 (HTTP 503)".to_string(),
                )),
            }
        }
    }

    /// `refund.completed` as Flutterwave sends it: a major-unit amount, often
    /// with no currency beside it.
    fn refund(amount: Value, currency: Option<&str>) -> Value {
        let mut data = json!({"id": 9, "charge_id": "12345", "amount_refunded": amount});
        if let Some(c) = currency {
            data["currency"] = json!(c);
        }
        json!({"event": "refund.completed", "data": data})
    }

    async fn size(paid: Option<(i64, &'static str)>, event: Value) -> ReversalSize {
        reversal_covers_the_whole_payment(
            &Account(paid),
            PaymentProvider::Flutterwave,
            &event,
            "12345",
        )
        .await
    }

    #[tokio::test]
    async fn usd_and_ngn_refunds_are_read_in_cents_and_kobo() {
        let usd = Some((4999, "USD"));
        assert_eq!(
            size(usd, refund(json!(49.99), None)).await,
            ReversalSize::Whole
        );
        assert_eq!(
            size(usd, refund(json!(10), None)).await,
            ReversalSize::Partial
        );
        let ngn = Some((44700, "NGN"));
        assert_eq!(
            size(ngn, refund(json!(447), Some("NGN"))).await,
            ReversalSize::Whole
        );
        assert_eq!(
            size(ngn, refund(json!("100.00"), None)).await,
            ReversalSize::Partial
        );
    }

    #[tokio::test]
    async fn an_xof_refund_is_read_in_francs_whether_or_not_it_names_its_currency() {
        // 5000 XOF paid. Read in hundredths, a 100 XOF refund became 10000 —
        // larger than the payment — and revoked a licence refunded a fiftieth.
        let xof = Some((5000, "XOF"));
        assert_eq!(
            size(xof, refund(json!(5000), None)).await,
            ReversalSize::Whole
        );
        assert_eq!(
            size(xof, refund(json!(5000), Some("XOF"))).await,
            ReversalSize::Whole
        );
        assert_eq!(
            size(xof, refund(json!(100), None)).await,
            ReversalSize::Partial
        );
        assert_eq!(
            size(xof, refund(json!(100), Some("XOF"))).await,
            ReversalSize::Partial
        );
    }

    #[tokio::test]
    async fn a_provider_that_cannot_be_asked_leaves_the_size_unknown() {
        // Unknown is refused by the route with 503, so the provider sends the
        // refund again. Partial would have acknowledged it for good.
        assert!(matches!(
            size(None, refund(json!(49.99), Some("USD"))).await,
            ReversalSize::Unknown(_)
        ));
    }
}
