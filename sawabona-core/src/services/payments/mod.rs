//! Payment Provider System
//!
//! Provides a trait-based abstraction for multiple payment providers with unified webhook handling,
//! subscription management, and health checks. Supports dynamic provider registration via plugin
//! architecture.
//!
//! **Note:** Concrete provider implementations are provided by separate `sawabona-payment-*` crates.
//! See starter templates for examples.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::Result;

pub mod factory;
pub mod hosted;
pub mod http;
pub mod registry;
pub mod resolver;

pub use factory::{AccountPolicy, PaymentProviderFactory, ProviderFactory, ResolvedProvider};
pub use registry::{get_provider_registry, get_provider_registry_mut, initialize_payments};
pub use resolver::{HybridPaymentsConfig, HybridPaymentsResolver};

/// Supported payment providers
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PaymentProvider {
    Stripe,
    Flutterwave,
    /// PayPal: a hosted approval flow, and a buyer who is already signed in
    /// somewhere they trust. Replaces PayPal, whose African coverage
    /// Flutterwave and pawaPay already carry between them.
    PayPal,
    Paddle,
    Mollie,
    /// Mobile money across 20 African markets, through one API.
    ///
    /// The first provider here with **no price objects and no
    /// subscriptions**: it is told an amount and a currency, and a wallet
    /// cannot be charged again without its owner approving on their phone. So
    /// everything sold through it is a period paid once up front — see
    /// `CheckoutParams::one_off`, which was written for exactly this case
    /// before anything could reach it.
    PawaPay,
}

impl PaymentProvider {
    /// Every provider the engine knows, in the order a lookup should try them.
    ///
    /// Callers that walk "all providers" read this instead of writing their own
    /// list. Two such lists existed in the factory alone, and a provider added
    /// to one and not the other is invisible until someone enables it.
    /// Registration still requires the cargo feature AND the runtime
    /// allow-list — being named here only means the engine can spell it.
    pub const ALL: &'static [PaymentProvider] = &[
        PaymentProvider::Stripe,
        PaymentProvider::Flutterwave,
        PaymentProvider::PayPal,
        PaymentProvider::Paddle,
        PaymentProvider::Mollie,
        PaymentProvider::PawaPay,
    ];

    /// This provider's name, as it is stored and as it travels over the API.
    ///
    /// The one spelling. [`std::fmt::Display`] renders it, `FromStr` parses it,
    /// and `provider_price_mappings.provider` holds it — a provider written one
    /// way here and another way in storage is a mapping no checkout can find.
    pub const fn slug(&self) -> &'static str {
        match self {
            PaymentProvider::Stripe => "stripe",
            PaymentProvider::Flutterwave => "flutterwave",
            PaymentProvider::PayPal => "paypal",
            PaymentProvider::Paddle => "paddle",
            PaymentProvider::Mollie => "mollie",
            PaymentProvider::PawaPay => "pawapay",
        }
    }

    /// Whether this provider must be TOLD where to call back.
    ///
    /// Most learn their webhook address from their own dashboard, so the
    /// engine never states one. Mollie is told it on every single payment —
    /// which means a Mollie configuration without one takes money and reports
    /// nothing, and the operator has no way to know until the first sale.
    ///
    /// A STATIC property of the provider, not of a configured instance: the
    /// admin console has to render the field BEFORE the provider is
    /// configured, and `capabilities()` needs a working instance to answer.
    ///
    /// Lives here rather than in the console, because a console that decides
    /// this from the provider's name is a rule that goes stale on the sixth
    /// provider.
    pub fn needs_notification_url(self) -> bool {
        matches!(self, PaymentProvider::Mollie)
    }

    /// Whether this provider's configuration table holds a signing secret.
    ///
    /// Two providers here do not, for opposite reasons: Mollie signs nothing
    /// and is verified by reading the payment back, while pawaPay signs with
    /// its OWN key and publishes the public half — so neither has a shared
    /// secret, and neither table has the column.
    ///
    /// A STATIC property, and asked rather than inferred from the name. Two
    /// queries used to test `provider == Mollie` to decide whether they could
    /// name that column; the second provider without one made both fail with
    /// `column "webhook_secret" does not exist`, which reads as a broken
    /// database rather than a provider that never had a secret.
    pub fn stores_webhook_secret(self) -> bool {
        !matches!(self, PaymentProvider::Mollie | PaymentProvider::PawaPay)
    }

    /// How the engine knows this provider's callbacks will reach it and can be
    /// verified — the condition for collecting money through it.
    ///
    /// Separate from [`Self::needs_notification_url`] and
    /// [`Self::stores_webhook_secret`]: those say which column a table has.
    /// Readiness was derived from them, and pawaPay — no secret, no per-payment
    /// callback — then counted as ready with an API token alone, although its
    /// callback address and its signed-callback switch live in its dashboard
    /// and nothing had checked either.
    pub fn callback_readiness(self) -> CallbackReadiness {
        match self {
            PaymentProvider::Mollie => CallbackReadiness::ToldPerPayment,
            PaymentProvider::PawaPay => CallbackReadiness::OperatorConfirmed,
            _ => CallbackReadiness::StoredSigningSecret,
        }
    }
}

/// See [`PaymentProvider::callback_readiness`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallbackReadiness {
    /// The provider signs with a secret it reveals when an endpoint on our
    /// intake is created: a stored secret is the proof.
    StoredSigningSecret,
    /// The provider is told its callback on every payment: the configured
    /// notification URL must be the intake, and a proven key reads the payment
    /// back.
    ToldPerPayment,
    /// The callback URL and signed callbacks are set by hand in the provider's
    /// dashboard, and no API reads them back: an operator confirms both, and
    /// the confirmation is stored with the URL it confirmed.
    OperatorConfirmed,
}

impl std::fmt::Display for PaymentProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.slug())
    }
}

impl std::str::FromStr for PaymentProvider {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.to_lowercase().as_str() {
            "stripe" => Ok(PaymentProvider::Stripe),
            "flutterwave" => Ok(PaymentProvider::Flutterwave),
            "paypal" => Ok(PaymentProvider::PayPal),
            "paddle" => Ok(PaymentProvider::Paddle),
            "mollie" => Ok(PaymentProvider::Mollie),
            "pawapay" => Ok(PaymentProvider::PawaPay),
            _ => Err(format!("Unknown payment provider: {}", s)),
        }
    }
}

/// Subscription status across all providers
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionStatus {
    Active,
    Trialing,
    PastDue,
    Canceled,
    Unpaid,
    Incomplete,
    /// The CUSTOMER paused it, at a provider that offers a pause.
    Paused,
    /// The PROVIDER stopped it after payments failed, and charges nothing
    /// while it stays so.
    ///
    /// Not [`Self::Paused`]: a pause is something the customer chose and can
    /// undo at no cost, while a suspension carries a debt. It comes back only
    /// through [`PaymentProviderTrait::reactivate_suspended_subscription`],
    /// which the customer asks for after being shown what it will charge —
    /// never on our own initiative. See that method.
    Suspended,
}

/// Provider configuration
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProviderConfig {
    pub enabled: bool,
    pub api_key: String,
    pub webhook_secret: Option<String>,
    pub test_mode: bool,
    pub merchant_account: Option<String>,
    pub base_url: Option<String>,
    /// Publicly-configured webhook destination URL. Needed by providers that
    /// are told where to call back per payment, and by any whose signature is
    /// computed over the URL plus the body; `None` for providers that sign the
    /// body alone and learn their callback address from their own dashboard.
    pub notification_url: Option<String>,
}

/// Normalized subscription data across providers
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubscriptionData {
    pub provider_subscription_id: String,
    pub customer_id: String,
    pub status: SubscriptionStatus,
    pub current_period_start: DateTime<Utc>,
    pub current_period_end: DateTime<Utc>,
    pub cancel_at_period_end: bool,
    pub metadata: serde_json::Value,
}

/// Normalized webhook event
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebhookEvent {
    pub event_id: String,
    pub event_type: String,
    pub provider: PaymentProvider,
    pub subscription_id: Option<String>,
    pub customer_id: Option<String>,
    pub timestamp: DateTime<Utc>,
    pub data: serde_json::Value,
}

/// Provider health check result
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthStatus {
    pub provider: PaymentProvider,
    pub healthy: bool,
    pub message: String,
    pub checked_at: DateTime<Utc>,
}

/// Parameters to open a hosted checkout session at a provider.
///
/// This is the first-payment flow — the provider-hosted page where a NEW
/// customer enters their payment details. Distinct from `create_subscription`,
/// which subscribes an already-known customer. Provider-agnostic: the concrete
/// provider maps these onto its own checkout API.
#[derive(Debug, Clone)]
pub struct CheckoutParams {
    /// The provider price/plan identifier the customer is buying.
    pub price_id: String,
    /// Where the provider returns the browser after success / cancel. The
    /// caller (a gateway) is responsible for validating these against its own
    /// origin before passing them in.
    pub success_url: String,
    pub cancel_url: String,
    /// Metadata echoed back on the provider's webhook — the engine reads the
    /// tenant/product/plan from here to attribute the resulting license. It is
    /// stamped on BOTH the session and the subscription so it also survives
    /// onto the recurring invoices that renew the subscription.
    pub metadata: std::collections::BTreeMap<String, String>,
    /// The seller's own page that HOSTS the payment, for a provider that has
    /// none of its own.
    ///
    /// **This is not where the buyer is sent afterwards.** `success_url` is
    /// that. This names the page the payment form is drawn on, which Paddle
    /// requires a seller to serve and to have had approved — it refuses both a
    /// domain it does not know and a subdomain of its own.
    ///
    /// It comes from the GATEWAY, which is the only party that knows which
    /// product is being bought and therefore whose domain the buyer should
    /// stay on. Left unset, the payment falls back to the one page configured
    /// account-wide at the provider, which is right for a seller with one
    /// product and wrong for every other buyer here: a customer of the second product would
    /// pay on a page belonging to whichever product happened to be configured.
    ///
    /// Ignored by every provider that hosts its own checkout.
    pub checkout_page_url: Option<String>,
    /// A ONE-OFF purchase rather than a subscription.
    ///
    /// **Why this exists.** Recurring billing needs a payment method the
    /// provider can charge again by itself, which in practice means a card that
    /// can be tokenised. Mobile money cannot be, so an entire market — the
    /// customers mobile money exists to serve — could not buy a subscription at
    /// all. Neither could a cardholder whose bank blocks or caps international
    /// e-commerce, which is the norm in several countries.
    ///
    /// A one-off purchase sidesteps both: the customer pays once and holds a
    /// licence for the period the price mapping declares. There is no
    /// subscription to renew, so nothing extends it and nothing cuts it off
    /// early — it simply expires, and they buy again.
    ///
    /// The price must be a ONE-TIME price at the provider; charging a recurring
    /// price in this mode is refused by the provider itself.
    pub one_off: bool,
    /// How many SEATS are being bought. Per-seat pricing was advertised and
    /// unpurchasable: the line quantity was hard-coded to 1, so a five-person
    /// team could only ever check out one seat, and the licence that followed
    /// permitted a flat number of machines regardless.
    ///
    /// Defaults to 1 via [`Default`], so a caller that does not sell seats is
    /// unaffected.
    pub seats: u32,
    /// What to charge, in minor units, for a provider that is TOLD an amount.
    ///
    /// **Providers do not agree on where a price lives.** Stripe owns it: you
    /// create a Price, it cannot be edited, and `price_id` is the whole answer.
    /// Others open a hosted payment with an amount and a currency and have no
    /// price object at all — which is why `price_id` alone could never reach
    /// them, and why the one route to a mobile-money wallet was unbuildable.
    ///
    /// `None` where the provider owns the figure. A provider that needs it and
    /// does not get it must refuse rather than invent one: charging an amount
    /// nobody chose is the worst failure available here.
    pub amount_minor: Option<i64>,
    /// ISO 4217, alongside [`Self::amount_minor`].
    pub currency: Option<String>,
}

/// A provider-agnostic hosted checkout session: an id and the URL to send the
/// customer's browser to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckoutSession {
    pub id: String,
    pub url: String,
}

/// The money behind one of a provider's invoices — the answer to
/// [`PaymentProviderTrait::payment_behind_invoice`].
///
/// Said in three ways on purpose, because the caller does three different
/// things with them: files the purchase under the payment, files it under the
/// object it has when there is no payment, or refuses the event when there are
/// several and none of them is "the" payment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InvoicePayment {
    /// The invoice took no money through the provider — a trial, a zero
    /// amount, an amount settled outside it — and the provider says so.
    /// There is nothing a refund or a dispute could name.
    NoMoney,
    /// Settled by one payment: the identity a reversal will carry.
    One(String),
    /// Settled by several payments, each refundable on its own. The caller
    /// decides what that means; this never picks one.
    Several(Vec<String>),
}

/// A provider's record of one payment, for a purchase with no invoice.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PaymentReceipt {
    /// A URL the buyer can open. The whole point: an amount in an email is a
    /// claim, and a document at the party that took the money is evidence.
    pub receipt_url: Option<String>,
    /// The provider's own receipt reference, where it issues one.
    pub receipt_number: Option<String>,
    /// Smallest currency unit, as the provider states it.
    pub amount: i64,
    pub currency: String,
    /// Unix seconds.
    pub paid_at: Option<i64>,
    /// How they paid — `"mpesa"`, `"card"`, `"banktransfer"`. On a receipt this
    /// is not decoration: it is the line a buyer scans to recognise which
    /// payment of theirs this was.
    pub method: Option<String>,
}

/// What a provider says one of its prices actually costs.
///
/// **The only honest source for a figure a page prints.** A price at a provider
/// cannot be edited, so the amount is fixed the moment it is created — and the
/// provider is the party that will charge it. Any second copy (an environment
/// variable, a hard-coded figure in HTML, a registry constant) can disagree
/// with it, and when it does the customer is quoted one number and charged
/// another. That has already happened in this ecosystem, by 25 %.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct PriceDescription {
    pub price_id: String,
    /// In the currency's smallest unit — cents for EUR. Integer on purpose:
    /// money in a float is a rounding error waiting for a large invoice.
    pub unit_amount: i64,
    /// ISO 4217, lowercased as most providers return it (`"eur"`).
    pub currency: String,
    /// `"month"` / `"year"` for a recurring price; `None` for a one-time one.
    ///
    /// This is the provider's own answer, and it is worth having next to the
    /// mapping's: a mapping that claims `one_off` over a recurring price is a
    /// checkout that fails, and comparing the two is how that is caught before
    /// a customer meets it.
    pub recurring_interval: Option<String>,
    /// True when the provider will not charge this price again by itself.
    pub one_time: bool,
}

/// The provider-metadata key under which the checkout carries the tenant
/// **identifier** the resulting license is attributed to. The engine sets it
/// when it opens the session and reads it back off the webhook — a closed
/// loop, both ends owned by the engine, so the value travels in the CLEAR: the
/// provider's own webhook signature already guarantees the metadata was not
/// tampered with, and only a caller holding the provider secret can create a
/// session at all.
///
/// This is the routing/scope identity — it lands on `License.tenant_id` and,
/// from there, in the signed entitlement's `tenant_id` claim. Gateways that
/// need id-parity between their own tenant row and the attested binding send
/// a UUID here, which is correct and must stay.
pub const TENANT_METADATA_KEY: &str = "sawabona_tenant";

/// The metadata key carrying the checkout intent's id to a provider and back.
///
/// It lives here rather than beside the checkout route because a PROVIDER has
/// to write it: PayPal caps its metadata field at 127 bytes, so its adapter
/// packs this key itself instead of receiving a map it cannot fit.
pub const INTENT_METADATA_KEY: &str = "sawabona_intent_id";

/// The provider-metadata key under which the checkout carries the tenant
/// **slug** — the human-readable label embedded in the minted license key.
///
/// Separate from [`TENANT_METADATA_KEY`] on purpose. One string cannot serve
/// both roles: the identity above wants a UUID, while the key segment a
/// customer reads off their license wants `acme-corp`. Collapsing them is what
/// produced keys like `saw_550e8400-…-446655440000_wid_live_…`, leaking a
/// tenant's primary key into a customer-facing string.
///
/// Optional: absent (or malformed) ⇒ the engine falls back to its configured
/// default tenant for the key segment only. Attribution never depends on it.
pub const TENANT_SLUG_METADATA_KEY: &str = "sawabona_tenant_slug";

/// The metadata key under which the engine hands a provider the customer a
/// recurring checkout is to be opened for.
///
/// Set by the checkout route from what [`PaymentProviderTrait::checkout_customer`]
/// answered, and read by the provider's `create_checkout_session`. Never
/// forwarded to the provider's own metadata.
pub const PROVIDER_CUSTOMER_METADATA_KEY: &str = "sawabona_provider_customer";

/// What to do with usage a subscription has consumed but not yet been billed
/// for, when it is cancelled at once.
///
/// **A choice the CALLER makes, because only the caller knows why.** A vendor
/// revoking a licence ends a relationship in which the customer consumed
/// something and owes it: invoicing it is collecting a debt. A full refund is
/// the opposite act — the customer has just been given their money back, and
/// charging them again in the same breath is a bill nobody can explain. One
/// fixed answer was wrong for one of the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PendingUsage {
    /// Invoice what was consumed, now.
    Invoice,
    /// Cancel without invoicing anything further.
    Waive,
}

/// Payment provider trait
/// What a payment provider can actually do, so nobody offers what it cannot.
///
/// **Why this is asked rather than assumed.** Providers are not
/// interchangeable, and the differences decide what a customer can buy. One
/// takes cards only; another is the only route to a mobile-money wallet, which
/// cannot be tokenised and therefore cannot carry a subscription at all. A
/// catalogue that advertises a prepaid tier the configured provider cannot
/// collect sends a buyer to a checkout that will not open.
///
/// Every field defaults to `false`: a provider states what it supports, and one
/// One place a provider can actually take money, and in what.
///
/// **Read from the provider, never typed here.** A country list in our source
/// is a list that ages: a market opens, nobody edits the file, and a buyer is
/// told we cannot serve them while the provider happily would. pawaPay answers
/// this from `/v2/active-conf`, a call the adapter already made twice — for a
/// credential check and a health probe — reading only the status code and
/// discarding the body that carries exactly this.
#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct Market {
    /// ISO 3166-1 alpha-3, which is what a checkout here has to be given: the
    /// currency cannot stand in for it, because four countries pay in XOF.
    pub country: String,
    /// The country's name, for a page to show rather than the code.
    pub display_name: String,
    /// International dialling prefix. A mobile-money payer IS a phone number,
    /// so a form that asks for one needs this to make sense of what is typed.
    pub prefix: Option<String>,
    /// ISO 4217, one entry per currency the country can be charged in.
    pub currencies: Vec<String>,
    /// The mobile-money operators serving it, by the name a customer knows.
    pub operators: Vec<String>,
    /// Whether a DEPOSIT is operational here right now.
    ///
    /// A market whose deposits are down must not be offered: the page would
    /// take a buyer to a checkout that cannot complete. Where the provider
    /// says nothing, this is true — absent is not "broken".
    pub accepting_payments: bool,
}

/// that says nothing is treated as supporting nothing. The alternative — assume
/// yes and find out at the checkout — is the failure this exists to prevent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct ProviderCapabilities {
    /// Can open a hosted checkout page at all.
    pub hosted_checkout: bool,
    /// Can sell a ONE-OFF purchase, not only a subscription.
    pub one_off_checkout: bool,
    /// Can open a hosted billing portal for an existing customer.
    pub billing_portal: bool,
    /// States a paid-through date on its payloads, so a renewal extends the
    /// licence from what the provider says rather than from a configured
    /// cadence.
    pub states_period_end: bool,
    /// Can collect from a mobile-money wallet — the payment method an entire
    /// market has and no card scheme reaches.
    pub mobile_money: bool,
    /// Owns the prices: you create a price object there and refer to it by id.
    ///
    /// The alternative is a provider that is simply TOLD an amount and has no
    /// price object at all — and the difference decides what an operator must
    /// supply when putting something on sale. Where it is `true`, an amount
    /// typed into our own catalogue would be a second copy of a figure the
    /// provider already holds; where it is `false`, there is nowhere else for
    /// the amount to live and omitting it makes the price unsellable.
    ///
    /// A console that guessed this from the provider's NAME would be a rule
    /// that goes stale on the sixth provider.
    pub owns_prices: bool,
    /// Sends the BUYER its own receipt, unprompted.
    ///
    /// **Why this is asked rather than assumed either way.** We send a receipt
    /// because one provider does not: its receipt emails are a dashboard
    /// checkbox nobody had ticked, and three payments went through with the
    /// buyer receiving nothing. Another mails a proper receipt with a PDF on
    /// every payment — and there, ours is a second receipt for one payment,
    /// which is not thoroughness, it is clutter with a spam risk attached.
    ///
    /// Defaults to `false`, so a provider that has not said is assumed to send
    /// nothing. The cost of being wrong that way is a duplicate; the cost of
    /// the other way is a customer who paid and was never told.
    pub emails_receipt: bool,
    /// What one of this provider's price identifiers LOOKS like, for the field
    /// where somebody pastes one.
    ///
    /// Here for the same reason as `owns_prices` right above: a console that
    /// held its own table of examples would be a second place the answer lives,
    /// and it goes stale on the sixth provider. It showed `price_1Abc…` —
    /// Stripe's shape — beside a Paddle account, which is a hint that is
    /// actively wrong for four providers out of five.
    ///
    /// Empty where the provider has no price objects at all: there is then
    /// nothing to paste, and an example would invent one.
    /// A literal, not an owned String: these are compile-time constants that
    /// belong to the adapter, and the struct is `Copy`.
    pub price_id_example: &'static str,
    /// Can move an existing subscription onto a different price, in place.
    ///
    /// **What it decides is whether a product may offer a plan change at all.**
    /// Where it is `true`, a customer picks a tier inside the product and the
    /// subscription they already pay moves; where it is `false`, the only route
    /// is the provider's hosted portal, and a button that promised otherwise
    /// would refuse after the customer had chosen.
    ///
    /// It is `false` for more providers than it is true for, and not by
    /// oversight: on most of them a subscription is bound to its plan when
    /// it is created, and "changing plan" there means cancelling one and
    /// starting another — a different act, with a different price, which this
    /// must not pretend to be.
    pub changes_plan_in_place: bool,
    /// Can invoice a quantity a product measured — usage past what a plan
    /// includes.
    ///
    /// **What it decides is whether a product may sell overage at all.** A
    /// gateway that charges for volume has to know, before it accepts the
    /// volume, whether anything can invoice it; the alternative is accepting
    /// billable work nobody can bill and discovering it at the end of a
    /// quarter. So a product asks this and, where it is `false`, stops charging
    /// and degrades something the customer can see instead.
    ///
    /// `false` where a subscription is a fixed amount decided when it is
    /// created and nothing can be added to it. It does NOT mean "meters
    /// continuously": Stripe bills volume as it arrives, Paddle raises a charge
    /// against the subscription when a period closes, and both can invoice what
    /// a product measured. What a gateway needs to know is only whether the
    /// volume it is about to accept can ever be billed.
    pub meters_usage: bool,
    /// Bills a plan change when it is made, rather than on the next renewal.
    ///
    /// **What it decides is what a product may promise.** Where it is `true`,
    /// an upgrade is invoiced now and the customer moves as soon as it is paid.
    /// Where it is `false` and `changes_plan_in_place` is `true`, the provider
    /// can only change what the NEXT payment charges — Mollie updates a
    /// subscription's amount and nothing more — so every move, up or down,
    /// lands at renewal, and a page must say so rather than show an upgrade
    /// that appears not to have happened.
    pub bills_plan_change_now: bool,
    /// Can stop a subscription renewing while the customer keeps the period
    /// they have paid for.
    ///
    /// **The customer's cancel, not the vendor's.** A revocation ends access at
    /// once; this ends only the renewals. Where it is `false`, the provider's
    /// own cancellation announces the subscription as over immediately, and
    /// offering this button would cut off somebody who has paid.
    pub cancels_at_period_end: bool,
    /// Can take back a cancellation made with
    /// [`PaymentProviderTrait::cancel_subscription_at_period_end`] before the
    /// paid period runs out, so the customer renews as if nothing happened.
    pub resumes_cancellation: bool,
    /// Can bring back a subscription the provider SUSPENDED after failed
    /// payments ([`SubscriptionStatus::Suspended`]), at its owner's request —
    /// see [`PaymentProviderTrait::reactivate_suspended_subscription`].
    ///
    /// `false` wherever the provider has no such state in our flow: Stripe and
    /// Paddle end a subscription whose payments failed (the engine hears
    /// `customer.subscription.deleted` / `subscription.canceled`), and the
    /// answer there is a new checkout, not a reactivation.
    pub reactivates_suspended: bool,
}

/// A debt a provider states on a subscription: what is owed, now.
///
/// Only ever the provider's own figure. A page shows it to the customer before
/// they confirm, and the reactivation is refused if it moved in between — the
/// customer agrees to an amount, not to "whatever is owed".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OutstandingBalance {
    /// Smallest currency unit.
    pub amount_minor: i64,
    /// ISO 4217, as the provider states it.
    pub currency: String,
}

/// What [`PaymentProviderTrait::reactivate_suspended_subscription`] did.
#[derive(Debug, Clone)]
pub struct Reactivation {
    /// What was charged for the outstanding balance, at the customer's
    /// request. `None` when nothing was owed, so nothing was charged.
    ///
    /// Charged is not PAID: the licence waits for the provider's own
    /// confirmation of the payment, which arrives as a webhook.
    pub charged: Option<OutstandingBalance>,
    /// The subscription as the provider states it afterwards.
    pub subscription: SubscriptionData,
}

/// The price a subscription is moved onto, with what the engine knows of it.
///
/// **The amount travels because one provider has no price object.** Stripe
/// and Paddle are told an id and look the amount up themselves; Mollie is told
/// an amount, and the only place it lives is the engine's own mapping.
#[derive(Debug, Clone)]
pub struct PlanOffer {
    /// The mapping's price identifier — what a payment for this plan is
    /// stamped with, and what the engine reads a plan back from.
    pub price_id: String,
    /// Smallest currency unit, per seat, from the mapping. `None` for a
    /// provider that owns its prices.
    pub unit_amount: Option<i64>,
    /// ISO 4217, alongside `unit_amount`.
    pub currency: Option<String>,
    /// `month` | `year`, the cadence of this price.
    pub billing_interval: String,
}

/// A quantity a product measured, for one subscription, one meter, one period.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UsageReport {
    /// The provider's own subscription reference.
    pub subscription_ref: String,
    /// The meter's name, as the product and the provider both know it.
    pub meter: String,
    /// The **total** for the period, not an increment.
    ///
    /// Cumulative is what makes a report replayable: sending it twice changes
    /// nothing and a lost one is repaired by the next. An increment would
    /// double-count on every retry, and a metered invoice is the worst place to
    /// find that out.
    pub quantity: u64,
    /// How much of that total the engine has already delivered to the provider.
    ///
    /// **Because a meter adds up what it receives.** Stripe's billing meters
    /// aggregate by sum, so an event must carry the difference; the difference
    /// needs a memory, and the caller has it (`metered_usage_reports`). An
    /// adapter that does not aggregate ignores this and sends the total.
    pub already_reported: u64,
    /// The billing period the total belongs to, e.g. `"2026-09"`.
    pub period: String,
    /// The immutable operation's identifier. A retry keeps both this ID and
    /// the reserved quantity range unchanged.
    pub idempotency_key: String,
    /// The provider's own key for the price to meter against, when the
    /// subscription does not carry one yet.
    ///
    /// A metered line has to be ON the subscription for anything to be
    /// invoiced, and every subscription sold before the price existed has
    /// none. Rather than ask an operator to go and fix each one, an adapter
    /// that can attach it does — which is why this is a lookup key and not an
    /// id: the key is stable, an id is per account and per mode.
    pub price_lookup_key: Option<String>,
}

/// When a plan change is paid for. The whole design of an in-place change.
///
/// **Neither value writes a licence.** Each one asks the provider to raise an
/// invoice at a different moment, and the licence follows the invoice: the
/// engine already moves every licence on a subscription onto the plan its paid
/// invoice names. So the choice made here IS the choice of when the customer's
/// entitlement moves, and there is no second mechanism that could disagree
/// with the money.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Proration {
    /// Bill the difference now. The provider invoices immediately, so the
    /// entitlement moves as soon as that invoice is paid.
    ///
    /// This is an upgrade. Charging for more capability at the moment it is
    /// granted is what a customer expects, and waiting would hand out the
    /// higher tier free until the period ends.
    Immediate,
    /// Bill the new price on the next ordinary invoice, and credit nothing.
    ///
    /// This is a downgrade. The customer paid for the period they are in, and
    /// taking capability away before it ends would be keeping money for
    /// something withdrawn. They keep what they bought until it runs out.
    AtRenewal,
}

impl Proration {
    /// Which way a move goes, from the two amounts the provider will charge.
    ///
    /// **Decided on the money, not on a tier name.** A rank is a label a
    /// product chooses and can order however it likes; the amount is what the
    /// customer is actually asked for, and it is the thing that makes charging
    /// now fair or unfair. Equal amounts count as a downgrade — nothing is owed
    /// for a sideways move, so nothing is charged.
    pub fn for_move(from_minor: i64, to_minor: i64) -> Self {
        if to_minor > from_minor {
            Self::Immediate
        } else {
            Self::AtRenewal
        }
    }
}

/// What happened when an intake endpoint was requested on a provider account.
///
/// Three states, not two. The first version returned `Option<String>` and the
/// caller read `None` as "it did not work" — but `None` was ALSO how "one was
/// already there" came back, because Stripe reveals a signing secret only at
/// creation. So an ISV whose endpoint already existed was told to go and
/// register one, and would have created a duplicate that delivers every event
/// twice.
#[derive(Debug, Clone)]
pub enum WebhookEndpointState {
    /// Created just now. Carries the signing secret, which is the only moment
    /// it is ever readable.
    Created(String),
    /// One was already pointing at that URL. Nothing to do, nothing to store.
    AlreadyPresent,
}

/// Everything measured and not yet billed, at the moment it must be settled.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct UsageSettlement {
    pub subscription_ref: String,
    /// The provider's key for the price this volume is sold at.
    pub price_lookup_key: String,
    /// How many whole blocks are owed. Zero settles nothing.
    pub blocks: u64,
    /// Charge now rather than on the next invoice.
    ///
    /// **True when the subscription is ending.** A charge queued for "the next
    /// billing period" is never raised if there is no next billing period, so
    /// a customer who cancels mid-period would keep everything they consumed
    /// since the last invoice — and the customer who cancels is exactly the one
    /// who will not be billed later.
    pub immediate: bool,
    /// A stable operation reference. Providers that cannot echo/deduplicate it
    /// require authoritative reconciliation after an uncertain dispatch.
    pub reference: String,
}

#[async_trait]
pub trait PaymentProviderTrait: Send + Sync {
    /// Maximum safe age for replaying the same immutable usage operation.
    /// None requires manual reconciliation once dispatch has an uncertain outcome.
    fn usage_retry_window_secs(&self) -> Option<u64> {
        None
    }
    fn usage_report_is_side_effect_free(&self) -> bool {
        false
    }
    /// Create a subscription
    async fn create_subscription(
        &self,
        customer_id: &str,
        price_id: &str,
        metadata: Option<serde_json::Value>,
    ) -> Result<SubscriptionData>;

    /// Open a provider-hosted checkout session for a first payment.
    ///
    /// Default: not supported — a provider opts in by overriding this. Keeping
    /// it defaulted lets providers that only ever subscribe known customers
    /// (or that aren't wired for hosted checkout yet) compile unchanged.
    async fn create_checkout_session(&self, _params: &CheckoutParams) -> Result<CheckoutSession> {
        Err(crate::error::Error::ValidationError(
            "hosted checkout is not supported by this payment provider".to_string(),
        ))
    }

    /// Subscribe the customer behind a FIRST payment that has just been paid,
    /// and return the subscription's reference.
    ///
    /// **For a provider whose recurring checkout is two steps.** Most providers
    /// create the subscription themselves when the buyer completes the hosted
    /// checkout, and every event about it already names it. Mollie does not:
    /// its checkout is a `first` payment that establishes a mandate, and the
    /// subscription can only be created against that mandate once the payment
    /// is paid. The engine calls this from the webhook, after the purchase has
    /// been resolved and before the licence is written, so the licence carries
    /// the reference every later renewal payment will name.
    ///
    /// `billing_interval` is the cadence pinned on the price mapping (`"month"`,
    /// `"year"`) — the same value the renewal path extends a licence by.
    ///
    /// Must be idempotent: the same payment may be delivered more than once,
    /// and a second call returns the subscription the first one created.
    ///
    /// Default `Ok(None)`: nothing to create, which is the truth for every
    /// provider that subscribes the buyer itself.
    async fn subscribe_after_first_payment(
        &self,
        _event: &WebhookEvent,
        _billing_interval: Option<&str>,
    ) -> Result<Option<String>> {
        Ok(None)
    }

    /// The provider customer a recurring checkout is to be opened for.
    ///
    /// For a provider whose recurring checkout needs a customer created BY US
    /// before the payment (Mollie: a mandate belongs to a customer). `existing`
    /// is the customer the engine remembers for this buyer on this account;
    /// the provider confirms it still exists and returns it, or creates one
    /// and returns that. The engine remembers what comes back.
    ///
    /// Default `Ok(None)`: the provider keeps its own customers, and the
    /// engine has nothing to remember.
    async fn checkout_customer(
        &self,
        _existing: Option<&str>,
        _params: &CheckoutParams,
    ) -> Result<Option<String>> {
        Ok(None)
    }

    /// Open a provider-hosted billing portal for an EXISTING customer.
    ///
    /// This is where a plan change belongs. Doing it ourselves would mean
    /// building the two things the provider already has and we do not: a way to
    /// collect a card from someone who never gave one (a customer who signed up
    /// on a free tier has no payment method, so switching them to a paid plan
    /// fails outright), and a place to show the invoices we are legally
    /// expected to make available.
    ///
    /// Returns the URL to send the customer to. Same opt-in default as
    /// `create_checkout_session`: a provider without a portal says so instead
    /// of failing to compile.
    /// Open the provider's hosted page where a customer manages what they pay
    /// for.
    ///
    /// **Both identifiers, because providers do not agree on which one keys the
    /// page.** Stripe and Paddle open it for a CUSTOMER; PayPal opens it for
    /// a SUBSCRIPTION, since its page exists to fix the card behind one. The
    /// caller has both, so passing both costs nothing and spares a provider
    /// from having to return a subscription code out of
    /// [`Self::customer_for_subscription`] and call it a customer.
    async fn create_billing_portal_session(
        &self,
        _customer_id: &str,
        _subscription_id: &str,
        _return_url: &str,
        _configuration: Option<&str>,
    ) -> Result<String> {
        Err(crate::error::Error::ValidationError(
            "a hosted billing portal is not supported by this payment provider".to_string(),
        ))
    }

    /// Whether these credentials are the provider's TEST ones, if it can tell.
    ///
    /// **Why this exists beside the payload's own flag.** A licence is stamped
    /// `live` or `test`, and that stamp is what tells an operator whether a key
    /// in the wild came from a real sale. One provider states the mode on every
    /// event and decides it outright; the rest state nothing, and the engine
    /// fell back to ITS OWN environment — so a test purchase against a
    /// production engine minted a LIVE licence. Found 2026-08-03, on every
    /// mobile-money licence issued that day.
    ///
    /// The credential knows. A test secret key is visibly a test key, and it is
    /// the thing that actually took the money.
    ///
    /// `None` where the key carries no such marker: the caller then falls back
    /// as before rather than guessing.
    fn is_test_mode(&self) -> Option<bool> {
        None
    }

    /// Report a measured quantity against a subscription.
    ///
    /// Default: not supported — a provider opts in by overriding this, and by
    /// setting [`ProviderCapabilities::meters_usage`]. Both, deliberately: a
    /// capability that was true while the method was the default would send a
    /// gateway on accepting volume nothing could invoice.
    async fn report_usage(&self, _report: &UsageReport) -> Result<()> {
        Err(crate::error::Error::ValidationError(
            "metered usage is not supported by this payment provider".to_string(),
        ))
    }

    /// Bill what has been measured and not yet billed.
    ///
    /// **Default: nothing to do**, which is the truth for a provider that
    /// meters continuously — Stripe bills the volume on the period's own
    /// invoice, and a cancellation raises that invoice on the way out. A
    /// provider that cannot meter, but can raise a charge, overrides this and
    /// is called when a period closes or a subscription ends.
    ///
    /// It is separate from [`Self::report_usage`] because the two answer
    /// different questions: one is "how much has been used", asked constantly,
    /// and this is "bill it now", asked twice a month at most.
    async fn settle_usage(&self, _settlement: &UsageSettlement) -> Result<()> {
        Ok(())
    }

    /// Where this provider can take money, and in what currency.
    ///
    /// Empty by default: a provider that does not limit its markets says
    /// nothing, and so does one whose adapter has not been taught to ask. An
    /// empty answer therefore means "no restriction we know of", never "no
    /// market" — a caller that needs the distinction asks
    /// [`ProviderCapabilities::mobile_money`], which says whether markets are
    /// even a question for this provider.
    async fn supported_markets(&self) -> Result<Vec<Market>> {
        Ok(Vec::new())
    }

    /// What this provider can do. See [`ProviderCapabilities`].
    ///
    /// Defaults to nothing supported, so a provider added tomorrow cannot
    /// silently claim a capability it has not implemented.
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities::default()
    }

    /// The provider's own proof of a ONE-OFF payment.
    ///
    /// **Why this is separate from an invoice.** A subscription produces an
    /// invoice, and the invoice event carries a number and a hosted document
    /// the buyer can open. A single payment produces neither: there is nothing
    /// to invoice against. So the only record is on the charge itself, and
    /// without reading it a prepaid buyer pays and receives no receipt at all —
    /// which is exactly what happened on the first real prepaid purchase.
    ///
    /// `None` when the provider has nothing to show yet (a payment still
    /// settling): the caller announces no receipt rather than an empty one.
    async fn payment_receipt(&self, _payment_ref: &str) -> Result<Option<PaymentReceipt>> {
        Err(crate::error::Error::ValidationError(
            "this payment provider cannot produce a receipt for a single payment".to_string(),
        ))
    }

    /// The payment that settled one of the provider's invoices.
    ///
    /// For a provider whose events name an invoice and not the payment that
    /// settled it. Stripe's `checkout.session.completed` in subscription mode
    /// carries `invoice` and no payment, and since its API version
    /// `2025-03-31.basil` an invoice names no payment either: it may be settled
    /// by several. The payment is the identity a refund or a dispute will
    /// carry later, so it is what the grant has to be recorded under;
    /// recording the session or the invoice instead made the payment
    /// unreachable by its own refund.
    ///
    /// The answer is what the provider VERIFIED — see [`InvoicePayment`]. An
    /// invoice the provider does not know, or a provider that cannot be asked,
    /// is an error: the caller refuses the event and is sent it again, rather
    /// than file the wrong identity. The default is for a provider that does
    /// not model invoices at all, which no caller should be asking.
    async fn payment_behind_invoice(&self, invoice_ref: &str) -> Result<InvoicePayment> {
        Err(crate::error::Error::ValidationError(format!(
            "this payment provider does not model invoices; nothing is behind {invoice_ref}"
        )))
    }

    /// What these prices cost, according to the provider that will charge them.
    ///
    /// Lets a catalogue print a figure without holding a copy of it. See
    /// [`PriceDescription`] for why a copy is the wrong answer.
    ///
    /// A price the provider does not know is OMITTED rather than raised on: one
    /// stale mapping must not blank an entire price list. The caller sees a
    /// shorter list than it asked for and can say which one is missing.
    async fn describe_prices(&self, _price_ids: &[String]) -> Result<Vec<PriceDescription>> {
        Err(crate::error::Error::ValidationError(
            "this payment provider cannot describe its prices".to_string(),
        ))
    }

    /// Register OUR intake URL on the caller's own provider account.
    ///
    /// **This exists so nobody has to be told to do it.** An ISV collecting on
    /// their own account has to point their provider at a per-tenant URL, and
    /// the shared one silently fails: the customer pays them, we check the
    /// signature against the engine owner's secret, reject it, and mint no
    /// licence. Money taken, nothing delivered — and the only thing standing
    /// between an ISV and that outcome was a paragraph in a runbook.
    ///
    /// So the engine registers the endpoint itself, using the credentials the
    /// ISV just supplied, and keeps the signing secret the provider returns.
    /// The ISV pastes a key and is done.
    ///
    /// Idempotent: an endpoint already pointing at `url` is reused rather than
    /// duplicated, because a provider will happily deliver every event twice to
    /// two identical endpoints.
    ///
    /// An error means the endpoint is NOT registered and the ISV has to do it
    /// themselves — the one case where a human step survives, and the caller
    /// says so in its answer rather than leaving it to be discovered.
    async fn ensure_webhook_endpoint(
        &self,
        _url: &str,
        _events: &[&str],
    ) -> Result<WebhookEndpointState> {
        Err(crate::error::Error::ValidationError(
            "this payment provider cannot register a webhook endpoint".to_string(),
        ))
    }

    /// Take our intake back off their account.
    ///
    /// **Because an endpoint outlives the credentials that made it.** Clearing
    /// a tenant's configuration used to leave our URL registered on their
    /// provider, which retries a delivery nobody can verify for days and shows
    /// up as a wall of failures on their dashboard. Worse, it makes the next
    /// setup permanently broken: `ensure_webhook_endpoint` reuses what it finds
    /// and providers reveal a signing secret only at creation, so the second
    /// setup stores no secret and every payment fails a signature check for
    /// good.
    ///
    /// `Ok(true)` — an endpoint on that URL was removed. `Ok(false)` — there
    /// was none, or this provider offers no way to remove one. An error is a
    /// provider that refused.
    async fn remove_webhook_endpoint(&self, _url: &str) -> Result<bool> {
        Ok(false)
    }

    /// Where a human goes to register the webhook this provider will not let us
    /// register for them.
    ///
    /// **Because "not supported" is not an instruction.** Two providers keep
    /// webhook registration in their dashboard and offer no API for it, so an
    /// ISV storing their credentials has one manual step left. Telling them
    /// that a step exists without saying where turns a two-minute job into a
    /// search, and it is the moment they can act on it.
    ///
    /// `None` where nothing is needed — either the engine registered it, or the
    /// provider has no such setting at all.
    fn webhook_setup_url(&self) -> Option<&'static str> {
        None
    }

    /// Fail fast if the credentials do not work at all.
    ///
    /// Checked when they are STORED rather than at the first sale: a key that
    /// is wrong, revoked or from the wrong mode is a thing an operator can fix
    /// in the minute they paste it, and cannot fix at all once a customer is
    /// standing at a checkout that will not open.
    async fn verify_credentials(&self) -> Result<()> {
        Err(crate::error::Error::ValidationError(
            "this payment provider cannot verify its credentials".to_string(),
        ))
    }

    /// Whether [`Self::verify_credentials`] means anything for this provider.
    ///
    /// **Because the default of `verify_credentials` is an error, not `Ok`.**
    /// That is right on its own terms — a caller must never read "no complaint"
    /// as "checked" — but it makes "probe the key before storing it"
    /// indistinguishable from "the key is bad" for every provider that has not
    /// implemented the probe. An admin endpoint that treated the two the same
    /// rejected every non-Stripe key an ISV tried to store.
    ///
    /// Ask this first: `false` means store the key unproven and say so, rather
    /// than refuse a key that is probably fine.
    fn can_verify_credentials(&self) -> bool {
        false
    }

    /// A portal configuration that lets the customer SWITCH between `prices`.
    ///
    /// Without one the provider's portal offers whatever its dashboard default
    /// allows — which, out of the box, is cancelling. A customer could update
    /// their card and read their invoices, and the one thing an upgrade needs
    /// was the one thing missing.
    ///
    /// Scoped to one product's prices on purpose: a configuration is a list of
    /// what may be switched to, and a customer of one product must not be
    /// offered another product's tiers.
    ///
    /// `headline` is whose page this is. The portal opens on the ISV's OWN
    /// payment account, in front of the ISV's own customer, so a sentence we
    /// chose is our words in their house — `None` keeps the neutral default,
    /// which names nobody.
    async fn ensure_portal_configuration(
        &self,
        _prices: &[String],
        _return_url: &str,
        _headline: Option<&str>,
    ) -> Result<String> {
        Err(crate::error::Error::ValidationError(
            "this payment provider has no portal configuration".to_string(),
        ))
    }

    /// The provider's customer id behind a subscription reference.
    ///
    /// The engine links a licence to a SUBSCRIPTION, never to a customer — the
    /// subscription is what funds it. The portal is opened for the customer, so
    /// the two have to be bridged, and only the provider can do it.
    async fn customer_for_subscription(&self, _subscription_id: &str) -> Result<String> {
        Err(crate::error::Error::ValidationError(
            "this payment provider cannot resolve a subscription's customer".to_string(),
        ))
    }

    /// Cancel a subscription
    async fn cancel_subscription(&self, subscription_id: &str) -> Result<SubscriptionData>;

    /// Cancel a subscription at once, saying what happens to usage consumed
    /// and not yet billed. See [`PendingUsage`].
    ///
    /// Default: [`Self::cancel_subscription`], unchanged — right for every
    /// provider with nothing pending to invoice at cancellation. A provider
    /// that can invoice on the way out (Stripe) overrides this.
    async fn cancel_subscription_with(
        &self,
        subscription_id: &str,
        _pending_usage: PendingUsage,
    ) -> Result<SubscriptionData> {
        self.cancel_subscription(subscription_id).await
    }

    /// Update a subscription
    async fn update_subscription(
        &self,
        subscription_id: &str,
        metadata: Option<serde_json::Value>,
    ) -> Result<SubscriptionData>;

    /// Move a subscription onto a different price — the outbound half of a
    /// plan change.
    ///
    /// The engine has long understood a plan change ARRIVING: a paid invoice
    /// naming a different price moves every licence that subscription funds.
    /// Nothing could ask for one. This is the ask, and it deliberately returns
    /// the subscription rather than a licence: the provider decides whether the
    /// money moved, and the licence follows through the webhook that already
    /// exists.
    ///
    /// Default: refused. A provider that binds a subscription to its plan at
    /// creation cannot do this, and saying so is the point — see
    /// [`ProviderCapabilities::changes_plan_in_place`]. A refusal here is a
    /// capability answer, not a fault, and callers must read it as one.
    async fn change_subscription_price(
        &self,
        _subscription_id: &str,
        _new_price_id: &str,
        _proration: Proration,
    ) -> Result<SubscriptionData> {
        Err(crate::error::Error::ValidationError(
            "this payment provider cannot move a subscription onto another price".to_string(),
        ))
    }

    /// Move a subscription onto a different plan, given everything the engine
    /// knows of the new price. See [`PlanOffer`].
    ///
    /// Default: [`Self::change_subscription_price`] with the id alone, which
    /// is all a provider that owns its prices needs. A provider that is told
    /// amounts (Mollie) overrides this instead.
    async fn change_subscription_plan(
        &self,
        subscription_id: &str,
        offer: &PlanOffer,
        proration: Proration,
    ) -> Result<SubscriptionData> {
        self.change_subscription_price(subscription_id, &offer.price_id, proration)
            .await
    }

    /// What a subscription looks like at the provider right now: its status,
    /// the end of the period paid for, and whether it is set to stop renewing.
    ///
    /// Asked rather than remembered: a customer may cancel from the provider's
    /// own page, and an answer kept here would then be a second, wrong one.
    async fn subscription_state(&self, _subscription_id: &str) -> Result<SubscriptionData> {
        Err(crate::error::Error::ValidationError(
            "this payment provider cannot read a subscription back".to_string(),
        ))
    }

    /// Stop a subscription renewing; the customer keeps what they paid for.
    ///
    /// The returned `current_period_end` is the last day they are paid up to,
    /// when the provider states one. A provider that cannot do this without
    /// announcing the subscription as over at once must leave the default —
    /// see [`ProviderCapabilities::cancels_at_period_end`].
    async fn cancel_subscription_at_period_end(
        &self,
        _subscription_id: &str,
    ) -> Result<SubscriptionData> {
        Err(crate::error::Error::ValidationError(
            "this payment provider cannot stop a subscription at the end of its period".to_string(),
        ))
    }

    /// What a subscription owes right now, when the provider states a balance.
    ///
    /// `Ok(None)` is "nothing owed, or this provider does not say" — a page
    /// then promises no charge, and
    /// [`Self::reactivate_suspended_subscription`] must charge none.
    async fn outstanding_balance(
        &self,
        _subscription_id: &str,
    ) -> Result<Option<OutstandingBalance>> {
        Ok(None)
    }

    /// Bring back a subscription the provider suspended after failed payments,
    /// collecting the outstanding balance the customer was shown.
    ///
    /// # The rule
    ///
    /// **Nothing is charged and nothing is reactivated without the customer's
    /// explicit confirmation.** This is called from ONE place: the customer's
    /// `POST /api/v1/subscription/reactivate`, after their page showed the
    /// amount and they confirmed it. No job, sweep, retry or webhook handler
    /// may call it — a test reads the source to hold that line. Provider
    /// dunning (the automatic retries the customer agreed to when they
    /// subscribed) is the provider's own and unchanged; a SUSPENDED or stopped
    /// subscription is past that point, and only its owner restarts it.
    ///
    /// `expected` is the balance the customer confirmed (`None`: they were
    /// told nothing is owed). The provider re-reads the subscription and
    /// refuses with [`crate::error::Error::Conflict`] when it is not suspended
    /// or the balance moved, and with
    /// [`crate::error::Error::Unprocessable`] when the payment is declined —
    /// in which case nothing is reactivated.
    ///
    /// **It writes nothing to a licence, and neither does its caller.** The
    /// licence comes back when the provider confirms the payment, through the
    /// webhook that confirms every payment.
    ///
    /// Default: refused — see [`ProviderCapabilities::reactivates_suspended`].
    async fn reactivate_suspended_subscription(
        &self,
        _subscription_id: &str,
        _expected: Option<&OutstandingBalance>,
    ) -> Result<Reactivation> {
        Err(crate::error::Error::ValidationError(
            "this payment provider cannot reactivate a suspended subscription".to_string(),
        ))
    }

    /// Take back a cancellation at period end, before the period runs out.
    ///
    /// `paid_through` is the day the customer is paid up to, which a provider
    /// that has to subscribe them afresh (Mollie) starts the new subscription
    /// on. The returned `provider_subscription_id` may therefore differ from
    /// the one passed in, and the caller re-links what it funds.
    async fn resume_subscription(
        &self,
        _subscription_id: &str,
        _paid_through: chrono::DateTime<chrono::Utc>,
    ) -> Result<SubscriptionData> {
        Err(crate::error::Error::ValidationError(
            "this payment provider cannot take back a cancellation".to_string(),
        ))
    }

    /// Verify webhook signature
    async fn verify_webhook(&self, payload: &[u8], signature: &str) -> Result<bool>;

    /// Turn the raw request body into the JSON event the engine reads.
    ///
    /// **Not every provider posts JSON.** The default is to parse it as JSON,
    /// which is what all but one do — but Mollie posts
    /// `application/x-www-form-urlencoded` carrying a single `id`, and the
    /// payment itself has to be fetched back before there is anything to read.
    /// Before this existed the handler parsed the body itself, so a provider
    /// that spoke a different content type could not be added at all without
    /// editing the handler for it.
    ///
    /// Defaulted, so no existing provider changes behaviour.
    async fn decode_webhook(&self, body: &[u8]) -> Result<serde_json::Value> {
        serde_json::from_slice(body).map_err(|e| {
            crate::error::Error::ValidationError(format!("Invalid JSON webhook payload: {e}"))
        })
    }

    /// Process webhook event
    async fn process_webhook(&self, payload: serde_json::Value) -> Result<WebhookEvent>;

    /// Check provider health
    async fn get_health(&self) -> Result<HealthStatus>;

    /// Sync webhook event from provider (retrieve and verify payment status)
    async fn sync_webhook(&self, event_id: &str) -> Result<WebhookEvent>;

    /// Verify payment status for a subscription
    async fn verify_payment(&self, subscription_id: &str) -> Result<SubscriptionData>;
}

#[cfg(test)]
mod proration_tests {
    use super::Proration;

    #[test]
    fn more_money_is_billed_now() {
        assert_eq!(Proration::for_move(1_900, 4_900), Proration::Immediate);
    }

    #[test]
    fn less_money_waits_for_the_renewal() {
        // The customer paid for the period they are in. Taking capability away
        // before it ends would be keeping money for something withdrawn.
        assert_eq!(Proration::for_move(4_900, 1_900), Proration::AtRenewal);
    }

    #[test]
    fn the_same_money_charges_nothing() {
        // A sideways move — same amount, different plan. Nothing is owed, so
        // nothing is taken; billing "the difference" of zero would still raise
        // an invoice the customer cannot explain.
        assert_eq!(Proration::for_move(4_900, 4_900), Proration::AtRenewal);
    }
}
