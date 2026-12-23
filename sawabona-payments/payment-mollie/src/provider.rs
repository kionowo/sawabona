//! mollie payment provider implementation
//!
//! **This provider authenticates its webhooks differently from every other one
//! we ship, and the difference is not a shortcut.** Mollie posts
//! `application/x-www-form-urlencoded` with a single parameter — `id=tr_…` —
//! and no signature header at all. Its documentation
//! (<https://docs.mollie.com/reference/webhooks>) states the status is
//! deliberately not transmitted: you take the id, fetch the resource with your
//! own credentials, and believe what the API says rather than what the request
//! body claims. Mollie explicitly recommends against IP allow-listing, since
//! its addresses change.
//!
//! So the authenticated fact is the fetch, not the delivery. That is stronger
//! than a signature, not weaker: a replayed or forged webhook can at most make
//! us re-read a payment we already know about, and a stolen payload contains
//! nothing but an identifier.
//!
//! The consequence for this crate: [`MollieProvider::verify_webhook`] takes the
//! raw form body rather than a signature, and [`MollieProvider::resolve_webhook`]
//! turns it into the JSON event shape the engine's handler reads.
//!
//! ## Recurring billing
//!
//! A Mollie subscription can only be charged against a MANDATE, and a mandate
//! only exists once the customer has completed a `first`-sequence payment. So
//! a recurring sale is two steps, and the second one belongs to the webhook:
//!
//! 1. [`MollieProvider::create_checkout_session`] creates a Mollie customer and
//!    opens a payment with `sequenceType: "first"` for them. The buyer pays it
//!    on Mollie's page like any other payment.
//! 2. When the webhook reads that payment back as paid, the engine resolves
//!    the purchase and calls
//!    [`PaymentProviderTrait::subscribe_after_first_payment`], which creates
//!    the subscription — `startDate` one period away, because the first
//!    payment paid for the first period — or finds the one an earlier delivery
//!    already created. The licence is then fulfilled carrying that
//!    subscription's reference, as a sale through any other provider carries
//!    its subscription id.
//!
//! Mollie then opens a `sequenceType: "recurring"` payment every period, naming
//! the subscription. Each one read back as paid extends the licence through
//! the engine's ordinary renewal path; one that fails extends nothing.
//!
//! **One reference carries both ids.** Mollie addresses a subscription only
//! under its customer (`/customers/{cst}/subscriptions/{sub}`), and the engine
//! keeps a single provider subscription reference per licence. So that
//! reference is `cst_…/sub_…` — see [`subscription_ref`] — everywhere this
//! crate hands one to the engine or accepts one back.

use async_trait::async_trait;
use serde_json::json;
use tracing::{debug, info};

use sawabona_core::error::{Error, Result};
use sawabona_core::services::payments::{
    hosted, CheckoutParams, CheckoutSession, HealthStatus, PaymentProvider, PaymentProviderTrait,
    PaymentReceipt, PlanOffer, Proration, ProviderCapabilities, ProviderConfig, SubscriptionData,
    SubscriptionStatus, WebhookEndpointState, WebhookEvent, PROVIDER_CUSTOMER_METADATA_KEY,
    TENANT_METADATA_KEY,
};

/// Default Mollie API base URL. Override via `ProviderConfig::base_url`
/// (populated from `SAWABONA_PAYMENT__MOLLIE__BASE_URL` at factory load).
const DEFAULT_BASE_URL: &str = "https://api.mollie.com/v2";

/// What the engine calls the event a completed Mollie payment produces.
///
/// Mollie sends no event type — only an id — so one is synthesised here, and it
/// has to match what `is_license_creating_event` looks for. Naming it in one
/// place is the point: the string is a contract between this crate and the
/// webhook handler, and two spellings of it would mean a payment that is taken
/// and a licence that is never issued.
pub const EVENT_PAYMENT_PAID: &str = "payment.paid";
/// A payment that reached a terminal state without money moving.
pub const EVENT_PAYMENT_FAILED: &str = "payment.failed";
/// A payment that has not reached a terminal state yet.
pub const EVENT_PAYMENT_PENDING: &str = "payment.pending";
/// A paid payment whose money has since gone back to the buyer.
///
/// Mollie does not announce this either — a refund shows up as the SAME
/// payment, still `paid`, now carrying `amountRefunded`. Read only by status,
/// a refunded payment is indistinguishable from a fresh sale, and a redelivery
/// after the refund would look like a reason to keep the licence.
pub const EVENT_PAYMENT_REFUNDED: &str = "payment.refunded";
/// A chargeback was received for the payment.
pub const EVENT_PAYMENT_CHARGEDBACK: &str = "payment.chargeback";
/// Minor units charged back, stamped onto the synthesised event.
pub const CHARGED_BACK_MINOR_KEY: &str = "sawabona_amount_charged_back_minor";
const CHARGEBACK_EVENT_SEPARATOR: &str = "#chargeback-";
const STATUS_EVENT_SEPARATOR: &str = "#status-";

/// Minor units refunded, stamped onto the synthesised event.
///
/// The engine counts in minor units and Mollie states decimal strings, so the
/// conversion happens here — once, where the provider's own shape is known —
/// rather than in a handler that would have to learn it per provider.
pub const REFUNDED_MINOR_KEY: &str = "sawabona_amount_refunded_minor";

/// The metadata key on a subscription naming the `first` payment it was
/// created from.
///
/// This is what makes subscribing idempotent. Mollie calls the webhook again
/// on every status change of the first payment, and a delivery can be retried
/// after the subscription was created but before the licence committed. So
/// the customer's subscriptions are searched for one carrying this payment
/// before anything is created.
pub const FIRST_PAYMENT_METADATA_KEY: &str = "sawabona_first_payment";

/// Separates the payment id from the refunded total in a refund's event id.
const REFUND_EVENT_SEPARATOR: &str = "#refunded-";

/// The cadence a subscription was created on, as the price mapping stated it.
pub const INTERVAL_METADATA_KEY: &str = "sawabona_billing_interval";

/// Separates the customer from the subscription in [`subscription_ref`].
const SUBSCRIPTION_REF_SEPARATOR: char = '/';

/// The engine's reference for a Mollie subscription: `cst_…/sub_…`.
///
/// Mollie addresses a subscription only under its customer, and the engine
/// stores one provider subscription reference per licence. Carrying both ids
/// in that one string is what lets a cancellation, months later, reach the
/// subscription from the licence alone.
pub fn subscription_ref(customer_id: &str, subscription_id: &str) -> String {
    format!("{customer_id}{SUBSCRIPTION_REF_SEPARATOR}{subscription_id}")
}

/// The inverse of [`subscription_ref`]; `None` for anything else.
pub fn split_subscription_ref(reference: &str) -> Option<(&str, &str)> {
    let (customer, subscription) = reference.split_once(SUBSCRIPTION_REF_SEPARATOR)?;
    (customer.starts_with("cst_") && subscription.starts_with("sub_"))
        .then_some((customer, subscription))
}

/// How many months one billing period lasts, from the cadence the engine pins
/// on a price mapping.
///
/// The same vocabulary the engine's renewal path extends a licence by, and
/// deliberately no wider. A subscription Mollie charged on a cadence the
/// engine cannot read would take the customer's money every period and extend
/// nothing; refusing it before anyone is subscribed is the honest answer.
fn months_per_period(billing_interval: &str) -> Option<u32> {
    match billing_interval.trim() {
        "month" | "monthly" => Some(1),
        "year" | "yearly" | "annual" => Some(12),
        _ => None,
    }
}

/// Mollie's spelling of a period of `months`: `"1 month"`, `"12 months"`.
fn mollie_interval(months: u32) -> String {
    if months == 1 {
        "1 month".to_string()
    } else {
        format!("{months} months")
    }
}

/// The inverse of [`mollie_interval`]; `None` for a period not in months,
/// which this engine never creates.
fn months_of_mollie_interval(interval: &str) -> Option<u32> {
    let (count, unit) = interval.trim().split_once(' ')?;
    matches!(unit, "month" | "months")
        .then(|| count.parse().ok())
        .flatten()
}

/// The metadata key on a resumed subscription naming the one it replaces.
///
/// What makes a resume idempotent: the customer's subscriptions are searched
/// for one carrying it before another is created.
pub const RESUMED_FROM_METADATA_KEY: &str = "sawabona_resumed_from";

/// `cst_…/sub_…` split, or the refusal to send for anything else.
fn mollie_ref(reference: &str) -> Result<(&str, &str)> {
    split_subscription_ref(reference).ok_or_else(|| {
        Error::ValidationError(format!(
            "{reference:?} is not a Mollie subscription reference; expected \"cst_…/sub_…\""
        ))
    })
}

/// The day a subscription charges next: the end of the period paid for.
/// Absent on a cancelled one.
fn next_payment_date(subscription: &serde_json::Value) -> Option<chrono::DateTime<chrono::Utc>> {
    subscription["nextPaymentDate"]
        .as_str()
        .and_then(|d| chrono::NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .map(|d| d.and_utc())
}

/// A Mollie subscription's status in the engine's words.
fn subscription_status(status: Option<&str>) -> SubscriptionStatus {
    match status {
        Some("active") => SubscriptionStatus::Active,
        // Waiting for its mandate to be confirmed.
        Some("pending") => SubscriptionStatus::Incomplete,
        // Mollie suspends a subscription whose payments keep failing.
        Some("suspended") => SubscriptionStatus::PastDue,
        // `completed` is a subscription that ran its `times` out: over, like a
        // cancelled one.
        Some("canceled") | Some("completed") => SubscriptionStatus::Canceled,
        _ => SubscriptionStatus::Incomplete,
    }
}

/// mollie payment provider
pub struct MollieProvider {
    config: ProviderConfig,
    client: reqwest::Client,
    base_url: String,
}

impl MollieProvider {
    /// Create a new mollie provider
    pub fn new(config: ProviderConfig) -> Self {
        let base_url = config
            .base_url
            .clone()
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_string());

        Self {
            config,
            client: sawabona_core::services::payments::http::client(),
            base_url,
        }
    }

    /// Read a payment back from Mollie. The authenticated fact behind every
    /// webhook this provider receives.
    /// A provider over a caller-built client — one with its own timeouts.
    pub fn with_client(config: ProviderConfig, client: reqwest::Client) -> Self {
        let mut provider = Self::new(config);
        provider.client = client;
        provider
    }

    async fn fetch_payment(&self, payment_id: &str) -> Result<serde_json::Value> {
        let (status, payload) = self.fetch_payment_raw(payment_id).await?;
        if !status.is_success() {
            return Err(hosted::refuse(
                "Mollie",
                status,
                &payload,
                &[&["detail"], &["title"]],
            ));
        }
        Ok(payload)
    }

    async fn fetch_payment_raw(
        &self,
        payment_id: &str,
    ) -> Result<(reqwest::StatusCode, serde_json::Value)> {
        self.call(
            reqwest::Method::GET,
            format!(
                "{}/payments/{}",
                self.base_url,
                encode_path_segment(payment_id)
            ),
            None,
        )
        .await
    }

    /// One authenticated call to Mollie: the status and the parsed body.
    async fn call(
        &self,
        method: reqwest::Method,
        url: String,
        body: Option<&serde_json::Value>,
    ) -> Result<(reqwest::StatusCode, serde_json::Value)> {
        let mut request = self
            .client
            .request(method, url)
            .bearer_auth(&self.config.api_key);
        if let Some(body) = body {
            request = request.json(body);
        }
        let resp = request
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Mollie", e))?;

        let status = resp.status();
        // A gateway error page is not JSON; its status still has to reach the
        // caller, so on a failure an unparseable body is an empty one rather
        // than an error that hides the status. A success must parse, unless it
        // says there is no body at all.
        let payload = match resp.json::<serde_json::Value>().await {
            Ok(p) => p,
            Err(_) if !status.is_success() || status == reqwest::StatusCode::NO_CONTENT => {
                serde_json::Value::Null
            }
            Err(e) => {
                return Err(Error::InternalError(format!(
                    "Failed to parse response: {}",
                    e
                )))
            }
        };
        Ok((status, payload))
    }

    /// Mollie's refusal, in Mollie's own words.
    fn refusal(status: reqwest::StatusCode, payload: &serde_json::Value) -> Error {
        // Mollie puts the useful sentence in `detail` and a field-level
        // reason under `_embedded.errors[0].detail`.
        hosted::refuse("Mollie", status, payload, &[&["detail"], &["title"]])
    }

    /// Where Mollie is to call back, which it is told on every payment and on
    /// every subscription.
    ///
    /// Unlike the providers that learn this from their own dashboard, a
    /// deployment that has not configured it would take money and never hear
    /// about it — so its absence is a refusal, before anything is charged.
    fn webhook_url(&self) -> Result<&str> {
        self.config
            .notification_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::ValidationError(
                    "Mollie is told where to call back on every payment, and no \
                     notification_url is configured. Set it on the provider \
                     configuration — without it the payment succeeds and no \
                     licence is ever issued."
                        .to_string(),
                )
            })
    }

    /// Create the Mollie customer a recurring checkout's mandate will belong to.
    ///
    /// Only when the engine remembers none for this buyer on this account —
    /// see [`PaymentProviderTrait::checkout_customer`] — or the one it
    /// remembers is gone. Mollie offers no lookup of a customer by email, so
    /// the memory is the engine's.
    async fn create_customer(&self, params: &CheckoutParams) -> Result<String> {
        let mut body = json!({
            // Only the attribution. The customer outlives this checkout, and
            // Mollie caps metadata at one kilobyte.
            "metadata": {
                TENANT_METADATA_KEY: params.metadata.get(TENANT_METADATA_KEY),
            },
        });
        if let Some(email) = params
            .metadata
            .get("customer_email")
            .map(|e| e.trim())
            .filter(|e| !e.is_empty())
        {
            body["email"] = json!(email);
        }
        let (status, payload) = self
            .call(
                reqwest::Method::POST,
                format!("{}/customers", self.base_url),
                Some(&body),
            )
            .await?;
        if !status.is_success() {
            return Err(Self::refusal(status, &payload));
        }
        payload["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                Error::PaymentProviderError("Mollie created a customer and returned no id".into())
            })
    }

    fn subscription_url(&self, customer_id: &str, subscription_id: &str) -> String {
        format!(
            "{}/customers/{}/subscriptions/{}",
            self.base_url,
            encode_path_segment(customer_id),
            encode_path_segment(subscription_id)
        )
    }

    /// Read one subscription back.
    async fn fetch_subscription(
        &self,
        customer_id: &str,
        subscription_id: &str,
    ) -> Result<serde_json::Value> {
        let (status, payload) = self
            .call(
                reqwest::Method::GET,
                self.subscription_url(customer_id, subscription_id),
                None,
            )
            .await?;
        if !status.is_success() {
            return Err(Self::refusal(status, &payload));
        }
        Ok(payload)
    }

    /// The subscription already created from `first_payment`, if there is one.
    ///
    /// Searched by the metadata this crate stamps on every subscription it
    /// creates — Mollie keeps the customer's subscriptions, cancelled ones
    /// included, so a subscription the customer has since cancelled is found
    /// too and is NOT created again.
    async fn subscription_created_from(
        &self,
        customer_id: &str,
        first_payment: &str,
    ) -> Result<Option<String>> {
        self.subscription_stamped(customer_id, FIRST_PAYMENT_METADATA_KEY, first_payment)
            .await
    }

    /// The customer's subscription whose metadata says `key: value`, if any.
    async fn subscription_stamped(
        &self,
        customer_id: &str,
        key: &str,
        value: &str,
    ) -> Result<Option<String>> {
        let mut url = format!(
            "{}/customers/{}/subscriptions?limit=250",
            self.base_url,
            encode_path_segment(customer_id)
        );
        // A customer here is created per checkout and holds one subscription,
        // so one page is the norm; the bound only stops a provider that keeps
        // answering `next` from holding the webhook forever.
        for _ in 0..20 {
            let (status, page) = self.call(reqwest::Method::GET, url, None).await?;
            if !status.is_success() {
                return Err(Self::refusal(status, &page));
            }
            let found = page["_embedded"]["subscriptions"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|s| s["metadata"][key].as_str() == Some(value))
                .and_then(|s| s["id"].as_str())
                .map(str::to_string);
            if found.is_some() {
                return Ok(found);
            }
            match page["_links"]["next"]["href"].as_str() {
                Some(next) if !next.is_empty() => url = next.to_string(),
                _ => return Ok(None),
            }
        }
        Ok(None)
    }

    /// A payment Mollie opened for a subscription, with the subscription's
    /// metadata under its own.
    ///
    /// A `recurring` payment is created by Mollie, not by us, so it carries
    /// none of what the checkout stamped — and without the price identifier the
    /// engine cannot say what the payment renews. The subscription was created
    /// with that metadata, so it is read from there. The payment's own keys
    /// win where both state one.
    async fn with_subscription_metadata(
        &self,
        mut payment: serde_json::Value,
    ) -> Result<serde_json::Value> {
        let (Some(customer), Some(subscription)) = (
            payment["customerId"].as_str().map(str::to_string),
            payment["subscriptionId"].as_str().map(str::to_string),
        ) else {
            return Ok(payment);
        };
        if payment["metadata"][hosted::PLAN_METADATA_KEY].is_string() {
            return Ok(payment);
        }
        let subscription = self.fetch_subscription(&customer, &subscription).await?;
        if !payment["metadata"].is_object() {
            payment["metadata"] = json!({});
        }
        if let Some(inherited) = subscription["metadata"].as_object() {
            for (key, value) in inherited {
                if payment["metadata"].get(key).is_none() {
                    payment["metadata"][key] = value.clone();
                }
            }
        }
        Ok(payment)
    }

    /// Normalise a Mollie subscription.
    fn subscription_data(
        reference: &str,
        customer_id: &str,
        subscription: serde_json::Value,
    ) -> SubscriptionData {
        let next_payment = next_payment_date(&subscription);
        SubscriptionData {
            provider_subscription_id: reference.to_string(),
            customer_id: customer_id.to_string(),
            status: subscription_status(subscription["status"].as_str()),
            current_period_start: chrono::Utc::now(),
            current_period_end: next_payment.unwrap_or_else(chrono::Utc::now),
            cancel_at_period_end: false,
            metadata: subscription,
        }
    }

    /// The payment id a Mollie webhook carries, from its form-encoded body.
    ///
    /// Mollie posts `id=tr_…` as `application/x-www-form-urlencoded`. Every
    /// other provider we ship posts JSON, so a handler that parses JSON gets
    /// nothing here — and "nothing" would look like a malformed event rather
    /// than a different content type.
    pub fn payment_id_from_webhook(raw: &[u8]) -> Option<String> {
        let body = std::str::from_utf8(raw).ok()?;
        serde_urlencoded::from_str::<Vec<(String, String)>>(body)
            .ok()?
            .into_iter()
            .find(|(k, _)| k == "id")
            .map(|(_, v)| v)
            .filter(|v| !v.is_empty())
    }

    /// What the engine should call this payment's current state.
    ///
    /// A refund is checked BEFORE `paid`, because a refunded payment is still
    /// `paid` at Mollie: the money went out and came back, and the status alone
    /// cannot tell those apart.
    fn classify(payment: &serde_json::Value) -> &'static str {
        let charged_back = minor_units_of(&payment["amountChargedBack"]).unwrap_or(0);
        if charged_back > 0 {
            return EVENT_PAYMENT_CHARGEDBACK;
        }
        let refunded = minor_units_of(&payment["amountRefunded"]).unwrap_or(0);
        if refunded > 0 {
            return EVENT_PAYMENT_REFUNDED;
        }
        match payment["status"].as_str() {
            Some("paid") => EVENT_PAYMENT_PAID,
            Some("failed") | Some("canceled") | Some("expired") => EVENT_PAYMENT_FAILED,
            _ => EVENT_PAYMENT_PENDING,
        }
    }

    /// Build the event the engine reads from a payment Mollie returned.
    fn event_from_payment(payment_id: &str, payment: serde_json::Value) -> serde_json::Value {
        let event_type = Self::classify(&payment);
        let refunded_minor = minor_units_of(&payment["amountRefunded"]);
        let charged_back_minor = minor_units_of(&payment["amountChargedBack"]);
        let mut payment = payment;
        if let Some(minor) = refunded_minor {
            // Stamped in minor units so the handler never has to know this
            // provider states decimals. A partial refund is then a comparison,
            // not a parse.
            payment[REFUNDED_MINOR_KEY] = json!(minor);
        }
        if let Some(minor) = charged_back_minor {
            payment[CHARGED_BACK_MINOR_KEY] = json!(minor);
        }
        // A refund is a NEW fact about the same payment, and must not share
        // the sale's event id: the engine deduplicates on it, and the refund
        // of a payment it already delivered was filed as a replay of the sale
        // and never applied. Keyed on the running refunded total, so a second
        // partial refund is a new event and a redelivery of either is not.
        // Classic Mollie webhooks carry only the payment ID. The payment may
        // first be `open` and later `paid`, so keying both observations by that
        // transport ID would cause the first (non-delivering) observation to
        // consume the later sale. Keep `paid`'s historical ID for compatibility;
        // give each non-final payment status its own stable identity. Refund and
        // chargeback totals are separate facts about that same payment.
        let event_id = match (event_type, charged_back_minor, refunded_minor) {
            (EVENT_PAYMENT_CHARGEDBACK, Some(minor), _) => {
                format!("{payment_id}{CHARGEBACK_EVENT_SEPARATOR}{minor}")
            }
            (EVENT_PAYMENT_REFUNDED, _, Some(minor)) => {
                format!("{payment_id}{REFUND_EVENT_SEPARATOR}{minor}")
            }
            (EVENT_PAYMENT_PAID, _, _) => payment_id.to_string(),
            _ => format!(
                "{payment_id}{STATUS_EVENT_SEPARATOR}{}",
                payment["status"].as_str().unwrap_or("unknown")
            ),
        };
        json!({
            "id": event_id,
            "event_type": event_type,
            "data": payment,
        })
    }

    /// Turn a Mollie webhook body into the JSON event shape the engine reads.
    ///
    /// This is where "verify by fetching" happens: the id is taken from the
    /// body, the payment is read back over an authenticated call, and what the
    /// API says is what the engine acts on. Nothing from the request body
    /// survives into the event except the identifier used to look it up.
    pub async fn resolve_webhook(&self, raw: &[u8]) -> Result<serde_json::Value> {
        let payment_id = Self::payment_id_from_webhook(raw).ok_or_else(|| {
            Error::ValidationError(
                "Mollie webhook carried no payment id. The body is \
                 form-encoded (`id=tr_…`), not JSON."
                    .to_string(),
            )
        })?;

        let payment = self.fetch_payment(&payment_id).await?;
        let payment = self.with_subscription_metadata(payment).await?;

        // Shaped like the other providers' payloads so the handler's extractors
        // have somewhere to look: a top-level id and event type, and the
        // resource under `data`.
        //
        // The event id is the payment id, NOT a per-delivery id — Mollie has no
        // such thing. That makes the idempotency guard do exactly the right
        // work: Mollie calls the same webhook again on every status change, and
        // a licence must be minted once for the payment, not once per call.
        Ok(Self::event_from_payment(&payment_id, payment))
    }
}

#[async_trait]
impl PaymentProviderTrait for MollieProvider {
    async fn create_subscription(
        &self,
        _customer_id: &str,
        _price_id: &str,
        _metadata: Option<serde_json::Value>,
    ) -> Result<SubscriptionData> {
        // A Mollie subscription needs a valid MANDATE, and a mandate only
        // exists after a `first`-sequence payment has been completed by the
        // customer. So it cannot be created from customer + price in one call,
        // and pretending otherwise would POST to an endpoint that refuses.
        // Subscriptions ARE sold here — through a recurring checkout, whose paid
        // first payment the webhook subscribes; see
        // `subscribe_after_first_payment`.
        Err(Error::InternalError(
            "Mollie subscriptions require a mandate obtained from a completed \
             first payment; they cannot be created directly from a customer and \
             a price. Open a recurring checkout instead: the subscription is \
             created when its first payment is paid."
                .to_string(),
        ))
    }

    /// The customer a recurring checkout is opened for: `existing` when Mollie
    /// still has it, a new one otherwise.
    ///
    /// A customer deleted at Mollie answers 404 or 410 (the second is Mollie's
    /// documented code for a deleted v2 object), and is replaced; any other
    /// failure is an error, because creating a second customer for a buyer
    /// whose first one merely could not be read splits their mandates.
    async fn checkout_customer(
        &self,
        existing: Option<&str>,
        params: &CheckoutParams,
    ) -> Result<Option<String>> {
        if params.one_off {
            return Ok(None);
        }
        if let Some(existing) = existing.filter(|c| c.starts_with("cst_")) {
            let (status, payload) = self
                .call(
                    reqwest::Method::GET,
                    format!(
                        "{}/customers/{}",
                        self.base_url,
                        encode_path_segment(existing)
                    ),
                    None,
                )
                .await?;
            if status.is_success() {
                return Ok(Some(existing.to_string()));
            }
            if status != reqwest::StatusCode::NOT_FOUND && status != reqwest::StatusCode::GONE {
                return Err(Self::refusal(status, &payload));
            }
            info!("Mollie customer {existing} no longer exists; creating another");
        }
        Ok(Some(self.create_customer(params).await?))
    }

    /// Subscribe the customer whose `first` payment was just read back as paid.
    ///
    /// Called by the engine once the purchase has been resolved and before the
    /// licence is written, so the licence carries the subscription's reference
    /// the way a licence sold through any other provider does — that reference
    /// is how every later `recurring` payment finds the licence it renews.
    /// Mollie's first charge is one full period away, so a fulfilment that
    /// fails here is retried long before anyone is charged again.
    ///
    /// **Idempotent.** The customer's subscriptions are searched for one
    /// created from this payment before anything is created. The description
    /// also names the payment: Mollie requires a description to be unique
    /// among a customer's active subscriptions
    /// (<https://docs.mollie.com/reference/create-subscription>), so two
    /// deliveries racing each other should not both succeed — the docs do not
    /// state the refusal's status, so any refusal is followed by a second
    /// look, which finds the winner's subscription.
    ///
    /// `None` for anything that is not a paid `first` payment: a one-off sale,
    /// and a `recurring` payment, which already names its subscription.
    async fn subscribe_after_first_payment(
        &self,
        event: &WebhookEvent,
        billing_interval: Option<&str>,
    ) -> Result<Option<String>> {
        let payment = &event.data;
        if payment["sequenceType"].as_str() != Some("first")
            || Self::classify(payment) != EVENT_PAYMENT_PAID
        {
            return Ok(None);
        }
        let payment_id = payment["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::ValidationError("Mollie first payment has no id".into()))?;
        let customer = payment["customerId"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::ValidationError(format!(
                    "Mollie first payment {payment_id} names no customer; there is no \
                     mandate to subscribe"
                ))
            })?;

        if let Some(existing) = self.subscription_created_from(customer, payment_id).await? {
            debug!("Mollie payment {payment_id} already subscribed {customer}/{existing}");
            return Ok(Some(subscription_ref(customer, &existing)));
        }

        let months = billing_interval
            .and_then(months_per_period)
            .ok_or_else(|| {
                Error::ValidationError(format!(
                    "Mollie payment {payment_id} opened a subscription, and its price \
                     mapping states no cadence this engine can renew ({billing_interval:?}); \
                     map the price as \"month\" or \"year\""
                ))
            })?;
        let webhook_url = self.webhook_url()?;
        // One period after today: the first payment paid for the period that
        // starts now, so the subscription's first charge is the second period.
        let start = chrono::Utc::now()
            .date_naive()
            .checked_add_months(chrono::Months::new(months))
            .ok_or_else(|| Error::InternalError("subscription start date overflows".into()))?;

        // Carried on to every payment the subscription opens, so a renewal
        // says what it renews. Only our own keys: Mollie caps metadata at one
        // kilobyte, and a gateway's free-form keys could push it over.
        let mut metadata = serde_json::Map::new();
        if let Some(stamped) = payment["metadata"].as_object() {
            for (key, value) in stamped {
                if key.starts_with("sawabona_") || key == "seats" {
                    metadata.insert(key.clone(), value.clone());
                }
            }
        }
        metadata.insert(FIRST_PAYMENT_METADATA_KEY.to_string(), json!(payment_id));
        metadata.insert(INTERVAL_METADATA_KEY.to_string(), json!(billing_interval));

        let body = json!({
            // The amount the customer agreed to on the first payment, seats
            // included, in the shape Mollie stated it.
            "amount": {
                "currency": payment["amount"]["currency"],
                "value": payment["amount"]["value"],
            },
            "interval": mollie_interval(months),
            "startDate": start.format("%Y-%m-%d").to_string(),
            // Unique per subscription: Mollie requires that per customer, and
            // naming the first payment is what makes a racing duplicate fail.
            "description": format!(
                "{} ({payment_id})",
                payment["description"].as_str().unwrap_or("Subscription")
            ),
            "webhookUrl": webhook_url,
            "metadata": metadata,
        });

        let (status, created) = self
            .call(
                reqwest::Method::POST,
                format!(
                    "{}/customers/{}/subscriptions",
                    self.base_url,
                    encode_path_segment(customer)
                ),
                Some(&body),
            )
            .await?;
        if status.is_success() {
            let id = created["id"]
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    Error::PaymentProviderError(
                        "Mollie created a subscription and returned no id".into(),
                    )
                })?;
            info!("Mollie payment {payment_id} subscribed {customer}/{id}");
            return Ok(Some(subscription_ref(customer, id)));
        }
        // A delivery racing this one may have created it first — Mollie then
        // refuses this one for its duplicate description. Look again before
        // calling it a failure.
        if let Some(existing) = self.subscription_created_from(customer, payment_id).await? {
            return Ok(Some(subscription_ref(customer, &existing)));
        }
        Err(Self::refusal(status, &created))
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            hosted_checkout: true,
            // Both a period paid once and a subscription: a recurring checkout
            // opens a `first` payment, and the webhook subscribes it.
            one_off_checkout: true,
            // Mollie offers no hosted page where a customer manages what they
            // pay for. A customer cancels through the product, which calls
            // `cancel_subscription`.
            billing_portal: false,
            // A Mollie payment states when it was paid, not what period it
            // covers — there is no paid-through date on the payload. A renewal
            // therefore extends from the cadence pinned on the price mapping.
            states_period_end: false,
            mobile_money: false,
            // No price object: a payment is opened with an amount and a
            // currency, so the mapping has to state them.
            owns_prices: false,
            // Same as the other provider with no price objects: the identifier
            // is a name the seller chooses, not something to copy.
            price_id_example: "starter-monthly",
            // Mollie emails the MERCHANT, not the buyer. Assume nothing is sent
            // to the customer, so the gateway sends its own.
            emails_receipt: false,
            // `PATCH` on a subscription changes the amount the NEXT payment
            // charges, and the price identifier it is stamped with. The engine
            // learns a plan from what a payment pays for, so the licence moves
            // when that payment is paid — see `change_subscription_plan`.
            changes_plan_in_place: true,
            // Nothing is invoiced for the difference: Mollie has no proration,
            // so every move, up or down, lands at renewal.
            bills_plan_change_now: false,
            // Subscriptions are a fixed amount decided when they are created;
            // an extra charge is a separate payment, not a metered line.
            meters_usage: false,
            // Cancelling stops the payments and announces nothing, so the
            // customer keeps the period already paid for.
            cancels_at_period_end: true,
            // A cancelled subscription cannot be revived, but the mandate
            // outlives it: a new one starting on the paid-through date is the
            // same renewal the customer had. See `resume_subscription`.
            resumes_cancellation: true,
            // Mollie has no suspended state: a recurring payment that fails
            // simply fails, and the subscription stays as it was.
            reactivates_suspended: false,
        }
    }

    fn is_test_mode(&self) -> Option<bool> {
        // Mollie keys are `test_…` / `live_…`, and the SAME base URL serves
        // both — which makes the key the only signal there is. Getting this
        // wrong stamps a test payment as a live licence.
        let key = self.config.api_key.trim();
        if key.starts_with("test_") {
            Some(true)
        } else if key.starts_with("live_") {
            Some(false)
        } else {
            None
        }
    }

    fn can_verify_credentials(&self) -> bool {
        true
    }

    /// Prove the key before anything is stored against it.
    ///
    /// `/methods` is the cheapest authenticated read Mollie offers: it needs a
    /// valid key and touches no payment. A wrong or revoked key answers 401
    /// here, which is a thing an operator fixes in the minute they paste it and
    /// cannot fix once a customer is standing at a checkout that will not open.
    async fn verify_credentials(&self) -> Result<()> {
        let resp = self
            .client
            .get(format!("{}/methods", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Mollie", e))?;

        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let payload: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        Err(hosted::refuse(
            "Mollie",
            status,
            &payload,
            &[&["detail"], &["title"]],
        ))
    }

    /// Nothing to register — and that is the honest answer, not a shortcut.
    ///
    /// **Mollie has no account-level webhook.** Every other provider we ship
    /// keeps a list of destinations you register once; Mollie is told
    /// `webhookUrl` on each individual payment, which
    /// [`Self::create_checkout_session`] already sends from the configuration.
    ///
    /// So there is no endpoint to create, nothing to be duplicated, and no
    /// secret to capture — Mollie signs nothing and is verified by reading the
    /// payment back instead. Answering `AlreadyPresent` says exactly that: the
    /// caller has no human step to report.
    ///
    /// The one thing that must be true is that the stored `notification_url` IS
    /// the URL passed here, which is checked rather than assumed — a
    /// configuration pointing somewhere else would take money and report it to
    /// the wrong engine.
    // `remove_webhook_endpoint` is deliberately NOT implemented here, and the
    // trait's `Ok(false)` is the true answer rather than a gap: Mollie
    // registers nothing remotely. It is told its callback on every single
    // payment, so there is no endpoint object anywhere to take back.
    async fn ensure_webhook_endpoint(
        &self,
        url: &str,
        _events: &[&str],
    ) -> Result<WebhookEndpointState> {
        match self.config.notification_url.as_deref().map(str::trim) {
            Some(configured) if configured == url => Ok(WebhookEndpointState::AlreadyPresent),
            Some(configured) if !configured.is_empty() => Err(Error::ValidationError(format!(
                "Mollie is told where to call back on every payment, and this \
                 configuration states {configured:?} rather than {url:?}. Payments \
                 would be reported to the wrong engine."
            ))),
            _ => Err(Error::ValidationError(
                "Mollie is told where to call back on every payment and no \
                 notification_url is configured. Store one — without it a payment \
                 succeeds and no licence is ever issued."
                    .to_string(),
            )),
        }
    }

    /// Open the payment a buyer completes on Mollie's page.
    ///
    /// A prepaid period is a `oneoff` payment. A subscription is the first
    /// half of Mollie's two-step flow: a Mollie customer, and a `first`
    /// payment for them that establishes the mandate. The second half — the
    /// subscription itself — is created when that payment is read back as paid
    /// (see `subscribe_after_first_payment`), because only then does a mandate
    /// exist to charge against.
    async fn create_checkout_session(&self, params: &CheckoutParams) -> Result<CheckoutSession> {
        let total_minor = hosted::total_minor(params)?;
        let currency = params
            .currency
            .clone()
            .unwrap_or_else(|| "EUR".to_string())
            .to_uppercase();
        // `first` establishes the mandate a subscription is charged against.
        let sequence_type = if params.one_off { "oneoff" } else { "first" };

        let mut body = json!({
            // Decimal string, not minor units. This is the opposite shape from
            // PayPal, and sending `1250` here charges twelve hundred and
            // fifty euros instead of twelve fifty.
            // By the currency's exponent: 1000 JPY is "1000", not "10.00".
            "amount": {"currency": currency, "value": hosted::major_units_for(total_minor, &currency)},
            // Required, and it is what the buyer sees on their bank statement —
            // so it names the product, not our internal reference.
            "description": params
                .metadata
                .get("product_name")
                .cloned()
                .unwrap_or_else(|| format!("Licence {}", params.price_id)),
            "redirectUrl": params.success_url,
            "cancelUrl": params.cancel_url,
            "metadata": hosted::stamped_metadata(params),
            "sequenceType": sequence_type,
        });

        // Where Mollie calls back. Unlike the providers that learn this from
        // their own dashboard, Mollie is told per payment — so a deployment
        // that has not configured it would take money and never hear about it.
        // Refuse instead, before a customer is created.
        body["webhookUrl"] = json!(self.webhook_url()?);

        // The engine's own key is not Mollie's business.
        if let Some(metadata) = body["metadata"].as_object_mut() {
            metadata.remove(PROVIDER_CUSTOMER_METADATA_KEY);
        }

        // A mandate belongs to a customer, so a `first` payment needs one:
        // the one the engine resolved through `checkout_customer`, or a new
        // one for a caller that did not ask.
        if !params.one_off {
            let customer = match params
                .metadata
                .get(PROVIDER_CUSTOMER_METADATA_KEY)
                .filter(|c| c.starts_with("cst_"))
            {
                Some(customer) => customer.clone(),
                None => self.create_customer(params).await?,
            };
            body["customerId"] = json!(customer);
        }

        let (status, payload) = self
            .call(
                reqwest::Method::POST,
                format!("{}/payments", self.base_url),
                Some(&body),
            )
            .await?;

        if !status.is_success() {
            return Err(Self::refusal(status, &payload));
        }

        let url = hosted::hosted_url(&payload, &["_links", "checkout", "href"], "Mollie")?;

        Ok(CheckoutSession {
            id: payload["id"].as_str().unwrap_or_default().to_string(),
            url,
        })
    }

    async fn payment_receipt(&self, payment_ref: &str) -> Result<Option<PaymentReceipt>> {
        // A reference Mollie does not know is `None`. Anything else that failed
        // is an error: `None` reads as "no amount" to the refund path, which
        // treats it as partial, so an outage used to keep a fully refunded
        // licence valid and acknowledge the event for good.
        let (status, payment) = self.fetch_payment_raw(payment_ref).await?;
        if !status.is_success() {
            if hosted::payment_is_absent(status) {
                return Ok(None);
            }
            return Err(hosted::payment_unreadable("Mollie", payment_ref, status));
        }

        let currency = payment["amount"]["currency"]
            .as_str()
            .unwrap_or("EUR")
            .to_uppercase();
        // Back to minor units: the rest of the engine counts in them, and the
        // provider states a decimal string.
        let amount = minor_units_of(&payment["amount"]).unwrap_or(0);

        Ok(Some(PaymentReceipt {
            // No hosted receipt document for a payment; the gateway renders its
            // own from these facts.
            receipt_url: None,
            receipt_number: payment["id"].as_str().map(str::to_string),
            amount,
            currency,
            paid_at: payment["paidAt"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.timestamp()),
            // "ideal", "creditcard", "bancontact", "paypal" — the line a buyer
            // scans to recognise which payment of theirs this was.
            method: payment["method"].as_str().map(str::to_string),
        }))
    }

    /// Stop a subscription renewing.
    ///
    /// `subscription_id` is the engine's reference, `cst_…/sub_…` — see
    /// [`subscription_ref`]. A subscription that is already cancelled counts
    /// as cancelled: the caller asked for a state, and it holds.
    ///
    /// **Mollie sends no webhook when a subscription is cancelled**, here or
    /// in its dashboard. Nothing in the engine is cut off by a cancellation,
    /// then: the subscription simply opens no more payments, so the licence is
    /// not extended again and expires at the end of the period already paid
    /// for (plus the engine's renewal grace).
    async fn cancel_subscription(&self, subscription_id: &str) -> Result<SubscriptionData> {
        let (customer, subscription) =
            split_subscription_ref(subscription_id).ok_or_else(|| {
                Error::ValidationError(format!(
                    "{subscription_id:?} is not a Mollie subscription reference; expected \
                 \"cst_…/sub_…\""
                ))
            })?;
        let url = self.subscription_url(customer, subscription);
        let (status, payload) = self
            .call(reqwest::Method::DELETE, url.clone(), None)
            .await?;
        if status.is_success() {
            return Ok(Self::subscription_data(subscription_id, customer, payload));
        }
        // Mollie refuses to cancel what is already cancelled. Read it back to
        // tell that apart from a refusal that left it running.
        let (read, current) = self.call(reqwest::Method::GET, url, None).await?;
        let over = read.is_success()
            && matches!(
                current["status"].as_str(),
                Some("canceled") | Some("completed")
            );
        if over || read == reqwest::StatusCode::GONE {
            debug!("Mollie subscription {subscription_id} was already cancelled");
            let mut current = current;
            if current.is_null() {
                current = json!({"status": "canceled"});
            }
            return Ok(Self::subscription_data(subscription_id, customer, current));
        }
        Err(Self::refusal(status, &payload))
    }

    async fn subscription_state(&self, subscription_id: &str) -> Result<SubscriptionData> {
        let (customer, subscription) = mollie_ref(subscription_id)?;
        let current = self.fetch_subscription(customer, subscription).await?;
        Ok(Self::subscription_data(subscription_id, customer, current))
    }

    /// Stop the renewals; the period already paid for is the customer's.
    ///
    /// Mollie's own cancellation is exactly this — it opens no further payment
    /// and announces nothing. What it does not return is the paid-through
    /// date, which a cancelled subscription no longer states, so it is read
    /// BEFORE cancelling: that is the day the licence must end.
    async fn cancel_subscription_at_period_end(
        &self,
        subscription_id: &str,
    ) -> Result<SubscriptionData> {
        let (customer, subscription) = mollie_ref(subscription_id)?;
        let before = self.fetch_subscription(customer, subscription).await?;
        let paid_through = next_payment_date(&before);
        let mut cancelled = self.cancel_subscription(subscription_id).await?;
        if let Some(end) = paid_through {
            cancelled.current_period_end = end;
        }
        cancelled.cancel_at_period_end = true;
        Ok(cancelled)
    }

    /// Renew again, as if the customer had never cancelled.
    ///
    /// **A new subscription on the same mandate.** Mollie cannot revive a
    /// cancelled subscription, but the mandate the first payment established
    /// is still valid; a subscription created against it, with the same
    /// amount, cadence and metadata and starting on `paid_through`, charges
    /// the customer on the day the old one would have. The engine re-links the
    /// licence to the reference this returns.
    ///
    /// Idempotent: a subscription already resumed from this one is returned
    /// rather than created twice, and a subscription still running is
    /// returned as it is.
    async fn resume_subscription(
        &self,
        subscription_id: &str,
        paid_through: chrono::DateTime<chrono::Utc>,
    ) -> Result<SubscriptionData> {
        let (customer, subscription) = mollie_ref(subscription_id)?;
        let old = self.fetch_subscription(customer, subscription).await?;
        if !matches!(old["status"].as_str(), Some("canceled") | Some("completed")) {
            return Ok(Self::subscription_data(subscription_id, customer, old));
        }
        if let Some(resumed) = self
            .subscription_stamped(customer, RESUMED_FROM_METADATA_KEY, subscription)
            .await?
        {
            let current = self.fetch_subscription(customer, &resumed).await?;
            return Ok(Self::subscription_data(
                &subscription_ref(customer, &resumed),
                customer,
                current,
            ));
        }
        let start = paid_through.date_naive();
        if start < chrono::Utc::now().date_naive() {
            return Err(Error::ValidationError(format!(
                "the period subscription {subscription_id} paid for ended on {start}; \
                 there is nothing left to resume — buy the plan again"
            )));
        }

        let mut metadata = old["metadata"].as_object().cloned().unwrap_or_default();
        // The first payment belongs to the old subscription. Stamped here too,
        // a redelivery of that payment would find this one and re-link the
        // licence to it a second time.
        metadata.remove(FIRST_PAYMENT_METADATA_KEY);
        metadata.insert(RESUMED_FROM_METADATA_KEY.to_string(), json!(subscription));

        let body = json!({
            "amount": old["amount"],
            "interval": old["interval"],
            "startDate": start.format("%Y-%m-%d").to_string(),
            // Unique per customer, which Mollie requires.
            "description": format!(
                "{} (resumed {subscription})",
                old["description"].as_str().unwrap_or("Subscription")
            ),
            "webhookUrl": self.webhook_url()?,
            "metadata": metadata,
        });
        let (status, created) = self
            .call(
                reqwest::Method::POST,
                format!(
                    "{}/customers/{}/subscriptions",
                    self.base_url,
                    encode_path_segment(customer)
                ),
                Some(&body),
            )
            .await?;
        if !status.is_success() {
            // A racing resume may have won; Mollie then refuses this one for
            // its duplicate description.
            if let Some(resumed) = self
                .subscription_stamped(customer, RESUMED_FROM_METADATA_KEY, subscription)
                .await?
            {
                let current = self.fetch_subscription(customer, &resumed).await?;
                return Ok(Self::subscription_data(
                    &subscription_ref(customer, &resumed),
                    customer,
                    current,
                ));
            }
            return Err(Self::refusal(status, &created));
        }
        let id = created["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::PaymentProviderError(
                    "Mollie created a subscription and returned no id".into(),
                )
            })?
            .to_string();
        info!("Mollie subscription {subscription_id} resumed as {customer}/{id}");
        Ok(Self::subscription_data(
            &subscription_ref(customer, &id),
            customer,
            created,
        ))
    }

    /// Change what the next payment charges, and what it is stamped as.
    ///
    /// **At renewal, whichever way it goes.** Mollie has no proration and
    /// raises no invoice for a difference; `proration` is therefore not
    /// honoured, and the capability says so (`bills_plan_change_now: false`).
    /// The next recurring payment carries the new price identifier, and the
    /// engine moves the licence when that payment is paid — the same path a
    /// renewal on any provider takes.
    ///
    /// **Same cadence and currency only.** Changing the interval moves the
    /// next payment date, and changing the currency is a different price list;
    /// both are a new subscription, not this.
    async fn change_subscription_plan(
        &self,
        subscription_id: &str,
        offer: &PlanOffer,
        _proration: Proration,
    ) -> Result<SubscriptionData> {
        let (customer, subscription) = mollie_ref(subscription_id)?;
        let current = self.fetch_subscription(customer, subscription).await?;
        if current["status"].as_str() != Some("active") {
            return Err(Error::ValidationError(format!(
                "subscription {subscription_id} is {}; only an active subscription changes plan",
                current["status"].as_str().unwrap_or("unknown")
            )));
        }
        if current["metadata"][hosted::PLAN_METADATA_KEY].as_str() == Some(offer.price_id.as_str())
        {
            return Ok(Self::subscription_data(subscription_id, customer, current));
        }
        let wanted = months_per_period(&offer.billing_interval);
        let running = current["interval"]
            .as_str()
            .and_then(months_of_mollie_interval);
        if wanted.is_none() || wanted != running {
            return Err(Error::ValidationError(format!(
                "Mollie moves a subscription onto another plan at the same cadence; \
                 {} is billed {:?} and this one every {}",
                offer.price_id,
                offer.billing_interval,
                current["interval"].as_str().unwrap_or("unknown period")
            )));
        }
        let currency = current["amount"]["currency"]
            .as_str()
            .unwrap_or("EUR")
            .to_uppercase();
        if offer
            .currency
            .as_deref()
            .is_some_and(|c| !c.eq_ignore_ascii_case(&currency))
        {
            return Err(Error::ValidationError(format!(
                "{} is priced in {:?} and this subscription in {currency}",
                offer.price_id, offer.currency
            )));
        }
        let unit = offer.unit_amount.ok_or_else(|| {
            Error::ValidationError(format!(
                "{} states no amount; Mollie is told what to charge, so the price \
                 mapping must carry one",
                offer.price_id
            ))
        })?;
        let seats = current["metadata"]["seats"]
            .as_str()
            .and_then(|s| s.parse::<i64>().ok())
            .or_else(|| current["metadata"]["seats"].as_i64())
            .filter(|s| *s > 0)
            .unwrap_or(1);
        let total = unit
            .checked_mul(seats)
            .ok_or_else(|| Error::ValidationError(format!("{seats} seats of {unit} overflows")))?;

        let mut metadata = current["metadata"].as_object().cloned().unwrap_or_default();
        metadata.insert(hosted::PLAN_METADATA_KEY.to_string(), json!(offer.price_id));
        let body = json!({
            "amount": {
                "currency": currency,
                "value": hosted::major_units_for(total, &currency),
            },
            "metadata": metadata,
        });
        let (status, updated) = self
            .call(
                reqwest::Method::PATCH,
                self.subscription_url(customer, subscription),
                Some(&body),
            )
            .await?;
        if !status.is_success() {
            return Err(Self::refusal(status, &updated));
        }
        info!(
            "Mollie subscription {subscription_id} moves to {} at its next payment",
            offer.price_id
        );
        Ok(Self::subscription_data(subscription_id, customer, updated))
    }

    /// The customer half of a `cst_…/sub_…` reference.
    async fn customer_for_subscription(&self, subscription_id: &str) -> Result<String> {
        split_subscription_ref(subscription_id)
            .map(|(customer, _)| customer.to_string())
            .ok_or_else(|| {
                Error::ValidationError(format!(
                    "{subscription_id:?} is not a Mollie subscription reference"
                ))
            })
    }

    async fn update_subscription(
        &self,
        subscription_id: &str,
        _metadata: Option<serde_json::Value>,
    ) -> Result<SubscriptionData> {
        // See `changes_plan_in_place`: a change of plan at Mollie is a
        // cancellation and a new subscription, which this must not pretend to
        // be.
        Err(Error::InternalError(format!(
            "Mollie subscriptions are not updated in place by this engine \
             (subscription {subscription_id}); cancel it and subscribe again"
        )))
    }

    /// Mollie sends no signature. See the module docs.
    ///
    /// `payload` is the raw form body and `_signature` is unused — there is no
    /// header to check. Authenticity comes from reading the payment back over
    /// an authenticated call, which is what this does: a body naming a payment
    /// Mollie will not return to our credentials is not a Mollie webhook.
    async fn verify_webhook(&self, payload: &[u8], _signature: &str) -> Result<bool> {
        debug!("Verifying mollie webhook by reading the payment back");

        let Some(payment_id) = Self::payment_id_from_webhook(payload) else {
            return Ok(false);
        };
        match self.fetch_payment(&payment_id).await {
            Ok(_) => Ok(true),
            // Mollie not answering says nothing about the body: an outage, so
            // the handler answers 503 and Mollie calls again.
            Err(Error::PaymentProviderError(outage)) => Err(Error::PaymentProviderError(outage)),
            // A payment we cannot read is a payment we will not act on. This
            // is deliberately not an error: a forged body should be rejected,
            // not raised as an outage.
            Err(_) => Ok(false),
        }
    }

    /// Form-encoded in, canonical JSON out. See [`Self::resolve_webhook`].
    ///
    /// This fetches the payment, and so does `verify_webhook` just before it —
    /// two reads per delivery. That is deliberate: each method is then
    /// independently correct, `verify_webhook` can answer "not a real webhook"
    /// with a 401 rather than a decode failure, and the cost is one extra GET
    /// on an event that happens a handful of times per payment.
    async fn decode_webhook(&self, body: &[u8]) -> Result<serde_json::Value> {
        self.resolve_webhook(body).await
    }

    async fn process_webhook(&self, payload: serde_json::Value) -> Result<WebhookEvent> {
        debug!("Processing mollie webhook");

        // `payload` is what `resolve_webhook` produced — the payment as Mollie
        // states it, not as the caller claimed it.
        let data = payload
            .get("data")
            .cloned()
            .unwrap_or_else(|| payload.clone());

        // A `recurring` payment names its subscription, and the engine finds
        // the licence it renews by the reference the licence was sold under —
        // which carries the customer too. A `first` payment names none yet:
        // its subscription is created after it is paid.
        let subscription_id = match (data["customerId"].as_str(), data["subscriptionId"].as_str()) {
            (Some(customer), Some(subscription)) if !subscription.is_empty() => {
                Some(subscription_ref(customer, subscription))
            }
            _ => None,
        };

        Ok(WebhookEvent {
            event_id: payload["id"].as_str().unwrap_or("").to_string(),
            event_type: payload["event_type"].as_str().unwrap_or("").to_string(),
            provider: PaymentProvider::Mollie,
            subscription_id,
            customer_id: data["customerId"].as_str().map(str::to_string),
            timestamp: chrono::Utc::now(),
            data,
        })
    }

    async fn get_health(&self) -> Result<HealthStatus> {
        // `/methods` is the cheapest authenticated read Mollie offers: it needs
        // the key to be valid but touches no payment.
        let response = self
            .client
            .get(format!("{}/methods", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await;

        let (healthy, message) = match response {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    (true, "Mollie API is healthy".to_string())
                } else {
                    let body = resp.text().await.unwrap_or_default();
                    let snippet: String = body.chars().take(200).collect();
                    (
                        false,
                        format!("Mollie API returned {}: {}", status, snippet),
                    )
                }
            }
            Err(e) => (false, format!("Mollie API is unreachable: {}", e)),
        };

        Ok(HealthStatus {
            provider: PaymentProvider::Mollie,
            healthy,
            message,
            checked_at: chrono::Utc::now(),
        })
    }

    async fn sync_webhook(&self, event_id: &str) -> Result<WebhookEvent> {
        // Mollie supplies only a payment ID. We synthesise stable suffixes for
        // non-final statuses and reversals so each later fact can be replayed
        // independently; strip any such suffix before reading the payment.
        let payment_id = event_id
            .split_once(REFUND_EVENT_SEPARATOR)
            .or_else(|| event_id.split_once(CHARGEBACK_EVENT_SEPARATOR))
            .or_else(|| event_id.split_once(STATUS_EVENT_SEPARATOR))
            .map_or(event_id, |(payment, _)| payment);
        let payment = self.fetch_payment(payment_id).await?;
        let payment = self.with_subscription_metadata(payment).await?;
        self.process_webhook(Self::event_from_payment(payment_id, payment))
            .await
    }

    async fn verify_payment(&self, subscription_id: &str) -> Result<SubscriptionData> {
        // A subscription reference reads the subscription; anything else is
        // the payment a prepaid period was bought with.
        if let Some((customer, subscription)) = split_subscription_ref(subscription_id) {
            let current = self.fetch_subscription(customer, subscription).await?;
            return Ok(Self::subscription_data(subscription_id, customer, current));
        }
        let payment = self.fetch_payment(subscription_id).await?;
        let status = match payment["status"].as_str() {
            Some("paid") => SubscriptionStatus::Active,
            Some("canceled") => SubscriptionStatus::Canceled,
            Some("failed") | Some("expired") => SubscriptionStatus::Unpaid,
            _ => SubscriptionStatus::Incomplete,
        };

        Ok(SubscriptionData {
            provider_subscription_id: subscription_id.to_string(),
            customer_id: payment["customerId"].as_str().unwrap_or("").to_string(),
            status,
            current_period_start: chrono::Utc::now(),
            current_period_end: chrono::Utc::now(),
            cancel_at_period_end: false,
            metadata: payment,
        })
    }
}

/// `"12.50"` → `1250`. The inverse of [`hosted::major_units`].
///
/// Returns `None` rather than a wrong number on anything unexpected: a receipt
/// that says zero is visibly wrong, and one that silently drops a decimal place
/// is not.
fn minor_units(value: &str) -> Option<i64> {
    let (whole, frac) = value.split_once('.').unwrap_or((value, "0"));
    let whole: i64 = whole.trim().parse().ok()?;
    // Mollie states two decimals for every currency it settles in; a third
    // would mean a currency this conversion does not model.
    let frac: i64 = match frac.len() {
        1 => frac.parse::<i64>().ok()? * 10,
        2 => frac.parse().ok()?,
        _ => return None,
    };
    Some(whole.abs().checked_mul(100)?.checked_add(frac)? * whole.signum().max(0).max(1))
}

/// A Mollie `{currency, value}` amount in the engine's minor units.
///
/// Mollie writes a currency with no minor unit (JPY) without decimals —
/// `"1000"` is a thousand yen, which the engine also counts as 1000. Read
/// through the two-decimal rule it became 100000.
fn minor_units_of(amount: &serde_json::Value) -> Option<i64> {
    let value = amount["value"].as_str()?;
    let currency = amount["currency"].as_str().unwrap_or("");
    if hosted::zero_decimal_currency(currency) {
        let (whole, frac) = value.split_once('.').unwrap_or((value, ""));
        if !frac.bytes().all(|b| b == b'0') {
            return None;
        }
        return whole.trim().parse().ok();
    }
    minor_units(value)
}

/// Percent-encode a path segment built from a provider identifier.
fn encode_path_segment(s: &str) -> String {
    s.chars()
        .flat_map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' | '~' => vec![c],
            _ => format!("%{:02X}", c as u32).chars().collect(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    fn test_config(base_url: String) -> ProviderConfig {
        ProviderConfig {
            enabled: true,
            api_key: "test_abc123".to_string(),
            webhook_secret: None,
            test_mode: true,
            merchant_account: None,
            base_url: Some(base_url),
            notification_url: Some("https://engine.test/api/v1/webhooks/mollie".to_string()),
        }
    }

    fn checkout_params() -> CheckoutParams {
        let mut metadata = std::collections::BTreeMap::new();
        metadata.insert("sawabona_tenant".to_string(), "acme".to_string());
        metadata.insert("product_name".to_string(), "Widget Pro".to_string());
        CheckoutParams {
            price_id: "prepaid_90d".to_string(),
            success_url: "https://example.test/ok".to_string(),
            cancel_url: "https://example.test/no".to_string(),
            metadata,
            checkout_page_url: None,
            one_off: true,
            seats: 1,
            amount_minor: Some(1250),
            currency: Some("EUR".to_string()),
        }
    }

    async fn mock_create(server: &MockServer, status: u16, body: serde_json::Value) {
        Mock::given(method("POST"))
            .and(path("/payments"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_checkout_sends_a_decimal_string_not_minor_units() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        mock_create(
            &server,
            201,
            json!({
                "id": "tr_abc",
                "_links": {"checkout": {"href": "https://pay.mollie.test/tr_abc"}}
            }),
        )
        .await;

        let session = provider
            .create_checkout_session(&checkout_params())
            .await
            .unwrap();
        assert_eq!(session.id, "tr_abc");
        assert_eq!(session.url, "https://pay.mollie.test/tr_abc");

        let sent: serde_json::Value =
            serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
        // The opposite shape from PayPal. `1250` here would charge twelve
        // hundred and fifty euros.
        assert_eq!(sent["amount"]["value"], "12.50");
        assert_eq!(sent["amount"]["currency"], "EUR");
        assert_eq!(sent["sequenceType"], "oneoff");
        // What the buyer reads on their bank statement.
        assert_eq!(sent["description"], "Widget Pro");
        assert_eq!(sent["metadata"]["sawabona_plan_id"], "prepaid_90d");
        // Mollie is told where to call back on every payment.
        assert_eq!(
            sent["webhookUrl"],
            "https://engine.test/api/v1/webhooks/mollie"
        );
    }

    #[tokio::test]
    async fn seats_multiply_the_charge() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        mock_create(
            &server,
            201,
            json!({"id": "tr_abc", "_links": {"checkout": {"href": "https://pay.test/x"}}}),
        )
        .await;

        let mut params = checkout_params();
        params.seats = 3;
        provider.create_checkout_session(&params).await.unwrap();

        let sent: serde_json::Value =
            serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
        assert_eq!(sent["amount"]["value"], "37.50");
    }

    #[tokio::test]
    async fn a_prepaid_period_is_a_oneoff_payment_with_no_customer() {
        // Unchanged by recurring billing: one request, no customer, no mandate.
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        mock_create(
            &server,
            201,
            json!({"id": "tr_one", "_links": {"checkout": {"href": "https://pay.test/x"}}}),
        )
        .await;

        provider
            .create_checkout_session(&checkout_params())
            .await
            .unwrap();

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 1, "a prepaid period creates no customer");
        let sent: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(sent["sequenceType"], "oneoff");
        assert!(sent.get("customerId").is_none(), "{sent}");
    }

    #[tokio::test]
    async fn a_subscription_opens_a_first_payment_for_a_new_customer() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("POST"))
            .and(path("/customers"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "cst_new"})))
            .expect(1)
            .mount(&server)
            .await;
        mock_create(
            &server,
            201,
            json!({"id": "tr_first", "_links": {"checkout": {"href": "https://pay.test/f"}}}),
        )
        .await;

        let mut params = checkout_params();
        params.one_off = false;
        params.price_id = "pro-monthly".to_string();
        params.metadata.insert(
            "customer_email".to_string(),
            "buyer@example.test".to_string(),
        );
        let session = provider.create_checkout_session(&params).await.unwrap();
        assert_eq!(session.id, "tr_first");
        assert_eq!(session.url, "https://pay.test/f");

        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        // The customer first: a mandate belongs to one.
        assert_eq!(requests[0].url.path(), "/customers");
        let customer: serde_json::Value = serde_json::from_slice(&requests[0].body).unwrap();
        assert_eq!(customer["email"], "buyer@example.test");
        assert_eq!(customer["metadata"]["sawabona_tenant"], "acme");

        assert_eq!(requests[1].url.path(), "/payments");
        let sent: serde_json::Value = serde_json::from_slice(&requests[1].body).unwrap();
        assert_eq!(sent["sequenceType"], "first");
        assert_eq!(sent["customerId"], "cst_new");
        assert_eq!(sent["amount"]["value"], "12.50");
        assert_eq!(sent["description"], "Widget Pro");
        assert_eq!(sent["redirectUrl"], "https://example.test/ok");
        assert_eq!(
            sent["webhookUrl"],
            "https://engine.test/api/v1/webhooks/mollie"
        );
        // What the webhook attributes the sale by.
        assert_eq!(sent["metadata"]["sawabona_plan_id"], "pro-monthly");
        assert_eq!(sent["metadata"]["sawabona_tenant"], "acme");
        server.verify().await;
    }

    #[tokio::test]
    async fn a_subscription_without_a_callback_creates_no_customer() {
        let server = MockServer::start().await;
        let mut config = test_config(server.uri());
        config.notification_url = None;
        let mut params = checkout_params();
        params.one_off = false;
        let err = MollieProvider::new(config)
            .create_checkout_session(&params)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("notification_url"), "{err}");
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    // ── The subscription, once the first payment is paid ────────────────

    fn first_payment(status: &str) -> serde_json::Value {
        json!({
            "id": "tr_first",
            "status": status,
            "sequenceType": "first",
            "customerId": "cst_1",
            "description": "Widget Pro",
            "amount": {"currency": "EUR", "value": "12.50"},
            "metadata": {
                "sawabona_plan_id": "pro-monthly",
                "sawabona_tenant": "acme",
                "sawabona_intent_id": "8f0c",
                "seats": "1",
                "something_a_gateway_added": "x"
            }
        })
    }

    async fn paid_event(provider: &MollieProvider, payment: serde_json::Value) -> WebhookEvent {
        let id = payment["id"].as_str().unwrap().to_string();
        provider
            .process_webhook(MollieProvider::event_from_payment(&id, payment))
            .await
            .unwrap()
    }

    fn no_subscriptions() -> ResponseTemplate {
        ResponseTemplate::new(200)
            .set_body_json(json!({"count": 0, "_embedded": {"subscriptions": []}}))
    }

    fn one_subscription(first_payment: &str) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(json!({
            "count": 1,
            "_embedded": {"subscriptions": [{
                "id": "sub_1",
                "status": "active",
                "metadata": {FIRST_PAYMENT_METADATA_KEY: first_payment}
            }]}
        }))
    }

    #[tokio::test]
    async fn a_paid_first_payment_is_subscribed_once() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        // Nothing the first time it is asked; the created one afterwards.
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(no_subscriptions())
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(one_subscription("tr_first"))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "sub_1"})))
            .expect(1)
            .mount(&server)
            .await;

        let event = paid_event(&provider, first_payment("paid")).await;
        // A first payment names no subscription yet.
        assert_eq!(event.subscription_id, None);
        let reference = provider
            .subscribe_after_first_payment(&event, Some("month"))
            .await
            .unwrap();
        assert_eq!(reference.as_deref(), Some("cst_1/sub_1"));

        let posted = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.method.as_str() == "POST")
            .unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&posted.body).unwrap();
        assert_eq!(sent["amount"], json!({"currency": "EUR", "value": "12.50"}));
        assert_eq!(sent["interval"], "1 month");
        let next_month = chrono::Utc::now()
            .date_naive()
            .checked_add_months(chrono::Months::new(1))
            .unwrap()
            .format("%Y-%m-%d")
            .to_string();
        assert_eq!(
            sent["startDate"], next_month,
            "the first payment paid for this period"
        );
        assert_eq!(sent["description"], "Widget Pro (tr_first)");
        assert_eq!(
            sent["webhookUrl"],
            "https://engine.test/api/v1/webhooks/mollie"
        );
        assert_eq!(sent["metadata"][FIRST_PAYMENT_METADATA_KEY], "tr_first");
        assert_eq!(sent["metadata"][INTERVAL_METADATA_KEY], "month");
        assert_eq!(sent["metadata"]["sawabona_plan_id"], "pro-monthly");
        assert_eq!(sent["metadata"]["seats"], "1");
        // A gateway's own keys stay off: Mollie caps metadata at 1 kB.
        assert!(sent["metadata"].get("something_a_gateway_added").is_none());

        // A redelivery finds the subscription and creates nothing.
        let again = provider
            .subscribe_after_first_payment(&event, Some("month"))
            .await
            .unwrap();
        assert_eq!(again.as_deref(), Some("cst_1/sub_1"));
        server.verify().await;
    }

    #[tokio::test]
    async fn an_annual_price_subscribes_every_twelve_months() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(no_subscriptions())
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "sub_y"})))
            .mount(&server)
            .await;

        let event = paid_event(&provider, first_payment("paid")).await;
        provider
            .subscribe_after_first_payment(&event, Some("year"))
            .await
            .unwrap();
        let posted = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.method.as_str() == "POST")
            .unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&posted.body).unwrap();
        assert_eq!(sent["interval"], "12 months");
    }

    #[tokio::test]
    async fn a_cadence_the_engine_cannot_renew_subscribes_nobody() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(no_subscriptions())
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "sub_x"})))
            .expect(0)
            .mount(&server)
            .await;

        let event = paid_event(&provider, first_payment("paid")).await;
        for interval in [None, Some("fortnight")] {
            let err = provider
                .subscribe_after_first_payment(&event, interval)
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("cadence"), "{err}");
        }
        server.verify().await;
    }

    #[tokio::test]
    async fn only_a_paid_first_payment_is_subscribed() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let provider = MollieProvider::new(test_config(server.uri()));

        let mut oneoff = first_payment("paid");
        oneoff["sequenceType"] = json!("oneoff");
        let mut recurring = first_payment("paid");
        recurring["sequenceType"] = json!("recurring");
        recurring["subscriptionId"] = json!("sub_1");
        for payment in [
            first_payment("open"),
            first_payment("failed"),
            oneoff,
            recurring,
        ] {
            let event = paid_event(&provider, payment).await;
            assert_eq!(
                provider
                    .subscribe_after_first_payment(&event, Some("month"))
                    .await
                    .unwrap(),
                None
            );
        }
        server.verify().await;
    }

    #[tokio::test]
    async fn a_racing_delivery_finds_the_subscription_the_other_created() {
        // Two deliveries of one payment: this one's POST is refused for its
        // duplicate description, and the second look finds the winner's.
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(no_subscriptions())
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(one_subscription("tr_first"))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(ResponseTemplate::new(422).set_body_json(
                json!({"title": "Unprocessable Entity", "detail": "The description is not unique"}),
            ))
            .mount(&server)
            .await;

        let event = paid_event(&provider, first_payment("paid")).await;
        let reference = provider
            .subscribe_after_first_payment(&event, Some("month"))
            .await
            .unwrap();
        assert_eq!(reference.as_deref(), Some("cst_1/sub_1"));
    }

    #[tokio::test]
    async fn a_refused_subscription_is_an_error_in_mollies_words() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(no_subscriptions())
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(ResponseTemplate::new(422).set_body_json(
                json!({"title": "Unprocessable Entity", "detail": "No suitable mandates found"}),
            ))
            .mount(&server)
            .await;

        let event = paid_event(&provider, first_payment("paid")).await;
        let err = provider
            .subscribe_after_first_payment(&event, Some("month"))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("No suitable mandates"), "{err}");
    }

    // ── What a subscription's own payments look like ────────────────────

    #[tokio::test]
    async fn a_renewal_names_its_subscription_and_says_what_it_renews() {
        // Mollie opens a recurring payment itself, so the checkout's metadata
        // is not on it; the subscription's is, and it is read from there.
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_rec"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tr_rec",
                "status": "paid",
                "sequenceType": "recurring",
                "customerId": "cst_1",
                "subscriptionId": "sub_1",
                "amount": {"currency": "EUR", "value": "12.50"},
                "metadata": null
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_1",
                "status": "active",
                "metadata": {"sawabona_plan_id": "pro-monthly", "sawabona_tenant": "acme"}
            })))
            .expect(1)
            .mount(&server)
            .await;

        let payload = provider.resolve_webhook(b"id=tr_rec").await.unwrap();
        assert_eq!(payload["event_type"], EVENT_PAYMENT_PAID);
        assert_eq!(
            payload["data"]["metadata"]["sawabona_plan_id"],
            "pro-monthly"
        );
        let event = provider.process_webhook(payload).await.unwrap();
        // The reference the licence was sold under: both ids.
        assert_eq!(event.subscription_id.as_deref(), Some("cst_1/sub_1"));
        // It is not a first payment, so nothing is subscribed again.
        assert_eq!(
            provider
                .subscribe_after_first_payment(&event, Some("month"))
                .await
                .unwrap(),
            None
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn a_renewal_carrying_the_forwarded_metadata_is_not_read_twice() {
        // The documented case: "Any metadata added to the subscription will be
        // automatically forwarded to the payments generated for it."
        // (docs.mollie.com/reference/create-subscription). The subscription is
        // then not fetched at all.
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_rec"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "resource": "payment",
                "id": "tr_rec",
                "mode": "test",
                "status": "paid",
                "sequenceType": "recurring",
                "customerId": "cst_1",
                "mandateId": "mdt_1",
                "subscriptionId": "sub_1",
                "amount": {"currency": "EUR", "value": "12.50"},
                "metadata": {"sawabona_plan_id": "pro-monthly", "sawabona_first_payment": "tr_first"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let event = provider
            .process_webhook(provider.resolve_webhook(b"id=tr_rec").await.unwrap())
            .await
            .unwrap();
        assert_eq!(event.subscription_id.as_deref(), Some("cst_1/sub_1"));
        assert_eq!(event.data["metadata"]["sawabona_plan_id"], "pro-monthly");
        server.verify().await;
    }

    // ── One customer per buyer ──────────────────────────────────────────

    fn recurring_params() -> CheckoutParams {
        let mut params = checkout_params();
        params.one_off = false;
        params.metadata.insert(
            "customer_email".to_string(),
            "buyer@example.test".to_string(),
        );
        params
    }

    #[tokio::test]
    async fn a_remembered_customer_mollie_still_has_is_reused() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/customers/cst_known"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "resource": "customer", "id": "cst_known", "mode": "test"
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/customers"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "cst_new"})))
            .expect(0)
            .mount(&server)
            .await;
        mock_create(
            &server,
            201,
            json!({"id": "tr_first", "_links": {"checkout": {"href": "https://pay.test/f"}}}),
        )
        .await;

        let mut params = recurring_params();
        let customer = provider
            .checkout_customer(Some("cst_known"), &params)
            .await
            .unwrap();
        assert_eq!(customer.as_deref(), Some("cst_known"));

        // The engine hands it back on the checkout.
        params.metadata.insert(
            PROVIDER_CUSTOMER_METADATA_KEY.to_string(),
            "cst_known".to_string(),
        );
        provider.create_checkout_session(&params).await.unwrap();
        let payment = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.url.path() == "/payments")
            .unwrap();
        let sent: serde_json::Value = serde_json::from_slice(&payment.body).unwrap();
        assert_eq!(sent["customerId"], "cst_known");
        // Our own key does not travel to Mollie.
        assert!(
            sent["metadata"]
                .get(PROVIDER_CUSTOMER_METADATA_KEY)
                .is_none(),
            "{sent}"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn a_remembered_customer_mollie_deleted_is_replaced() {
        for gone in [404u16, 410] {
            let server = MockServer::start().await;
            let provider = MollieProvider::new(test_config(server.uri()));
            Mock::given(method("GET"))
                .and(path("/customers/cst_old"))
                .respond_with(ResponseTemplate::new(gone).set_body_json(json!({
                    "status": gone, "title": "Gone", "detail": "The customer has been deleted"
                })))
                .mount(&server)
                .await;
            Mock::given(method("POST"))
                .and(path("/customers"))
                .respond_with(
                    ResponseTemplate::new(201)
                        .set_body_json(json!({"resource": "customer", "id": "cst_new"})),
                )
                .expect(1)
                .mount(&server)
                .await;

            let customer = provider
                .checkout_customer(Some("cst_old"), &recurring_params())
                .await
                .unwrap();
            assert_eq!(customer.as_deref(), Some("cst_new"), "HTTP {gone}");
            server.verify().await;
        }
    }

    #[tokio::test]
    async fn a_customer_mollie_cannot_read_now_is_not_replaced() {
        // Replacing on an outage would split one buyer's mandates over two
        // customers.
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/customers/cst_known"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"id": "cst_new"})))
            .expect(0)
            .mount(&server)
            .await;
        assert!(provider
            .checkout_customer(Some("cst_known"), &recurring_params())
            .await
            .is_err());
        server.verify().await;
    }

    #[tokio::test]
    async fn no_customer_is_remembered_for_a_prepaid_period() {
        let provider = MollieProvider::new(test_config("http://unused.test".to_string()));
        assert_eq!(
            provider
                .checkout_customer(None, &checkout_params())
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn a_failed_renewal_is_a_failure_not_a_sale() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_rec"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tr_rec",
                "status": "failed",
                "sequenceType": "recurring",
                "customerId": "cst_1",
                "subscriptionId": "sub_1",
                "metadata": {"sawabona_plan_id": "pro-monthly"}
            })))
            .mount(&server)
            .await;

        let event = provider
            .process_webhook(provider.resolve_webhook(b"id=tr_rec").await.unwrap())
            .await
            .unwrap();
        assert_eq!(event.event_type, EVENT_PAYMENT_FAILED);
        assert_eq!(event.subscription_id.as_deref(), Some("cst_1/sub_1"));
    }

    // ── Cancelling ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn cancelling_deletes_the_subscription_under_its_customer() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("DELETE"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            // The documented answer: 200 and the subscription, `canceled`.
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "resource": "subscription",
                "id": "sub_1",
                "customerId": "cst_1",
                "status": "canceled",
                "canceledAt": "2026-12-10T10:00:00+00:00"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let cancelled = provider.cancel_subscription("cst_1/sub_1").await.unwrap();
        assert_eq!(cancelled.status, SubscriptionStatus::Canceled);
        assert_eq!(cancelled.provider_subscription_id, "cst_1/sub_1");
        assert_eq!(cancelled.customer_id, "cst_1");
        server.verify().await;
    }

    #[tokio::test]
    async fn a_subscription_already_cancelled_counts_as_cancelled() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("DELETE"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(422).set_body_json(json!({
                "title": "Unprocessable Entity",
                "detail": "The subscription has been canceled"
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_1", "status": "canceled"
            })))
            .mount(&server)
            .await;

        let cancelled = provider.cancel_subscription("cst_1/sub_1").await.unwrap();
        assert_eq!(cancelled.status, SubscriptionStatus::Canceled);
    }

    #[tokio::test]
    async fn a_refused_cancellation_that_left_it_running_is_an_error() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("DELETE"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(
                ResponseTemplate::new(500).set_body_json(json!({"detail": "Try again later"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_1", "status": "active"
            })))
            .mount(&server)
            .await;

        assert!(provider.cancel_subscription("cst_1/sub_1").await.is_err());
    }

    #[tokio::test]
    async fn a_reference_without_both_ids_is_refused_before_calling_mollie() {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        let provider = MollieProvider::new(test_config(server.uri()));
        for reference in ["sub_1", "tr_abc", "cst_1/", "/sub_1", "sub_1/cst_1"] {
            assert!(
                provider.cancel_subscription(reference).await.is_err(),
                "{reference}"
            );
        }
        assert_eq!(
            provider
                .customer_for_subscription("cst_1/sub_1")
                .await
                .unwrap(),
            "cst_1"
        );
        server.verify().await;
    }

    #[test]
    fn the_subscription_reference_carries_both_ids() {
        let reference = subscription_ref("cst_8wmqcHMN4U", "sub_rVKGtNd6s3");
        assert_eq!(reference, "cst_8wmqcHMN4U/sub_rVKGtNd6s3");
        assert_eq!(
            split_subscription_ref(&reference),
            Some(("cst_8wmqcHMN4U", "sub_rVKGtNd6s3"))
        );
    }

    #[test]
    fn capabilities_say_what_mollie_does() {
        let caps =
            MollieProvider::new(test_config("https://unused.example".to_string())).capabilities();
        assert!(caps.hosted_checkout);
        assert!(caps.one_off_checkout);
        // No hosted page where a customer manages a subscription.
        assert!(!caps.billing_portal);
        // A plan change moves what the next payment charges — at renewal.
        assert!(caps.changes_plan_in_place);
        assert!(!caps.bills_plan_change_now);
        // The customer's cancel keeps the period paid for, and can be undone.
        assert!(caps.cancels_at_period_end);
        assert!(caps.resumes_cancellation);
        assert!(!caps.meters_usage);
        // No paid-through date: a renewal extends by the mapped cadence.
        assert!(!caps.states_period_end);
    }

    fn running_subscription() -> serde_json::Value {
        json!({
            "resource": "subscription",
            "id": "sub_1",
            "customerId": "cst_1",
            "status": "active",
            "amount": {"currency": "EUR", "value": "20.00"},
            "interval": "1 month",
            "nextPaymentDate": "2027-01-13",
            "description": "Widget Pro (tr_first)",
            "metadata": {
                "sawabona_plan_id": "starter-monthly",
                "seats": "2",
                FIRST_PAYMENT_METADATA_KEY: "tr_first",
                INTERVAL_METADATA_KEY: "month"
            }
        })
    }

    fn offer(price_id: &str, unit: i64, interval: &str) -> PlanOffer {
        PlanOffer {
            price_id: price_id.to_string(),
            unit_amount: Some(unit),
            currency: Some("EUR".to_string()),
            billing_interval: interval.to_string(),
        }
    }

    #[tokio::test]
    async fn a_plan_change_moves_the_next_payment_and_its_stamp() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(running_subscription()))
            .mount(&server)
            .await;
        let mut updated = running_subscription();
        updated["amount"]["value"] = json!("50.00");
        updated["metadata"]["sawabona_plan_id"] = json!("pro-monthly");
        Mock::given(method("PATCH"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(updated))
            .expect(1)
            .mount(&server)
            .await;

        let moved = provider
            .change_subscription_plan(
                "cst_1/sub_1",
                &offer("pro-monthly", 2500, "month"),
                Proration::Immediate,
            )
            .await
            .unwrap();

        let sent: serde_json::Value = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.method.as_str() == "PATCH")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .unwrap();
        // Two seats of 25.00: the seat count rides on the subscription.
        assert_eq!(sent["amount"], json!({"currency": "EUR", "value": "50.00"}));
        assert_eq!(sent["metadata"]["sawabona_plan_id"], "pro-monthly");
        // The rest of the stamp is kept, or the renewal forgets its seats.
        assert_eq!(sent["metadata"]["seats"], "2");
        assert_eq!(sent["metadata"][FIRST_PAYMENT_METADATA_KEY], "tr_first");
        // Whatever was asked, it lands when the next payment does.
        assert_eq!(
            moved.current_period_end.date_naive().to_string(),
            "2027-01-13"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn a_plan_change_to_another_cadence_is_refused_before_calling_mollie() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(running_subscription()))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;

        let err = provider
            .change_subscription_plan(
                "cst_1/sub_1",
                &offer("pro-annual", 25000, "year"),
                Proration::AtRenewal,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("same cadence"), "{err}");
        server.verify().await;
    }

    #[tokio::test]
    async fn the_plan_already_paid_for_is_not_patched_again() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(running_subscription()))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        provider
            .change_subscription_plan(
                "cst_1/sub_1",
                &offer("starter-monthly", 1000, "month"),
                Proration::AtRenewal,
            )
            .await
            .unwrap();
        server.verify().await;
    }

    #[tokio::test]
    async fn cancelling_at_period_end_reports_the_paid_through_date() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(running_subscription()))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            // A cancelled subscription no longer states its next payment.
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_1", "customerId": "cst_1", "status": "canceled"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let cancelled = provider
            .cancel_subscription_at_period_end("cst_1/sub_1")
            .await
            .unwrap();
        assert_eq!(cancelled.status, SubscriptionStatus::Canceled);
        assert!(cancelled.cancel_at_period_end);
        assert_eq!(
            cancelled.current_period_end.date_naive().to_string(),
            "2027-01-13"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn resuming_subscribes_again_on_the_same_mandate_from_the_paid_through_date() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        let mut old = running_subscription();
        old["status"] = json!("canceled");
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(old))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(no_subscriptions())
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "id": "sub_2", "customerId": "cst_1", "status": "active",
                "nextPaymentDate": "2027-01-13"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let paid_through = chrono::Utc::now() + chrono::Duration::days(20);
        let resumed = provider
            .resume_subscription("cst_1/sub_1", paid_through)
            .await
            .unwrap();
        assert_eq!(resumed.provider_subscription_id, "cst_1/sub_2");

        let sent: serde_json::Value = server
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.method.as_str() == "POST")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .unwrap();
        assert_eq!(sent["amount"], json!({"currency": "EUR", "value": "20.00"}));
        assert_eq!(sent["interval"], "1 month");
        assert_eq!(
            sent["startDate"],
            paid_through.date_naive().format("%Y-%m-%d").to_string()
        );
        assert_eq!(sent["metadata"][RESUMED_FROM_METADATA_KEY], "sub_1");
        assert_eq!(sent["metadata"]["sawabona_plan_id"], "starter-monthly");
        // The first payment stays with the old subscription.
        assert!(sent["metadata"].get(FIRST_PAYMENT_METADATA_KEY).is_none());
        server.verify().await;
    }

    #[tokio::test]
    async fn a_resume_already_made_is_returned_not_made_twice() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        let mut old = running_subscription();
        old["status"] = json!("canceled");
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(old))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "_embedded": {"subscriptions": [
                    {"id": "sub_2", "metadata": {RESUMED_FROM_METADATA_KEY: "sub_1"}}
                ]}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_2", "status": "active", "nextPaymentDate": "2027-01-13"
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(201))
            .expect(0)
            .mount(&server)
            .await;

        let resumed = provider
            .resume_subscription(
                "cst_1/sub_1",
                chrono::Utc::now() + chrono::Duration::days(5),
            )
            .await
            .unwrap();
        assert_eq!(resumed.provider_subscription_id, "cst_1/sub_2");
        server.verify().await;
    }

    #[tokio::test]
    async fn a_period_already_over_is_not_resumed() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        let mut old = running_subscription();
        old["status"] = json!("canceled");
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(old))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/customers/cst_1/subscriptions"))
            .respond_with(no_subscriptions())
            .mount(&server)
            .await;
        let err = provider
            .resume_subscription(
                "cst_1/sub_1",
                chrono::Utc::now() - chrono::Duration::days(3),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("buy the plan again"), "{err}");
    }

    #[test]
    fn mollie_intervals_read_back_in_months() {
        assert_eq!(months_of_mollie_interval("1 month"), Some(1));
        assert_eq!(months_of_mollie_interval("12 months"), Some(12));
        assert_eq!(months_of_mollie_interval("14 days"), None);
    }

    #[tokio::test]
    async fn no_callback_url_is_refused_before_taking_money() {
        // Mollie is told where to call back per payment. Without it the payment
        // succeeds and no licence is ever issued — the worst available outcome.
        let mut config = test_config("http://unused.test".to_string());
        config.notification_url = None;
        let provider = MollieProvider::new(config);
        let err = provider
            .create_checkout_session(&checkout_params())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("notification_url"), "{err}");
    }

    #[tokio::test]
    async fn a_refusal_keeps_mollies_own_explanation() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        mock_create(
            &server,
            422,
            json!({"title": "Unprocessable Entity", "detail": "The amount is lower than the minimum"}),
        )
        .await;

        let err = provider
            .create_checkout_session(&checkout_params())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("lower than the minimum"), "{err}");
    }

    #[test]
    fn the_webhook_body_is_form_encoded_not_json() {
        assert_eq!(
            MollieProvider::payment_id_from_webhook(b"id=tr_d0b0E3EA3v").as_deref(),
            Some("tr_d0b0E3EA3v")
        );
        // JSON is not what Mollie sends; reading it as such must not
        // accidentally succeed.
        assert!(MollieProvider::payment_id_from_webhook(br#"{"id":"tr_x"}"#).is_none());
        assert!(MollieProvider::payment_id_from_webhook(b"").is_none());
        assert!(MollieProvider::payment_id_from_webhook(b"id=").is_none());
    }

    #[tokio::test]
    async fn a_webhook_is_believed_only_after_reading_the_payment_back() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_abc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tr_abc",
                "status": "paid",
                "amount": {"currency": "EUR", "value": "12.50"},
                "metadata": {"sawabona_tenant": "acme"}
            })))
            .mount(&server)
            .await;

        let event = provider.resolve_webhook(b"id=tr_abc").await.unwrap();
        assert_eq!(event["event_type"], EVENT_PAYMENT_PAID);
        // The event id is the PAYMENT id: Mollie calls back on every status
        // change, and the licence must be minted once for the payment rather
        // than once per call.
        assert_eq!(event["id"], "tr_abc");
        // Nothing from the request body survives except the identifier.
        assert_eq!(event["data"]["metadata"]["sawabona_tenant"], "acme");
    }

    #[tokio::test]
    async fn a_payment_mollie_will_not_return_is_not_a_mollie_webhook() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_forged"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({"detail": "No payment"})))
            .mount(&server)
            .await;

        // Rejected, not raised as an outage.
        assert!(!provider.verify_webhook(b"id=tr_forged", "").await.unwrap());
    }

    #[tokio::test]
    async fn an_unpaid_payment_does_not_look_like_a_paid_one() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_open"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": "tr_open", "status": "open"})),
            )
            .mount(&server)
            .await;

        let event = provider.resolve_webhook(b"id=tr_open").await.unwrap();
        assert_eq!(event["event_type"], EVENT_PAYMENT_PENDING);
        assert_ne!(event["event_type"], EVENT_PAYMENT_PAID);
    }

    #[tokio::test]
    async fn an_expired_payment_is_a_failure_not_a_pending_one() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_gone"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"id": "tr_gone", "status": "expired"})),
            )
            .mount(&server)
            .await;

        let event = provider.resolve_webhook(b"id=tr_gone").await.unwrap();
        assert_eq!(event["event_type"], EVENT_PAYMENT_FAILED);
    }

    #[tokio::test]
    async fn a_refunded_payment_is_still_paid_at_mollie_and_must_not_read_as_a_sale() {
        // The reason `classify` checks the refund before the status. Mollie
        // does not change `status` when money goes back — a refunded payment
        // is `paid` with an `amountRefunded`, and a redelivery after the refund
        // would otherwise look like a fresh reason to keep the licence.
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_ref"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tr_ref",
                "status": "paid",
                "amount": {"currency": "EUR", "value": "87.00"},
                "amountRefunded": {"currency": "EUR", "value": "87.00"}
            })))
            .mount(&server)
            .await;

        let event = provider.resolve_webhook(b"id=tr_ref").await.unwrap();
        assert_eq!(event["event_type"], EVENT_PAYMENT_REFUNDED);
        assert_ne!(event["event_type"], EVENT_PAYMENT_PAID);
        // Not the sale's id: deduplicated on it, the refund of a delivered
        // payment would be filed as a replay of the sale.
        assert_eq!(event["id"], "tr_ref#refunded-8700");
        assert_eq!(event["data"]["id"], "tr_ref");
        // Stamped in minor units so the handler never learns this provider's
        // decimal shape.
        assert_eq!(event["data"][REFUNDED_MINOR_KEY], 8700);
    }

    #[tokio::test]
    async fn a_partial_refund_is_reported_as_what_it_is() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_part"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tr_part",
                "status": "paid",
                "amount": {"currency": "EUR", "value": "87.00"},
                "amountRefunded": {"currency": "EUR", "value": "10.00"}
            })))
            .mount(&server)
            .await;

        let event = provider.resolve_webhook(b"id=tr_part").await.unwrap();
        // Still a reversal event — the handler decides whether it is full,
        // because only it knows what the payment was for.
        assert_eq!(event["event_type"], EVENT_PAYMENT_REFUNDED);
        assert_eq!(event["data"][REFUNDED_MINOR_KEY], 1000);
    }

    #[tokio::test]
    async fn sync_webhook_strips_synthetic_status_and_chargeback_suffixes() {
        for (event_id, body, expected_type) in [
            (
                "tr_sync#status-open",
                json!({
                    "id": "tr_sync",
                    "status": "open",
                    "amount": {"currency": "EUR", "value": "12.50"}
                }),
                EVENT_PAYMENT_PENDING,
            ),
            (
                "tr_sync#chargeback-1250",
                json!({
                    "id": "tr_sync",
                    "status": "paid",
                    "amount": {"currency": "EUR", "value": "12.50"},
                    "amountChargedBack": {"currency": "EUR", "value": "12.50"}
                }),
                EVENT_PAYMENT_CHARGEDBACK,
            ),
        ] {
            let server = MockServer::start().await;
            let provider = MollieProvider::new(test_config(server.uri()));
            Mock::given(method("GET"))
                .and(path("/payments/tr_sync"))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .expect(1)
                .mount(&server)
                .await;

            let event = provider.sync_webhook(event_id).await.unwrap();
            assert_eq!(event.event_type, expected_type);
            server.verify().await;
        }
    }

    #[tokio::test]
    async fn a_non_final_payment_status_has_its_own_event_identity() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_transition"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tr_transition",
                "status": "open",
                "amount": {"currency": "EUR", "value": "12.50"}
            })))
            .mount(&server)
            .await;

        let event = provider.resolve_webhook(b"id=tr_transition").await.unwrap();
        assert_eq!(event["event_type"], EVENT_PAYMENT_PENDING);
        assert_eq!(event["id"], "tr_transition#status-open");
        server.verify().await;
    }

    #[tokio::test]
    async fn a_chargeback_is_a_distinct_reversal_even_though_mollie_keeps_paid_status() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_chargeback"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tr_chargeback",
                "status": "paid",
                "amount": {"currency": "EUR", "value": "12.50"},
                "amountChargedBack": {"currency": "EUR", "value": "12.50"}
            })))
            .mount(&server)
            .await;

        let event = provider.resolve_webhook(b"id=tr_chargeback").await.unwrap();
        assert_eq!(event["event_type"], EVENT_PAYMENT_CHARGEDBACK);
        assert_eq!(event["id"], "tr_chargeback#chargeback-1250");
        assert_eq!(event["data"][CHARGED_BACK_MINOR_KEY], 1250);
        server.verify().await;
    }

    #[tokio::test]
    async fn a_zero_refund_field_is_not_a_refund() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_zero"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tr_zero",
                "status": "paid",
                "amount": {"currency": "EUR", "value": "87.00"},
                "amountRefunded": {"currency": "EUR", "value": "0.00"}
            })))
            .mount(&server)
            .await;

        let event = provider.resolve_webhook(b"id=tr_zero").await.unwrap();
        assert_eq!(event["event_type"], EVENT_PAYMENT_PAID);
    }

    #[tokio::test]
    async fn a_bad_key_is_refused_before_anything_is_stored() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/methods"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "title": "Unauthorized Request", "detail": "Missing authentication"
            })))
            .mount(&server)
            .await;

        assert!(provider.can_verify_credentials());
        let err = provider.verify_credentials().await.unwrap_err().to_string();
        assert!(err.contains("Missing authentication"), "{err}");
    }

    #[tokio::test]
    async fn there_is_no_endpoint_to_register_only_a_url_to_agree_on() {
        // Mollie keeps no list of destinations — `webhookUrl` travels on every
        // payment. So "already present" is the truthful answer, and the only
        // thing that can be wrong is a stored URL pointing elsewhere.
        let mut config = test_config("http://unused.test".to_string());
        config.notification_url = Some("https://engine.test/hook".to_string());
        let provider = MollieProvider::new(config.clone());
        assert!(matches!(
            provider
                .ensure_webhook_endpoint("https://engine.test/hook", &[])
                .await
                .unwrap(),
            WebhookEndpointState::AlreadyPresent
        ));

        // Pointing somewhere else takes money and reports it to another engine.
        let err = provider
            .ensure_webhook_endpoint("https://other.test/hook", &[])
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("wrong engine"), "{err}");

        // And none at all is refused rather than passed over in silence.
        config.notification_url = None;
        let err = MollieProvider::new(config)
            .ensure_webhook_endpoint("https://engine.test/hook", &[])
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("no licence is ever issued"), "{err}");
    }

    #[test]
    fn the_key_states_which_account_it_belongs_to() {
        let mut config = test_config("http://unused.test".to_string());
        config.api_key = "test_abc".to_string();
        assert_eq!(
            MollieProvider::new(config.clone()).is_test_mode(),
            Some(true)
        );
        config.api_key = "live_abc".to_string();
        assert_eq!(
            MollieProvider::new(config.clone()).is_test_mode(),
            Some(false)
        );
        // The same host serves both, so an unrecognised key leaves us with no
        // signal — and saying nothing beats guessing "live".
        config.api_key = "whatever".to_string();
        assert_eq!(MollieProvider::new(config).is_test_mode(), None);
    }

    #[tokio::test]
    async fn a_receipt_converts_the_decimal_string_back_to_minor_units() {
        let server = MockServer::start().await;
        let provider = MollieProvider::new(test_config(server.uri()));
        Mock::given(method("GET"))
            .and(path("/payments/tr_abc"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tr_abc",
                "status": "paid",
                "amount": {"currency": "eur", "value": "12.50"},
                "method": "ideal",
                "paidAt": "2026-08-03T10:00:00+00:00"
            })))
            .mount(&server)
            .await;

        let receipt = provider.payment_receipt("tr_abc").await.unwrap().unwrap();
        assert_eq!(receipt.amount, 1250);
        assert_eq!(receipt.currency, "EUR");
        assert_eq!(receipt.method.as_deref(), Some("ideal"));
        assert!(receipt.paid_at.is_some());
    }

    #[test]
    fn minor_units_round_trip_with_major_units() {
        for cents in [0i64, 5, 99, 100, 1250, 999_999] {
            let major = hosted::major_units(cents);
            assert_eq!(minor_units(&major), Some(cents), "{major}");
        }
    }

    #[test]
    fn an_amount_this_conversion_does_not_model_is_none_not_a_wrong_number() {
        // Three decimals means a currency this does not handle. A receipt that
        // silently drops a decimal place is worse than one that says zero.
        assert_eq!(minor_units("12.505"), None);
        assert_eq!(minor_units("not a number"), None);
    }

    /// No price object exists here, so the example must read as a NAME the
    /// seller chooses — not as something to copy out of a dashboard, which is
    /// what a `price_…`-shaped hint tells them to go and look for.
    #[test]
    fn the_price_identifier_example_is_a_name_not_an_id() {
        let caps =
            MollieProvider::new(test_config("https://unused.example".to_string())).capabilities();
        assert!(!caps.price_id_example.is_empty());
        assert!(
            !caps.price_id_example.contains('_'),
            "example {:?} reads like a provider identifier",
            caps.price_id_example
        );
        assert!(
            !caps.owns_prices,
            "this test assumes there is no price object"
        );
    }

    // ── A provider that does not answer ─────────────────────────────────
    //
    // Each operation that calls Mollie gives up within the client's bound and
    // reports an outage, which the API answers with 503.

    async fn silent_mollie() -> (MockServer, MollieProvider) {
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(200).set_delay(std::time::Duration::from_secs(10)))
            .mount(&server)
            .await;
        let client = sawabona_core::services::payments::http::client_with(
            std::time::Duration::from_secs(1),
            std::time::Duration::from_millis(300),
        );
        let provider = MollieProvider::with_client(test_config(server.uri()), client);
        (server, provider)
    }

    fn within_bound<T>(
        outcome: std::result::Result<Result<T>, tokio::time::error::Elapsed>,
    ) -> Error {
        match outcome {
            Err(_) => panic!("the call outlived its timeout"),
            Ok(Ok(_)) => panic!("a provider that never answered cannot have succeeded"),
            Ok(Err(e)) => e,
        }
    }

    #[tokio::test]
    async fn a_checkout_against_a_silent_provider_stops_within_its_bound() {
        let (_server, provider) = silent_mollie().await;
        let bound = std::time::Duration::from_secs(2);

        let err = within_bound(
            tokio::time::timeout(bound, provider.create_checkout_session(&checkout_params())).await,
        );

        assert!(matches!(err, Error::PaymentProviderError(_)), "{err}");
    }

    #[tokio::test]
    async fn a_credential_check_against_a_silent_provider_stops_within_its_bound() {
        let (_server, provider) = silent_mollie().await;
        let bound = std::time::Duration::from_secs(2);

        let err = within_bound(tokio::time::timeout(bound, provider.verify_credentials()).await);

        assert!(matches!(err, Error::PaymentProviderError(_)), "{err}");
    }

    #[tokio::test]
    async fn a_webhook_verification_against_a_silent_provider_stops_within_its_bound() {
        let (_server, provider) = silent_mollie().await;
        let bound = std::time::Duration::from_secs(2);

        let err = within_bound(
            tokio::time::timeout(bound, provider.verify_webhook(b"id=tr_WDqYK6vllg", "")).await,
        );

        assert!(
            matches!(err, Error::PaymentProviderError(_)),
            "an outage, not a forged body: {err}"
        );
    }

    #[tokio::test]
    async fn a_receipt_mollie_cannot_give_now_is_an_error_and_an_unknown_one_is_none() {
        for (status, absent) in [
            (500u16, false),
            (503, false),
            (429, false),
            (404, true),
            (410, true),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/payments/tr_abc"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
            let got = MollieProvider::new(test_config(server.uri()))
                .payment_receipt("tr_abc")
                .await;
            if absent {
                assert!(matches!(got, Ok(None)), "HTTP {status}: {got:?}");
            } else {
                assert!(got.is_err(), "HTTP {status} must be an error: {got:?}");
            }
        }
    }

    #[tokio::test]
    async fn a_yen_payment_is_sent_and_read_without_decimals() {
        let server = MockServer::start().await;
        mock_create(
            &server,
            201,
            json!({"id": "tr_jpy", "_links": {"checkout": {"href": "https://pay.mollie.test/x"}}}),
        )
        .await;
        Mock::given(method("GET"))
            .and(path("/payments/tr_jpy"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "tr_jpy", "status": "paid",
                "amount": {"currency": "JPY", "value": "1000"}
            })))
            .mount(&server)
            .await;
        let provider = MollieProvider::new(test_config(server.uri()));
        let mut params = checkout_params();
        params.amount_minor = Some(1000);
        params.currency = Some("JPY".to_string());
        provider
            .create_checkout_session(&params)
            .await
            .expect("session");
        let sent = &server.received_requests().await.unwrap()[0];
        let body: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
        assert_eq!(body["amount"]["value"], "1000");

        let receipt = provider.payment_receipt("tr_jpy").await.unwrap().unwrap();
        assert_eq!(receipt.amount, 1000);
    }
}
