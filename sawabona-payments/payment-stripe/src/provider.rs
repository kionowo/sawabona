//! Stripe payment provider implementation

use async_trait::async_trait;
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use tracing::debug;

use sawabona_core::error::{Error, Result};
use sawabona_core::services::payments::{
    CheckoutParams, CheckoutSession, HealthStatus, InvoicePayment, PaymentProvider,
    PaymentProviderTrait, PaymentReceipt, PriceDescription, Proration, ProviderConfig,
    SubscriptionData, SubscriptionStatus, UsageReport, WebhookEvent,
};
use sawabona_core::services::ProviderCapabilities as WebhookEndpointStateCaps;
use sawabona_core::services::WebhookEndpointState;

type HmacSha256 = Hmac<Sha256>;

/// Default Stripe API base URL. Override via `ProviderConfig::base_url`
/// (populated from `SAWABONA_PAYMENT__STRIPE__BASE_URL` at factory load).
const DEFAULT_BASE_URL: &str = "https://api.stripe.com";

/// Tolerance (seconds) for the Stripe-Signature timestamp. Matches Stripe's
/// default of 5 minutes; events whose `t` falls outside this window are
/// rejected to mitigate replay attacks.
const WEBHOOK_TOLERANCE_SECS: i64 = 300;

/// Constant-time comparison to prevent timing attacks
fn constant_time_compare(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }
    result == 0
}

/// The id of the SUBSCRIPTION an event belongs to — not the id of the event's
/// own object.
///
/// This used to read `data.object.id`, which is the CHECKOUT SESSION (`cs_…`)
/// on `checkout.session.completed` and the INVOICE (`in_…`) on invoice events.
/// Every event of one subscription therefore carried a different "subscription
/// id", so the business idempotency key — which keys on it precisely to tie a
/// subscription's events together — deduplicated nothing: one hosted-checkout
/// purchase minted a license per event, and every monthly renewal minted
/// another. It is also the only durable handle a cancellation event shares with
/// the purchase that created the license.
///
/// Returns `None` for one-time payments (no subscription), which is correct —
/// the caller then falls back to a one-time purchase identifier.
fn subscription_id_of(payload: &serde_json::Value) -> Option<String> {
    let object = &payload["data"]["object"];
    // `customer.subscription.*`: the event's object IS the subscription. Keyed
    // on the event type first — that is what Stripe guarantees — with the
    // object discriminator as a second reading.
    let is_subscription_event = payload["type"]
        .as_str()
        .is_some_and(|t| t.starts_with("customer.subscription."));
    if is_subscription_event || object["object"].as_str() == Some("subscription") {
        return object["id"].as_str().map(|s| s.to_string());
    }
    // Checkout session (mode=subscription) → `subscription`.
    // Invoice → `subscription` up to API 2025-03, moved under
    // `parent.subscription_details.subscription` from 2025-11. Read both: a
    // webhook endpoint pinned to an older version still sends the legacy shape.
    object["subscription"]
        .as_str()
        .or_else(|| object["parent"]["subscription_details"]["subscription"].as_str())
        .map(|s| s.to_string())
}

/// Stripe payment provider
pub struct StripeProvider {
    config: ProviderConfig,
    client: reqwest::Client,
    base_url: String,
}

impl StripeProvider {
    /// Read a subscription, or set whether it renews and read the result.
    ///
    /// `None` reads; `Some(renews)` posts `cancel_at_period_end = !renews`.
    async fn set_renewal(
        &self,
        subscription_id: &str,
        renews: Option<bool>,
    ) -> Result<SubscriptionData> {
        let url = format!("{}/v1/subscriptions/{}", self.base_url, subscription_id);
        let request = match renews {
            None => self.client.get(url),
            Some(renews) => self.client.post(url).form(&[(
                "cancel_at_period_end",
                if renews { "false" } else { "true" },
            )]),
        };
        let response = request
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        let status = response.status();
        let data: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            return Err(Error::PaymentProviderError(format!(
                "Stripe refused subscription {subscription_id} (HTTP {status}): {}",
                data["error"]["message"]
                    .as_str()
                    .unwrap_or("no explanation given")
            )));
        }
        Ok(subscription_from(subscription_id, &data))
    }

    /// Create a new Stripe provider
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

    #[cfg(test)]
    fn with_base_url(config: ProviderConfig, base_url: String) -> Self {
        Self {
            config,
            client: sawabona_core::services::payments::http::client(),
            base_url,
        }
    }
}

/// Stripe's parameters, flattened the one way Stripe reads them.
///
/// **Stripe has no JSON request body.** Every endpoint takes
/// `application/x-www-form-urlencoded`, and a JSON body is not rejected — it is
/// received with no parameters at all, which is how a `create_subscription`
/// that looked correct came back "Missing required param: customer". Nesting is
/// expressed in the KEY: `metadata[plan]`, `items[0][price]`.
fn flatten_into(form: &mut Vec<(String, String)>, prefix: &str, value: &serde_json::Value) {
    match value {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                flatten_into(form, &format!("{prefix}[{k}]"), v);
            }
        }
        serde_json::Value::Array(items) => {
            for (i, v) in items.iter().enumerate() {
                flatten_into(form, &format!("{prefix}[{i}]"), v);
            }
        }
        serde_json::Value::Null => {}
        serde_json::Value::String(text) => form.push((prefix.to_string(), text.clone())),
        other => form.push((prefix.to_string(), other.to_string())),
    }
}

/// A Stripe subscription payload, as the engine's own shape.
///
/// `current_period_end` is READ here rather than stamped with `now()`, which is
/// what every other subscription reply in this file does. It is the date a
/// deferred downgrade takes effect, and a customer told "your plan changes
/// today" when it changes in three weeks has been told the wrong thing.
fn subscription_from(subscription_id: &str, data: &serde_json::Value) -> SubscriptionData {
    // Since API version `2025-03-31.basil` the period lives on each line, not
    // on the subscription; ours carry one line, so its dates are the
    // subscription's.
    let at = |key: &str| {
        data[key]
            .as_i64()
            .or_else(|| data["items"]["data"][0][key].as_i64())
            .and_then(|s| chrono::DateTime::from_timestamp(s, 0))
            .unwrap_or_else(Utc::now)
    };
    SubscriptionData {
        provider_subscription_id: subscription_id.to_string(),
        customer_id: data["customer"].as_str().unwrap_or("").to_string(),
        status: match data["status"].as_str() {
            Some("trialing") => SubscriptionStatus::Trialing,
            Some("past_due") => SubscriptionStatus::PastDue,
            Some("canceled") => SubscriptionStatus::Canceled,
            Some("unpaid") => SubscriptionStatus::Unpaid,
            Some("incomplete") | Some("incomplete_expired") => SubscriptionStatus::Incomplete,
            Some("paused") => SubscriptionStatus::Paused,
            _ => SubscriptionStatus::Active,
        },
        current_period_start: at("current_period_start"),
        current_period_end: at("current_period_end"),
        cancel_at_period_end: data["cancel_at_period_end"].as_bool().unwrap_or(false),
        metadata: data.clone(),
    }
}

impl StripeProvider {
    /// Put the metered price on the subscription when it carries none.
    ///
    /// Looked up by `lookup_key` rather than passed as an id: a key is the same
    /// string in test and in live, and an id is not — a caller that stored an
    /// id would be storing one account's answer and using it on another.
    async fn ensure_metered_line(&self, report: &UsageReport) -> Result<()> {
        let resp = self
            .client
            .get(format!(
                "{}/v1/subscriptions/{}",
                self.base_url, report.subscription_ref
            ))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(Error::InternalError(format!(
                "Stripe could not be asked about subscription {} (HTTP {status})",
                report.subscription_ref
            )));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        let items = body["items"]["data"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let already = items.iter().any(|item| {
            let price = &item["price"];
            price["recurring"]["meter"].is_string()
                || price["recurring"]["usage_type"].as_str() == Some("metered")
        });
        if already {
            return Ok(());
        }

        let Some(lookup) = report.price_lookup_key.as_deref() else {
            return Err(Error::ValidationError(format!(
                "subscription {} has no metered line and no price to attach was \
                 named; nothing would be invoiced",
                report.subscription_ref
            )));
        };

        let resp = self
            .client
            .get(format!("{}/v1/prices", self.base_url))
            .basic_auth(&self.config.api_key, Some(""))
            .query(&[("lookup_keys[]", lookup), ("active", "true")])
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        let prices: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let Some(price_id) = prices["data"][0]["id"].as_str() else {
            // A configuration fault, and reported as one. Answering Ok to a
            // report nothing will ever invoice is the silence this whole path
            // exists to remove.
            return Err(Error::ValidationError(format!(
                "no active price with lookup_key {lookup:?}; create it before \
                 usage can be invoiced (scripts/ensure-metered-price.sh)"
            )));
        };

        let resp = self
            .client
            .post(format!("{}/v1/subscription_items", self.base_url))
            .basic_auth(&self.config.api_key, Some(""))
            .header(
                "Idempotency-Key",
                format!("attach:{}", report.idempotency_key),
            )
            .form(&[
                ("subscription", report.subscription_ref.as_str()),
                ("price", price_id),
                // A metered item carries no quantity: the meter supplies it.
                ("proration_behavior", "none"),
            ])
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        let status = resp.status();
        if !status.is_success() {
            let detail = resp.text().await.unwrap_or_default();
            return Err(Error::InternalError(format!(
                "Stripe refused to add the metered line to {} (HTTP {status}): {detail}",
                report.subscription_ref
            )));
        }
        debug!(
            "Attached metered price {} to subscription {}",
            price_id, report.subscription_ref
        );
        Ok(())
    }
}

impl StripeProvider {
    /// One `GET`, authenticated, parsed — or an error that names what was
    /// asked for. An object Stripe does not know is an error too: the caller
    /// asked about something Stripe's own event named a moment ago.
    async fn fetch(&self, path_and_query: &str, what: &str) -> Result<serde_json::Value> {
        let resp = self
            .client
            .get(format!("{}{}", self.base_url, path_and_query))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(Error::InternalError(format!(
                "Stripe could not be asked about {what} (HTTP {status})"
            )));
        }
        resp.json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))
    }
}

#[async_trait]
impl PaymentProviderTrait for StripeProvider {
    fn usage_retry_window_secs(&self) -> Option<u64> {
        Some(23 * 60 * 60)
    }
    /// Open Stripe's hosted billing portal.
    ///
    /// The customer changes plan, updates their card and downloads their
    /// invoices there. Building any of that ourselves would be rebuilding what
    /// the provider already runs — and the card is not optional: someone who
    /// signed up on a free tier has no payment method, so switching them to a
    /// paid plan fails at Stripe with "no attached payment source" until one is
    /// collected. The portal collects it.
    async fn create_billing_portal_session(
        &self,
        customer_id: &str,
        _subscription_id: &str,
        return_url: &str,
        configuration: Option<&str>,
    ) -> Result<String> {
        let mut form = vec![
            ("customer".to_string(), customer_id.to_string()),
            ("return_url".to_string(), return_url.to_string()),
        ];
        // Without a configuration the portal falls back to the dashboard
        // default, which offers cancelling and not much else — the one thing an
        // upgrade needs was the one thing missing.
        if let Some(cfg) = configuration {
            form.push(("configuration".to_string(), cfg.to_string()));
        }
        let response = self
            .client
            .post(format!("{}/v1/billing_portal/sessions", self.base_url))
            .basic_auth(&self.config.api_key, Some(""))
            .form(&form)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            // The common failure is a portal with no configuration saved in the
            // Stripe dashboard; Stripe says so in the body, so it is passed
            // through rather than flattened to "portal unavailable".
            return Err(Error::InternalError(format!(
                "Stripe billing portal session failed (HTTP {status}): {body}"
            )));
        }

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let url = data["url"].as_str().unwrap_or_default().to_string();
        if url.is_empty() {
            return Err(Error::InternalError(
                "Stripe billing portal response missing url".to_string(),
            ));
        }
        Ok(url)
    }

    /// `sk_test_…` / `rk_test_…` are test secrets.
    ///
    /// Belt and braces: this provider also states the mode on every event, and
    /// the payload wins. Answering here costs nothing and covers a payload that
    /// somehow arrives without it.
    fn is_test_mode(&self) -> Option<bool> {
        Some(
            self.config.api_key.starts_with("sk_test")
                || self.config.api_key.starts_with("rk_test"),
        )
    }

    fn capabilities(&self) -> WebhookEndpointStateCaps {
        WebhookEndpointStateCaps {
            hosted_checkout: true,
            one_off_checkout: true,
            billing_portal: true,
            states_period_end: true,
            // Cards only. A mobile-money wallet is reached through a provider
            // that speaks to the operators, not through this one.
            mobile_money: false,
            // Its receipt emails are a dashboard checkbox, and it was off:
            // checked 2026-08-01, every charge had `receipt_number: null` and
            // three buyers received nothing. Ours is the only one they get.
            // A Price is an object there, immutable, referred to by id.
            owns_prices: true,
            emails_receipt: false,
            // A Price object's id.
            price_id_example: "price_1Abc…",
            // `POST /v1/subscriptions/{id}` replaces the line's price, with the
            // proration behaviour stated per call.
            changes_plan_in_place: true,
            // A billing meter, a metered price on the subscription, and one
            // event per report. See `report_usage`.
            meters_usage: true,
            // `always_invoice` bills an upgrade the moment it is made.
            bills_plan_change_now: true,
            // `cancel_at_period_end`, which can be set back to false.
            cancels_at_period_end: true,
            resumes_cancellation: true,
            // A subscription whose payments failed for good is deleted
            // (`customer.subscription.deleted`), not suspended: there is
            // nothing to bring back, and the answer is a new checkout.
            reactivates_suspended: false,
        }
    }

    /// Send what a product measured, as a billing meter event.
    ///
    /// **A meter, not a usage record.** Since API version `2025-03-31.basil`
    /// Stripe refuses a metered price that is not backed by a Billing Meter,
    /// and the old `subscription_items/{id}/usage_records` path goes with it.
    /// Measured on the account 2026-09-01: creating the legacy price is turned
    /// away outright. Events are addressed to the CUSTOMER and summed by the
    /// meter over the period.
    ///
    /// **So the event carries the difference, and the identifier carries the
    /// total.** A meter adds up what it receives, so sending a cumulative total
    /// twice would bill it twice; the caller keeps the running figure and this
    /// sends `quantity - already_reported`. The identifier ends with the total,
    /// which makes the same report harmless twice over: Stripe drops a
    /// duplicate identifier, and a difference of zero is not sent at all.
    ///
    /// **And the subscription is given its metered line if it has none.** A
    /// meter measures, a price bills, and nothing is billed unless the price is
    /// on the subscription — which no subscription sold before the price
    /// existed can be. Attaching it here fixes every one of them on their first
    /// report instead of asking an operator to go and find them.
    async fn report_usage(&self, report: &UsageReport) -> Result<()> {
        let delta = report.quantity.saturating_sub(report.already_reported);

        // The line first, even when there is nothing to send: a subscription
        // that gains volume in a month it never exceeded still needs the line
        // before its next invoice is drawn.
        self.ensure_metered_line(report).await?;

        if delta == 0 {
            debug!(
                "Nothing new to meter for {} (total {} already sent)",
                report.idempotency_key, report.quantity
            );
            return Ok(());
        }

        let customer_id = self
            .customer_for_subscription(&report.subscription_ref)
            .await?;
        let value = delta.to_string();
        let identifier = format!("{}:{}", report.idempotency_key, report.quantity);
        let form = [
            ("event_name", report.meter.as_str()),
            ("payload[stripe_customer_id]", customer_id.as_str()),
            ("payload[value]", value.as_str()),
            ("identifier", identifier.as_str()),
        ];
        let resp = self
            .client
            .post(format!("{}/v1/billing/meter_events", self.base_url))
            .basic_auth(&self.config.api_key, Some(""))
            .form(&form)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

        let status = resp.status();
        if !status.is_success() {
            let detail = resp.text().await.unwrap_or_default();
            return Err(Error::InternalError(format!(
                "Stripe refused the meter event for {identifier} (HTTP {status}): {detail}"
            )));
        }
        Ok(())
    }

    /// The charge behind a payment, and the receipt Stripe already hosts for it.
    ///
    /// `expand[]=latest_charge` so this is one call rather than two: the
    /// receipt lives on the charge, not on the intent.
    async fn payment_receipt(&self, payment_ref: &str) -> Result<Option<PaymentReceipt>> {
        let resp = self
            .client
            .get(format!(
                "{}/v1/payment_intents/{}?expand[]=latest_charge",
                self.base_url, payment_ref
            ))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

        // **"No such payment" and "could not ask" are different answers.**
        //
        // Every non-success status used to become `Ok(None)`, so a 500 or a 429
        // read exactly like a payment Stripe has never heard of. The caller
        // sizes a reversal from this: an outage therefore turned a FULL refund
        // into "partial", which revokes nothing and marks the event delivered —
        // the licence stayed valid for good and the provider never asked again.
        //
        // Only the statuses that mean the resource is not there are `None`.
        // Anything else is propagated, so the caller can refuse the event and
        // be asked again once Stripe can answer.
        let status = resp.status();
        if !status.is_success() {
            if status == reqwest::StatusCode::NOT_FOUND || status == reqwest::StatusCode::GONE {
                debug!(
                    "Stripe does not know payment {} (HTTP {}); no receipt",
                    payment_ref, status
                );
                return Ok(None);
            }
            return Err(Error::InternalError(format!(
                "Stripe could not be asked about payment {payment_ref} (HTTP {status})"
            )));
        }

        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let charge = &body["latest_charge"];
        // A payment still settling has no charge yet. Nothing to show is not a
        // failure — the caller announces no receipt rather than an empty one.
        if !charge.is_object() {
            return Ok(None);
        }

        Ok(Some(PaymentReceipt {
            receipt_url: charge["receipt_url"].as_str().map(str::to_string),
            receipt_number: charge["receipt_number"].as_str().map(str::to_string),
            amount: charge["amount"].as_i64().unwrap_or(0),
            currency: charge["currency"].as_str().unwrap_or("eur").to_string(),
            paid_at: charge["created"].as_i64(),
            method: charge["payment_method_details"]["type"]
                .as_str()
                .map(str::to_string),
        }))
    }

    /// The payment behind an invoice, as Stripe records it — two shapes.
    ///
    /// Before API version `2025-03-31.basil` the invoice named its payment
    /// itself: `payment_intent`, a string once a payment was attempted, null
    /// before one (a trial, a zero amount, an amount paid outside Stripe,
    /// which the invoice then flags `paid_out_of_band`). From basil the field
    /// is GONE, because an invoice may be settled by several payments, and
    /// the Invoice Payment objects (`GET /v1/invoice_payments?invoice=…`) say
    /// which. The two are told apart by whether the field is there at all —
    /// absent is basil, null is legacy — because the account's version is not
    /// pinned here, and the request answers in whichever it runs.
    ///
    /// What comes back is what Stripe said, not what seems likely: a paid
    /// invoice with money on it and no payment to show for it is an error, so
    /// the caller refuses the event and is sent it again, rather than file
    /// the purchase under a reference nothing will ever reverse.
    async fn payment_behind_invoice(&self, invoice_ref: &str) -> Result<InvoicePayment> {
        let invoice = self
            .fetch(
                &format!("/v1/invoices/{invoice_ref}"),
                &format!("invoice {invoice_ref}"),
            )
            .await?;
        let amount_paid = invoice["amount_paid"].as_i64().unwrap_or(0);
        match invoice.get("payment_intent") {
            // Legacy, settled: the one payment, as a string or expanded.
            Some(field) if field.as_str().is_some_and(|s| !s.is_empty()) => {
                return Ok(InvoicePayment::One(
                    field.as_str().unwrap_or("").to_string(),
                ));
            }
            Some(field) if field["id"].as_str().is_some_and(|s| !s.is_empty()) => {
                return Ok(InvoicePayment::One(
                    field["id"].as_str().unwrap_or("").to_string(),
                ));
            }
            // Legacy, no payment: nothing was taken through Stripe, which is
            // verified by the amount or by the flag the invoice carries when
            // the money came another way.
            Some(_) => {
                if amount_paid == 0 || invoice["paid_out_of_band"].as_bool() == Some(true) {
                    return Ok(InvoicePayment::NoMoney);
                }
                return Err(Error::InternalError(format!(
                    "Stripe invoice {invoice_ref} is paid ({amount_paid}) and names no payment"
                )));
            }
            // Basil: the Invoice Payment objects say.
            None => {}
        }
        let list = self
            .fetch(
                &format!("/v1/invoice_payments?invoice={invoice_ref}&limit=100"),
                &format!("the payments of invoice {invoice_ref}"),
            )
            .await?;
        if list["has_more"].as_bool() == Some(true) {
            return Err(Error::InternalError(format!(
                "Stripe invoice {invoice_ref} has more than a hundred payments; not resolved"
            )));
        }
        let mut payments: Vec<String> = list["data"]
            .as_array()
            .map(|entries| {
                entries
                    .iter()
                    // A payment attempted and not made is `open` or
                    // `canceled`; only `paid` money is refundable money.
                    .filter(|e| e["status"].as_str() == Some("paid"))
                    .filter(|e| e["payment"]["type"].as_str() == Some("payment_intent"))
                    .filter_map(|e| {
                        e["payment"]["payment_intent"]
                            .as_str()
                            .or_else(|| e["payment"]["payment_intent"]["id"].as_str())
                    })
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        payments.sort();
        payments.dedup();
        match payments.len() {
            0 if amount_paid == 0 => Ok(InvoicePayment::NoMoney),
            0 => Err(Error::InternalError(format!(
                "Stripe invoice {invoice_ref} is paid ({amount_paid}) and lists no payment"
            ))),
            1 => Ok(InvoicePayment::One(payments.remove(0))),
            _ => Ok(InvoicePayment::Several(payments)),
        }
    }

    /// Read each price straight from Stripe — one `GET /v1/prices/{id}`.
    ///
    /// Sequential rather than batched: Stripe's list endpoint cannot filter by
    /// a set of ids, and a price list is a handful of entries read when a
    /// catalogue is built, not per page view.
    async fn describe_prices(&self, price_ids: &[String]) -> Result<Vec<PriceDescription>> {
        let mut out = Vec::with_capacity(price_ids.len());
        for price_id in price_ids {
            let resp = self
                .client
                .get(format!("{}/v1/prices/{}", self.base_url, price_id))
                .basic_auth(&self.config.api_key, Some(""))
                .send()
                .await
                .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

            if !resp.status().is_success() {
                // One unknown price must not blank the whole catalogue: a
                // mapping can outlive the price it points at (wrong account,
                // deleted in a test reset), and the other plans are still
                // sellable. Named so the gap is fixable.
                debug!(
                    "Stripe does not know price {} (HTTP {}); omitted from the price list",
                    price_id,
                    resp.status()
                );
                continue;
            }

            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

            // `recurring` is null on a one-time price — that IS the answer to
            // "will Stripe charge this again", so it is read rather than
            // inferred from our own mapping, which could disagree with it.
            let recurring_interval = body["recurring"]["interval"].as_str().map(str::to_string);
            out.push(PriceDescription {
                price_id: price_id.clone(),
                unit_amount: body["unit_amount"].as_i64().unwrap_or(0),
                currency: body["currency"].as_str().unwrap_or("eur").to_string(),
                one_time: recurring_interval.is_none(),
                recurring_interval,
            });
        }
        Ok(out)
    }

    /// Register our intake URL on this account, or reuse the one already there.
    async fn remove_webhook_endpoint(&self, url: &str) -> Result<bool> {
        let list = self
            .client
            .get(format!("{}/v1/webhook_endpoints?limit=100", self.base_url))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        if !list.status().is_success() {
            return Err(Error::InternalError(format!(
                "Stripe refused to list webhook endpoints (HTTP {})",
                list.status()
            )));
        }
        let data: serde_json::Value = list
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let id = data["data"]
            .as_array()
            .and_then(|items| {
                items
                    .iter()
                    .find(|e| e["url"].as_str() == Some(url))
                    .and_then(|e| e["id"].as_str())
            })
            .map(|s| s.to_string());
        let Some(id) = id else {
            return Ok(false);
        };
        let resp = self
            .client
            .delete(format!("{}/v1/webhook_endpoints/{}", self.base_url, id))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        if !resp.status().is_success() {
            return Err(Error::InternalError(format!(
                "Stripe refused to delete webhook endpoint {} (HTTP {})",
                id,
                resp.status()
            )));
        }
        Ok(true)
    }

    async fn ensure_webhook_endpoint(
        &self,
        url: &str,
        events: &[&str],
    ) -> Result<WebhookEndpointState> {
        // Reuse before create: two endpoints on the same URL means every event
        // delivered twice, and our idempotency gate would swallow the second
        // silently — a duplicate that costs nothing today and confuses every
        // delivery log from now on.
        let list = self
            .client
            .get(format!("{}/v1/webhook_endpoints?limit=100", self.base_url))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        if list.status().is_success() {
            let data: serde_json::Value = list
                .json()
                .await
                .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
            if let Some(items) = data["data"].as_array() {
                if let Some(existing) = items.iter().find(|e| {
                    e["url"].as_str() == Some(url) && e["status"].as_str() != Some("disabled")
                }) {
                    // Reusing is not the same as leaving alone.
                    //
                    // An endpoint registered last month is subscribed to last
                    // month's events. Add an event type to the fulfilment list
                    // and every ACCOUNT ALREADY SET UP silently never receives
                    // it — the code acts on an event the provider was never
                    // asked to send, and nothing anywhere reports a gap. That
                    // is the same defect as a hand-copied event list, one layer
                    // out.
                    //
                    // So the subscription is widened to cover what we now act
                    // on. Only ever widened: an operator who added an event of
                    // their own keeps it.
                    let subscribed: Vec<&str> = existing["enabled_events"]
                        .as_array()
                        .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
                        .unwrap_or_default();
                    let missing: Vec<&str> = events
                        .iter()
                        .copied()
                        .filter(|e| !subscribed.contains(e))
                        .collect();
                    if !missing.is_empty() {
                        if let Some(id) = existing["id"].as_str() {
                            let union: Vec<String> = subscribed
                                .iter()
                                .map(|s| (*s).to_string())
                                .chain(missing.iter().map(|s| (*s).to_string()))
                                .collect();
                            let form: Vec<(String, String)> = union
                                .iter()
                                .enumerate()
                                .map(|(i, e)| (format!("enabled_events[{i}]"), e.clone()))
                                .collect();
                            match self
                                .client
                                .post(format!("{}/v1/webhook_endpoints/{}", self.base_url, id))
                                .basic_auth(&self.config.api_key, Some(""))
                                .form(&form)
                                .send()
                                .await
                            {
                                Ok(r) if r.status().is_success() => {
                                    debug!("Widened endpoint {} to also receive {:?}", id, missing)
                                }
                                // Not fatal: the endpoint exists and delivers
                                // what it already had. Said out loud, because
                                // the events it is missing are ones we act on.
                                Ok(r) => debug!(
                                    "Could not widen endpoint {} (HTTP {}); it will not \
                                     receive {:?}",
                                    id,
                                    r.status(),
                                    missing
                                ),
                                Err(e) => debug!(
                                    "Could not widen endpoint {}: {} — it will not receive {:?}",
                                    id, e, missing
                                ),
                            }
                        }
                    }
                    // Stripe reveals a signing secret only at creation, so
                    // there is nothing to return — the caller keeps what it has.
                    // Distinct from a failure: this endpoint IS registered.
                    return Ok(WebhookEndpointState::AlreadyPresent);
                }
            }
        }

        let mut form: Vec<(String, String)> = vec![
            ("url".to_string(), url.to_string()),
            (
                "description".to_string(),
                "Sawabona licence fulfilment".to_string(),
            ),
        ];
        for (i, event) in events.iter().enumerate() {
            form.push((format!("enabled_events[{i}]"), (*event).to_string()));
        }

        let resp = self
            .client
            .post(format!("{}/v1/webhook_endpoints", self.base_url))
            .basic_auth(&self.config.api_key, Some(""))
            .form(&form)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(Error::InternalError(format!(
                "Stripe webhook endpoint creation failed (HTTP {status}): {body}"
            )));
        }
        let data: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        match data["secret"].as_str() {
            Some(secret) => Ok(WebhookEndpointState::Created(secret.to_string())),
            // Created, but we cannot verify anything it sends. Worse than not
            // creating it: the endpoint exists and every delivery fails.
            None => Err(Error::InternalError(
                "Stripe created the endpoint but returned no signing secret".to_string(),
            )),
        }
    }

    /// A cheap authenticated call. Anything but 2xx means the key is unusable.
    fn can_verify_credentials(&self) -> bool {
        true
    }

    async fn verify_credentials(&self) -> Result<()> {
        let resp = self
            .client
            .get(format!("{}/v1/prices?limit=1", self.base_url))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        Err(Error::ValidationError(format!(
            "Stripe refused these credentials (HTTP {status}): {body}"
        )))
    }

    /// Create a portal configuration offering exactly these prices.
    ///
    /// Stripe wants the PRODUCT each price belongs to, so the prices are read
    /// first and grouped. A price the account no longer has is skipped rather
    /// than failing the whole configuration: an old tariff that was archived
    /// must not stop a customer changing plan today.
    async fn ensure_portal_configuration(
        &self,
        prices: &[String],
        return_url: &str,
        headline: Option<&str>,
    ) -> Result<String> {
        use std::collections::BTreeMap;

        let mut by_product: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for price_id in prices {
            let resp = self
                .client
                .get(format!("{}/v1/prices/{}", self.base_url, price_id))
                .basic_auth(&self.config.api_key, Some(""))
                .send()
                .await
                .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
            if !resp.status().is_success() {
                continue;
            }
            let data: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
            if data["active"].as_bool() == Some(false) {
                continue;
            }
            if let Some(product) = data["product"].as_str() {
                by_product
                    .entry(product.to_string())
                    .or_default()
                    .push(price_id.clone());
            }
        }
        if by_product.is_empty() {
            return Err(Error::ValidationError(
                "no active prices to build a portal configuration from".to_string(),
            ));
        }

        let mut form: Vec<(String, String)> = vec![
            (
                "business_profile[headline]".into(),
                // Theirs where they have said so. The default names nobody
                // rather than naming us: this page belongs to the ISV.
                headline
                    .map(str::to_string)
                    .unwrap_or_else(|| "Manage your subscription".to_string()),
            ),
            ("features[invoice_history][enabled]".into(), "true".into()),
            (
                "features[payment_method_update][enabled]".into(),
                "true".into(),
            ),
            ("features[customer_update][enabled]".into(), "true".into()),
            (
                "features[customer_update][allowed_updates][0]".into(),
                "email".into(),
            ),
            (
                "features[customer_update][allowed_updates][1]".into(),
                "address".into(),
            ),
            // The point of this whole function.
            (
                "features[subscription_update][enabled]".into(),
                "true".into(),
            ),
            // Required by Stripe, and omitting it fails the whole configuration
            // with `parameter_missing` — which reads, from the outside, as the
            // portal simply not offering a plan change.
            //
            // `price` is the plan change itself. `quantity` is the seat count:
            // a team that grows buys seats, and sending them to support for
            // that is the same friction the plan change exists to remove.
            (
                "features[subscription_update][default_allowed_updates][0]".into(),
                "price".into(),
            ),
            (
                "features[subscription_update][default_allowed_updates][1]".into(),
                "quantity".into(),
            ),
            // Charge the difference now rather than at the next invoice: the
            // engine moves the licence off the resulting invoice, so a
            // proration that never invoices is an upgrade that never lands.
            (
                "features[subscription_update][proration_behavior]".into(),
                "always_invoice".into(),
            ),
            // Cancelling stays, and stays at period end: the customer has paid
            // through it, and taking it away the moment they click is taking
            // something they own.
            (
                "features[subscription_cancel][enabled]".into(),
                "true".into(),
            ),
            (
                "features[subscription_cancel][mode]".into(),
                "at_period_end".into(),
            ),
            ("default_return_url".into(), return_url.to_string()),
        ];
        for (i, (product, prices)) in by_product.iter().enumerate() {
            form.push((
                format!("features[subscription_update][products][{i}][product]"),
                product.clone(),
            ));
            for (j, price) in prices.iter().enumerate() {
                form.push((
                    format!("features[subscription_update][products][{i}][prices][{j}]"),
                    price.clone(),
                ));
            }
        }

        let response = self
            .client
            .post(format!(
                "{}/v1/billing_portal/configurations",
                self.base_url
            ))
            .basic_auth(&self.config.api_key, Some(""))
            .form(&form)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(Error::InternalError(format!(
                "Stripe portal configuration failed (HTTP {status}): {body}"
            )));
        }
        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let id = data["id"].as_str().unwrap_or_default().to_string();
        if id.is_empty() {
            return Err(Error::InternalError(
                "Stripe portal configuration response missing id".to_string(),
            ));
        }
        Ok(id)
    }

    /// The customer behind a subscription.
    async fn customer_for_subscription(&self, subscription_id: &str) -> Result<String> {
        let response = self
            .client
            .get(format!(
                "{}/v1/subscriptions/{}",
                self.base_url, subscription_id
            ))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(Error::InternalError(format!(
                "Stripe subscription lookup failed (HTTP {status}): {body}"
            )));
        }
        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        // `customer` is an id when unexpanded, an object when expanded; accept
        // both rather than depending on Stripe's default expansion.
        let customer = data["customer"]
            .as_str()
            .or_else(|| data["customer"]["id"].as_str())
            .unwrap_or_default()
            .to_string();
        if customer.is_empty() {
            return Err(Error::InternalError(format!(
                "Subscription {subscription_id} carries no customer"
            )));
        }
        Ok(customer)
    }

    async fn create_checkout_session(&self, params: &CheckoutParams) -> Result<CheckoutSession> {
        debug!(
            "Creating Stripe checkout session for price {}",
            params.price_id
        );

        // Stripe's API is form-encoded with bracketed nested keys, NOT JSON —
        // build the pairs explicitly. The tenant/product/plan metadata is set
        // on the session AND on subscription_data.metadata: only the latter
        // rides onto the recurring invoices, and both are needed because the
        // engine reads it off whichever event it sees first.
        // `payment` for a one-off, `subscription` otherwise. The difference is
        // not cosmetic: a one-off is the only way to sell to a customer whose
        // payment method cannot be charged again by the provider — mobile money
        // cannot be tokenised, and a card blocked or capped for international
        // e-commerce is the norm in several markets.
        let mode = if params.one_off {
            "payment"
        } else {
            "subscription"
        };
        let mut form: Vec<(String, String)> = vec![
            ("mode".into(), mode.into()),
            // Only ask for a card when there is something to charge. Stripe
            // defaults subscription mode to `always`, which would demand card
            // details from someone signing up for a free tier — a hard stop at
            // the very first step of the funnel. `if_required` still collects
            // on every paid plan, so this is not a relaxation: it is the same
            // rule stated correctly.
            // Subscription mode only: `payment` mode rejects it, and a one-off
            // always has something to charge anyway.
        ];
        if !params.one_off {
            form.push(("payment_method_collection".into(), "if_required".into()));
        }
        form.extend([
            ("line_items[0][price]".into(), params.price_id.clone()),
            // Seats. Was hard-coded to 1, which made per-seat pricing
            // impossible to actually buy: the page offered "up to 10 seats"
            // and checkout would only ever charge for one. `max(1)` because a
            // zero-quantity line is rejected by Stripe outright.
            (
                "line_items[0][quantity]".into(),
                params.seats.max(1).to_string(),
            ),
            ("success_url".into(), params.success_url.clone()),
            ("cancel_url".into(), params.cancel_url.clone()),
        ]);
        // The address the buyer already gave us, so Stripe prefills it and binds
        // the customer to it.
        //
        // **Without this the address travelled in metadata only.** Stripe then
        // asked for it again on its own page, and nothing tied the two
        // together: a buyer could pay as one address and have the licence
        // delivered to another — a typo, or a colleague's inbox, and the key
        // goes somewhere the payment cannot be traced to. Sending it here also
        // means the receipt, the Stripe customer and the licence all name the
        // same person.
        if let Some(email) = params.metadata.get("customer_email") {
            let email = email.trim();
            if !email.is_empty() {
                form.push(("customer_email".into(), email.to_string()));
            }
        }
        for (k, v) in &params.metadata {
            form.push((format!("metadata[{k}]"), v.clone()));
            // `subscription_data` exists only in subscription mode, and Stripe
            // rejects the whole session when it is sent in payment mode. It is
            // there so the metadata rides onto the RECURRING invoices; a one-off
            // has none, so there is nothing for it to ride onto either.
            if !params.one_off {
                form.push((format!("subscription_data[metadata][{k}]"), v.clone()));
            }
        }

        let response = self
            .client
            .post(format!("{}/v1/checkout/sessions", self.base_url))
            .basic_auth(&self.config.api_key, Some(""))
            .form(&form)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(Error::InternalError(format!(
                "Stripe checkout session creation failed (HTTP {status}): {body}"
            )));
        }

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        let id = data["id"].as_str().unwrap_or_default().to_string();
        let url = data["url"].as_str().unwrap_or_default().to_string();
        if id.is_empty() || url.is_empty() {
            return Err(Error::InternalError(
                "Stripe checkout session response missing id/url".to_string(),
            ));
        }
        Ok(CheckoutSession { id, url })
    }

    async fn create_subscription(
        &self,
        customer_id: &str,
        price_id: &str,
        metadata: Option<serde_json::Value>,
    ) -> Result<SubscriptionData> {
        debug!("Creating Stripe subscription for customer: {}", customer_id);

        let mut form = vec![
            ("customer".to_string(), customer_id.to_string()),
            ("items[0][price]".to_string(), price_id.to_string()),
        ];
        if let Some(meta) = metadata {
            flatten_into(&mut form, "metadata", &meta);
        }

        let response = self
            .client
            .post(format!("{}/v1/subscriptions", self.base_url))
            .basic_auth(&self.config.api_key, Some(""))
            .form(&form)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

        if !response.status().is_success() {
            return Err(Error::InternalError(
                "Failed to create Stripe subscription".to_string(),
            ));
        }

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        Ok(SubscriptionData {
            provider_subscription_id: data["id"].as_str().unwrap_or("").to_string(),
            customer_id: customer_id.to_string(),
            status: SubscriptionStatus::Active,
            current_period_start: Utc::now(),
            current_period_end: Utc::now(),
            cancel_at_period_end: false,
            metadata: data,
        })
    }

    /// Cancel, and invoice what has been used and not yet billed.
    ///
    /// **`invoice_now`, or the last period's metered volume is written off.**
    /// Stripe bills metered usage when the period's invoice is drawn; a
    /// subscription cancelled mid-period never reaches that moment, so without
    /// this the customer keeps everything they consumed since the last invoice
    /// and we keep nothing. It is the same money as any other month — they used
    /// it — and the customer who cancels is exactly the one who will not be
    /// billed later.
    ///
    /// `prorate` is deliberately left off: the flat fee for a period already
    /// begun is not refunded, and turning it on would credit it back.
    async fn subscription_state(&self, subscription_id: &str) -> Result<SubscriptionData> {
        self.set_renewal(subscription_id, None).await
    }

    /// `cancel_at_period_end=true`: Stripe sends
    /// `customer.subscription.updated` now and `customer.subscription.deleted`
    /// when the period ends, and both are already handled — the first trims
    /// the renewal grace, the second ends the licence.
    async fn cancel_subscription_at_period_end(
        &self,
        subscription_id: &str,
    ) -> Result<SubscriptionData> {
        self.set_renewal(subscription_id, Some(false)).await
    }

    async fn resume_subscription(
        &self,
        subscription_id: &str,
        _paid_through: chrono::DateTime<Utc>,
    ) -> Result<SubscriptionData> {
        self.set_renewal(subscription_id, Some(true)).await
    }

    async fn cancel_subscription(&self, subscription_id: &str) -> Result<SubscriptionData> {
        self.cancel_subscription_with(
            subscription_id,
            sawabona_core::services::payments::PendingUsage::Invoice,
        )
        .await
    }

    /// Cancel at once, invoicing consumed usage or not, as the caller says.
    ///
    /// `invoice_now` was always `true`, which is right for a vendor revoking
    /// a licence (the usage was consumed and is owed) and wrong for a full
    /// refund (the customer has just been paid back; a fresh invoice for the
    /// same moment is a charge nobody can explain). `prorate` stays `false`
    /// either way: nothing is credited back for the unused part of the period
    /// by a cancellation — a refund is its own act.
    async fn cancel_subscription_with(
        &self,
        subscription_id: &str,
        pending_usage: sawabona_core::services::payments::PendingUsage,
    ) -> Result<SubscriptionData> {
        debug!("Canceling Stripe subscription: {}", subscription_id);
        let invoice_now = match pending_usage {
            sawabona_core::services::payments::PendingUsage::Invoice => "true",
            sawabona_core::services::payments::PendingUsage::Waive => "false",
        };

        let response = self
            .client
            .delete(format!(
                "{}/v1/subscriptions/{}",
                self.base_url, subscription_id
            ))
            .basic_auth(&self.config.api_key, Some(""))
            .form(&[("invoice_now", invoice_now), ("prorate", "false")])
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

        let data: serde_json::Value = if response.status().is_success() {
            response
                .json()
                .await
                .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?
        } else {
            // Stripe refuses to cancel a subscription that is already
            // cancelled. The caller asked for a state, and if it holds that is
            // success — read it back to tell that apart from a real refusal.
            let current = self
                .client
                .get(format!(
                    "{}/v1/subscriptions/{}",
                    self.base_url, subscription_id
                ))
                .basic_auth(&self.config.api_key, Some(""))
                .send()
                .await
                .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
            let current: serde_json::Value = if current.status().is_success() {
                current.json().await.unwrap_or(serde_json::Value::Null)
            } else {
                serde_json::Value::Null
            };
            if current["status"].as_str() != Some("canceled") {
                return Err(Error::InternalError(
                    "Failed to cancel Stripe subscription".to_string(),
                ));
            }
            current
        };

        Ok(SubscriptionData {
            provider_subscription_id: subscription_id.to_string(),
            customer_id: data["customer"].as_str().unwrap_or("").to_string(),
            status: SubscriptionStatus::Canceled,
            current_period_start: Utc::now(),
            current_period_end: Utc::now(),
            cancel_at_period_end: true,
            metadata: data,
        })
    }

    async fn update_subscription(
        &self,
        subscription_id: &str,
        metadata: Option<serde_json::Value>,
    ) -> Result<SubscriptionData> {
        debug!("Updating Stripe subscription: {}", subscription_id);

        let mut form: Vec<(String, String)> = Vec::new();
        if let Some(meta) = metadata {
            flatten_into(&mut form, "metadata", &meta);
        }

        let response = self
            .client
            .post(format!(
                "{}/v1/subscriptions/{}",
                self.base_url, subscription_id
            ))
            .basic_auth(&self.config.api_key, Some(""))
            .form(&form)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

        if !response.status().is_success() {
            return Err(Error::InternalError(
                "Failed to update Stripe subscription".to_string(),
            ));
        }

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        Ok(SubscriptionData {
            provider_subscription_id: subscription_id.to_string(),
            customer_id: data["customer"].as_str().unwrap_or("").to_string(),
            status: SubscriptionStatus::Active,
            current_period_start: Utc::now(),
            current_period_end: Utc::now(),
            cancel_at_period_end: false,
            metadata: data,
        })
    }

    async fn change_subscription_price(
        &self,
        subscription_id: &str,
        new_price_id: &str,
        proration: Proration,
    ) -> Result<SubscriptionData> {
        // Which LINE carries the price. Stripe replaces a subscription item by
        // id, and a subscription may hold several — so the id is read back
        // rather than assumed. Sending `items[0][price]` with no `items[0][id]`
        // does not replace the line, it ADDS one, and the customer is then
        // billed for both plans at once.
        let current = self
            .client
            .get(format!(
                "{}/v1/subscriptions/{}",
                self.base_url, subscription_id
            ))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;
        if !current.status().is_success() {
            return Err(Error::InternalError(format!(
                "Stripe does not know subscription {subscription_id}"
            )));
        }
        let current: serde_json::Value = current
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        let items = current["items"]["data"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let [item] = items else {
            // Refused rather than guessed. A subscription with two lines is a
            // shape nothing here creates, and picking one of them would move a
            // plan the customer never named.
            return Err(Error::ValidationError(format!(
                "subscription {subscription_id} has {} lines; a plan change needs exactly one",
                items.len()
            )));
        };
        let Some(item_id) = item["id"].as_str() else {
            return Err(Error::InternalError(
                "Stripe returned a subscription line with no id".to_string(),
            ));
        };

        // Already there. Answering the current state rather than posting a
        // no-op change: a double click must not raise a second proration
        // invoice for nothing.
        if item["price"]["id"].as_str() == Some(new_price_id) {
            return Ok(subscription_from(subscription_id, &current));
        }

        let form = vec![
            ("items[0][id]".to_string(), item_id.to_string()),
            ("items[0][price]".to_string(), new_price_id.to_string()),
            (
                "proration_behavior".to_string(),
                match proration {
                    // Invoice the difference NOW. The engine moves the licence
                    // off a paid invoice, so a proration that only sits as a
                    // credit is an upgrade that never lands.
                    Proration::Immediate => "always_invoice".to_string(),
                    // No credit, no charge: the new price appears on the next
                    // ordinary invoice, and the licence moves when that is paid.
                    Proration::AtRenewal => "none".to_string(),
                },
            ),
            // Fail rather than half-succeed. Without this a declined card
            // leaves the subscription `past_due` on the NEW plan — the customer
            // is upgraded and unpaid, which is the worst of both. Refused, the
            // subscription is untouched and the customer can be told to fix
            // their card in the portal.
            (
                "payment_behavior".to_string(),
                "error_if_incomplete".to_string(),
            ),
        ];

        let response = self
            .client
            .post(format!(
                "{}/v1/subscriptions/{}",
                self.base_url, subscription_id
            ))
            .basic_auth(&self.config.api_key, Some(""))
            .form(&form)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

        if !response.status().is_success() {
            // Stripe's own sentence, kept. "This customer has no attached
            // payment source" and "your card was declined" need different
            // things from the customer, and one flat message would hide which.
            let detail = response
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|e| e["error"]["message"].as_str().map(str::to_string))
                .unwrap_or_else(|| "Stripe refused the plan change".to_string());
            return Err(Error::ValidationError(detail));
        }

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        Ok(subscription_from(subscription_id, &data))
    }

    async fn verify_webhook(&self, payload: &[u8], signature: &str) -> Result<bool> {
        debug!("Verifying Stripe webhook signature");

        let webhook_secret = self
            .config
            .webhook_secret
            .as_ref()
            .ok_or_else(|| Error::InternalError("Webhook secret not configured".to_string()))?;

        // Parse the Stripe-Signature header: comma-separated `key=value` pairs,
        // e.g. `t=1610000000,v1=abc...,v0=...`. We need the timestamp `t` and
        // the (one or more) `v1` HMAC signatures.
        let mut timestamp: Option<&str> = None;
        let mut v1_signatures: Vec<&str> = Vec::new();
        for part in signature.split(',') {
            let mut kv = part.splitn(2, '=');
            match (kv.next(), kv.next()) {
                (Some("t"), Some(value)) => timestamp = Some(value.trim()),
                (Some("v1"), Some(value)) => v1_signatures.push(value.trim()),
                _ => {}
            }
        }

        let timestamp = match timestamp {
            Some(t) => t,
            None => {
                debug!("Stripe signature header missing timestamp (t=)");
                return Ok(false);
            }
        };
        if v1_signatures.is_empty() {
            debug!("Stripe signature header missing v1 signature");
            return Ok(false);
        }

        // Replay protection: reject events whose timestamp falls outside the
        // tolerance window.
        let ts: i64 = match timestamp.parse() {
            Ok(n) => n,
            Err(_) => {
                debug!("Stripe signature timestamp is not an integer");
                return Ok(false);
            }
        };
        if (Utc::now().timestamp() - ts).abs() > WEBHOOK_TOLERANCE_SECS {
            debug!("Stripe webhook timestamp outside tolerance window; rejecting");
            return Ok(false);
        }

        // Signed payload is `{timestamp}.{raw_payload}` — the timestamp first,
        // then the exact bytes Stripe sent (do not re-encode the JSON).
        let mut mac = HmacSha256::new_from_slice(webhook_secret.as_bytes())
            .map_err(|_| Error::InternalError("Invalid webhook secret".to_string()))?;
        mac.update(timestamp.as_bytes());
        mac.update(b".");
        mac.update(payload);
        let expected_signature = hex::encode(mac.finalize().into_bytes());

        // Constant-time compare against each provided v1 (Stripe may send
        // several signatures during webhook-secret rotation).
        Ok(v1_signatures
            .iter()
            .any(|sig| constant_time_compare(expected_signature.as_bytes(), sig.as_bytes())))
    }

    async fn process_webhook(&self, payload: serde_json::Value) -> Result<WebhookEvent> {
        debug!("Processing Stripe webhook");

        let event_id = payload["id"].as_str().unwrap_or("").to_string();
        let event_type = payload["type"].as_str().unwrap_or("").to_string();

        Ok(WebhookEvent {
            event_id,
            event_type,
            provider: PaymentProvider::Stripe,
            subscription_id: subscription_id_of(&payload),
            customer_id: payload["data"]["object"]["customer"]
                .as_str()
                .map(|s| s.to_string()),
            timestamp: Utc::now(),
            data: payload,
        })
    }

    async fn get_health(&self) -> Result<HealthStatus> {
        debug!("Checking Stripe provider health");

        let response = self
            .client
            .get(format!("{}/v1/charges", self.base_url))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await;

        let healthy = response.is_ok();
        let message = if healthy {
            "Stripe API is healthy".to_string()
        } else {
            "Stripe API is unreachable".to_string()
        };

        Ok(HealthStatus {
            provider: PaymentProvider::Stripe,
            healthy,
            message,
            checked_at: Utc::now(),
        })
    }

    async fn sync_webhook(&self, event_id: &str) -> Result<WebhookEvent> {
        debug!("Syncing Stripe webhook event: {}", event_id);

        let response = self
            .client
            .get(format!("{}/v1/events/{}", self.base_url, event_id))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        Ok(WebhookEvent {
            event_id: event_id.to_string(),
            event_type: data["type"].as_str().unwrap_or("").to_string(),
            provider: PaymentProvider::Stripe,
            subscription_id: subscription_id_of(&data),
            customer_id: data["data"]["object"]["customer"]
                .as_str()
                .map(|s| s.to_string()),
            timestamp: Utc::now(),
            data,
        })
    }

    async fn verify_payment(&self, subscription_id: &str) -> Result<SubscriptionData> {
        debug!(
            "Verifying Stripe payment for subscription: {}",
            subscription_id
        );

        let response = self
            .client
            .get(format!(
                "{}/v1/subscriptions/{}",
                self.base_url, subscription_id
            ))
            .basic_auth(&self.config.api_key, Some(""))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Stripe", e))?;

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        let status = match data["status"].as_str() {
            Some("active") => SubscriptionStatus::Active,
            Some("past_due") => SubscriptionStatus::PastDue,
            Some("canceled") => SubscriptionStatus::Canceled,
            Some("incomplete") => SubscriptionStatus::Incomplete,
            _ => SubscriptionStatus::Active,
        };

        Ok(SubscriptionData {
            provider_subscription_id: subscription_id.to_string(),
            customer_id: data["customer"].as_str().unwrap_or("").to_string(),
            status,
            current_period_start: Utc::now(),
            current_period_end: Utc::now(),
            cancel_at_period_end: data["cancel_at_period_end"].as_bool().unwrap_or(false),
            metadata: data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    async fn setup_mock_server() -> MockServer {
        MockServer::start().await
    }

    fn create_test_config(base_url: String) -> ProviderConfig {
        ProviderConfig {
            enabled: true,
            api_key: "test_api_key".to_string(),
            webhook_secret: Some("test_webhook_secret".to_string()),
            test_mode: true,
            merchant_account: Some("test_merchant".to_string()),
            base_url: Some(base_url),
            notification_url: None,
        }
    }

    #[tokio::test]
    async fn the_customers_cancel_sets_cancel_at_period_end_and_resume_clears_it() {
        use wiremock::matchers::body_string;
        let server = setup_mock_server().await;
        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        // Basil: the period is stated on the line, not the subscription.
        let answer = |cancel: bool| {
            json!({
                "id": "sub_1", "customer": "cus_1", "status": "active",
                "cancel_at_period_end": cancel,
                "items": {"data": [{"id": "si_1", "current_period_end": 1798761600}]}
            })
        };
        Mock::given(method("POST"))
            .and(path("/v1/subscriptions/sub_1"))
            .and(body_string("cancel_at_period_end=true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer(true)))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/subscriptions/sub_1"))
            .and(body_string("cancel_at_period_end=false"))
            .respond_with(ResponseTemplate::new(200).set_body_json(answer(false)))
            .expect(1)
            .mount(&server)
            .await;

        let cancelled = provider
            .cancel_subscription_at_period_end("sub_1")
            .await
            .unwrap();
        assert!(cancelled.cancel_at_period_end);
        assert_eq!(cancelled.status, SubscriptionStatus::Active);
        assert_eq!(cancelled.current_period_end.timestamp(), 1798761600);

        let resumed = provider
            .resume_subscription("sub_1", cancelled.current_period_end)
            .await
            .unwrap();
        assert!(!resumed.cancel_at_period_end);
        server.verify().await;
    }

    #[tokio::test]
    async fn a_subscription_stripe_ended_reads_as_cancelled() {
        let server = setup_mock_server().await;
        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_1", "customer": "cus_1", "status": "canceled"
            })))
            .mount(&server)
            .await;
        let state = provider.subscription_state("sub_1").await.unwrap();
        assert_eq!(state.status, SubscriptionStatus::Canceled);
    }

    #[tokio::test]
    async fn test_create_subscription_success() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = StripeProvider::with_base_url(config, server.uri());

        Mock::given(method("POST"))
            .and(path("/v1/subscriptions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "customer": "cus_123",
                "status": "active"
            })))
            .mount(&server)
            .await;

        let result = provider
            .create_subscription("cus_123", "price_123", None)
            .await;
        assert!(result.is_ok());
        let sub_data = result.unwrap();
        assert_eq!(sub_data.provider_subscription_id, "sub_123");
        assert_eq!(sub_data.customer_id, "cus_123");
        assert_eq!(sub_data.status, SubscriptionStatus::Active);
    }

    #[tokio::test]
    async fn test_create_subscription_failure() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = StripeProvider::with_base_url(config, server.uri());

        Mock::given(method("POST"))
            .and(path("/v1/subscriptions"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": "Invalid request"
            })))
            .mount(&server)
            .await;

        let result = provider
            .create_subscription("cus_123", "price_123", None)
            .await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_cancel_subscription_success() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = StripeProvider::with_base_url(config, server.uri());

        Mock::given(method("DELETE"))
            .and(path("/v1/subscriptions/sub_123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "customer": "cus_123",
                "status": "canceled"
            })))
            .mount(&server)
            .await;

        let result = provider.cancel_subscription("sub_123").await;
        assert!(result.is_ok());
        let sub_data = result.unwrap();
        assert_eq!(sub_data.status, SubscriptionStatus::Canceled);
    }

    #[tokio::test]
    async fn test_cancel_subscription_not_found() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = StripeProvider::with_base_url(config, server.uri());

        Mock::given(method("DELETE"))
            .and(path("/v1/subscriptions/invalid_id"))
            .respond_with(ResponseTemplate::new(404).set_body_json(json!({
                "error": "Not found"
            })))
            .mount(&server)
            .await;

        let result = provider.cancel_subscription("invalid_id").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_update_subscription_success() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = StripeProvider::with_base_url(config, server.uri());

        Mock::given(method("POST"))
            .and(path("/v1/subscriptions/sub_123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "customer": "cus_123",
                "status": "active"
            })))
            .mount(&server)
            .await;

        let result = provider.update_subscription("sub_123", None).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_verify_webhook_valid_signature() {
        let config = create_test_config("http://localhost:8000".to_string());
        let provider = StripeProvider::with_base_url(config, "http://localhost:8000".to_string());

        let payload = r#"{"id":"evt_123","type":"subscription.updated"}"#;
        // Use a current timestamp so the tolerance/replay check passes.
        let timestamp = Utc::now().timestamp().to_string();

        // Stripe signs `{timestamp}.{payload}` with HMAC-SHA256.
        let signed_content = format!("{}.{}", timestamp, payload);
        let mut mac = HmacSha256::new_from_slice(b"test_webhook_secret").unwrap();
        mac.update(signed_content.as_bytes());
        let expected_sig = hex::encode(mac.finalize().into_bytes());

        // Stripe-Signature header format: t=timestamp,v1=signature
        let signature = format!("t={},v1={}", timestamp, expected_sig);

        let result = provider
            .verify_webhook(payload.as_bytes(), &signature)
            .await;
        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[tokio::test]
    async fn test_verify_webhook_expired_timestamp() {
        let config = create_test_config("http://localhost:8000".to_string());
        let provider = StripeProvider::with_base_url(config, "http://localhost:8000".to_string());

        let payload = r#"{"id":"evt_123","type":"subscription.updated"}"#;
        // A correctly-signed event, but with a timestamp well outside the
        // tolerance window → must be rejected (replay protection).
        let timestamp = (Utc::now().timestamp() - WEBHOOK_TOLERANCE_SECS - 60).to_string();
        let signed_content = format!("{}.{}", timestamp, payload);
        let mut mac = HmacSha256::new_from_slice(b"test_webhook_secret").unwrap();
        mac.update(signed_content.as_bytes());
        let expected_sig = hex::encode(mac.finalize().into_bytes());
        let signature = format!("t={},v1={}", timestamp, expected_sig);

        let result = provider
            .verify_webhook(payload.as_bytes(), &signature)
            .await;
        assert!(result.is_ok());
        assert!(!result.unwrap(), "stale-timestamp event must be rejected");
    }

    #[tokio::test]
    async fn test_verify_webhook_invalid_signature() {
        let config = create_test_config("http://localhost:8000".to_string());
        let provider = StripeProvider::with_base_url(config, "http://localhost:8000".to_string());

        let payload = r#"{"id":"evt_123","type":"subscription.updated"}"#;
        let invalid_signature = "invalid_signature";

        let result = provider
            .verify_webhook(payload.as_bytes(), invalid_signature)
            .await;
        assert!(result.is_ok());
        assert!(!result.unwrap());
    }

    #[tokio::test]
    async fn test_verify_webhook_no_secret() {
        let mut config = create_test_config("http://localhost:8000".to_string());
        config.webhook_secret = None;
        let provider = StripeProvider::with_base_url(config, "http://localhost:8000".to_string());

        let result = provider.verify_webhook(b"payload", "sig").await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_process_webhook_event() {
        let config = create_test_config("http://localhost:8000".to_string());
        let provider = StripeProvider::with_base_url(config, "http://localhost:8000".to_string());

        let payload = json!({
            "id": "evt_123",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_456",
                    "customer": "cus_789"
                }
            }
        });

        let result = provider.process_webhook(payload).await;
        assert!(result.is_ok());
        let event = result.unwrap();
        assert_eq!(event.event_id, "evt_123");
        assert_eq!(event.event_type, "customer.subscription.updated");
        assert_eq!(event.subscription_id, Some("sub_456".to_string()));
        assert_eq!(event.customer_id, Some("cus_789".to_string()));
        assert_eq!(event.provider, PaymentProvider::Stripe);
    }

    #[tokio::test]
    async fn test_get_health_success() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = StripeProvider::with_base_url(config, server.uri());

        Mock::given(method("GET"))
            .and(path("/v1/charges"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": []
            })))
            .mount(&server)
            .await;

        let result = provider.get_health().await;
        assert!(result.is_ok());
        let health = result.unwrap();
        assert!(health.healthy);
        assert_eq!(health.provider, PaymentProvider::Stripe);
    }

    #[tokio::test]
    async fn test_sync_webhook_success() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = StripeProvider::with_base_url(config, server.uri());

        Mock::given(method("GET"))
            .and(path("/v1/events/evt_123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "evt_123",
                "type": "invoice.payment_succeeded",
                "data": {
                    "object": {
                        "id": "sub_456",
                        "customer": "cus_789"
                    }
                }
            })))
            .mount(&server)
            .await;

        let result = provider.sync_webhook("evt_123").await;
        assert!(result.is_ok());
        let event = result.unwrap();
        assert_eq!(event.event_id, "evt_123");
        assert_eq!(event.event_type, "invoice.payment_succeeded");
    }

    #[tokio::test]
    async fn test_verify_payment_active() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = StripeProvider::with_base_url(config, server.uri());

        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "customer": "cus_123",
                "status": "active",
                "cancel_at_period_end": false
            })))
            .mount(&server)
            .await;

        let result = provider.verify_payment("sub_123").await;
        assert!(result.is_ok());
        let sub_data = result.unwrap();
        assert_eq!(sub_data.status, SubscriptionStatus::Active);
        assert!(!sub_data.cancel_at_period_end);
    }

    #[tokio::test]
    async fn test_verify_payment_canceled() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = StripeProvider::with_base_url(config, server.uri());

        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "customer": "cus_123",
                "status": "canceled"
            })))
            .mount(&server)
            .await;

        let result = provider.verify_payment("sub_123").await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap().status, SubscriptionStatus::Canceled);
    }

    #[tokio::test]
    async fn test_verify_payment_past_due() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = StripeProvider::with_base_url(config, server.uri());

        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "customer": "cus_123",
                "status": "past_due"
            })))
            .mount(&server)
            .await;

        let result = provider.verify_payment("sub_123").await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap().status, SubscriptionStatus::PastDue);
    }

    #[tokio::test]
    async fn test_verify_payment_incomplete() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = StripeProvider::with_base_url(config, server.uri());

        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "customer": "cus_123",
                "status": "incomplete"
            })))
            .mount(&server)
            .await;

        let result = provider.verify_payment("sub_123").await;
        assert!(result.is_ok());
        assert_eq!(result.unwrap().status, SubscriptionStatus::Incomplete);
    }

    #[test]
    fn test_constant_time_compare_equal() {
        assert!(constant_time_compare(b"hello", b"hello"));
    }

    #[test]
    fn test_constant_time_compare_different() {
        assert!(!constant_time_compare(b"hello", b"world"));
    }

    #[test]
    fn test_constant_time_compare_different_lengths() {
        assert!(!constant_time_compare(b"hello", b"hi"));
    }

    // ── subscription id: the tie between a subscription's several events ─────

    #[test]
    fn subscription_id_from_modern_invoice_parent() {
        // API 2025-11: the invoice's `subscription` moved under `parent`.
        let p = serde_json::json!({"data": {"object": {
            "object": "invoice", "id": "in_1",
            "parent": {"subscription_details": {"subscription": "sub_1"}},
        }}});
        assert_eq!(subscription_id_of(&p), Some("sub_1".to_string()));
    }

    #[test]
    fn subscription_id_from_legacy_invoice_field() {
        let p = serde_json::json!({"data": {"object": {
            "object": "invoice", "id": "in_1", "subscription": "sub_1",
        }}});
        assert_eq!(subscription_id_of(&p), Some("sub_1".to_string()));
    }

    #[test]
    fn subscription_id_from_checkout_session() {
        let p = serde_json::json!({"data": {"object": {
            "object": "checkout.session", "id": "cs_1", "subscription": "sub_1",
        }}});
        assert_eq!(subscription_id_of(&p), Some("sub_1".to_string()));
    }

    #[test]
    fn subscription_event_reports_its_own_id() {
        let p = serde_json::json!({"data": {"object": {
            "object": "subscription", "id": "sub_1",
        }}});
        assert_eq!(subscription_id_of(&p), Some("sub_1".to_string()));
    }

    #[test]
    fn subscription_event_recognised_by_type_without_discriminator() {
        // Some payloads (and every hand-written fixture) omit the `object`
        // discriminator; the event type alone must be enough.
        let p = serde_json::json!({
            "type": "customer.subscription.deleted",
            "data": {"object": {"id": "sub_1", "customer": "cus_1"}},
        });
        assert_eq!(subscription_id_of(&p), Some("sub_1".to_string()));
    }

    /// The regression that made dedup useless: checkout and invoice of ONE
    /// subscription must agree, and must NOT be the event object's own id.
    #[test]
    fn checkout_and_invoice_of_one_subscription_agree() {
        let checkout = serde_json::json!({"data": {"object": {
            "object": "checkout.session", "id": "cs_1", "subscription": "sub_1",
        }}});
        let invoice = serde_json::json!({"data": {"object": {
            "object": "invoice", "id": "in_1",
            "parent": {"subscription_details": {"subscription": "sub_1"}},
        }}});
        assert_eq!(subscription_id_of(&checkout), subscription_id_of(&invoice));
        assert_ne!(subscription_id_of(&checkout), Some("cs_1".to_string()));
    }

    #[test]
    fn one_time_payment_has_no_subscription_id() {
        // No subscription anywhere → None, so the caller falls back to a
        // one-time purchase identifier instead of inventing a subscription.
        let p = serde_json::json!({"data": {"object": {
            "object": "checkout.session", "id": "cs_1", "payment_intent": "pi_1",
        }}});
        assert_eq!(subscription_id_of(&p), None);
    }
    // ── Taking our intake back off their account ────────────────────────
    //
    // An endpoint outlives the credentials that made it. Left behind, it
    // retries a delivery nobody can verify for days — and it makes the NEXT
    // setup permanently broken, because Stripe reveals a signing secret only
    // at creation: a second setup reuses the endpoint, stores no secret, and
    // every payment then fails its signature check.

    #[tokio::test]
    async fn removing_an_endpoint_deletes_the_one_on_that_url() {
        let server = setup_mock_server().await;
        Mock::given(method("GET"))
            .and(path("/v1/webhook_endpoints"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [
                    {"id": "we_other", "url": "https://example.test/other"},
                    {"id": "we_ours", "url": "https://engine.test/api/v1/webhooks/stripe/t/acme"}
                ]
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/webhook_endpoints/we_ours"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"deleted": true})))
            .mount(&server)
            .await;

        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        let removed = provider
            .remove_webhook_endpoint("https://engine.test/api/v1/webhooks/stripe/t/acme")
            .await
            .expect("Stripe answered");
        assert!(removed);
    }

    #[tokio::test]
    async fn removing_an_endpoint_that_is_not_there_is_not_an_error() {
        // An ISV who never finished setting up, or who removed it by hand.
        // Reporting a failure would make a clean disconnection look broken.
        let server = setup_mock_server().await;
        Mock::given(method("GET"))
            .and(path("/v1/webhook_endpoints"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "data": [] })))
            .mount(&server)
            .await;

        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        assert!(!provider
            .remove_webhook_endpoint("https://engine.test/api/v1/webhooks/stripe/t/acme")
            .await
            .expect("Stripe answered"));
    }

    #[tokio::test]
    async fn a_refused_delete_is_reported_rather_than_swallowed() {
        // A restricted key can list and not delete. Answering "removed" would
        // leave the endpoint calling us while everything says it is gone.
        let server = setup_mock_server().await;
        Mock::given(method("GET"))
            .and(path("/v1/webhook_endpoints"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"id": "we_ours", "url": "https://engine.test/hook"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/v1/webhook_endpoints/we_ours"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;

        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        assert!(provider
            .remove_webhook_endpoint("https://engine.test/hook")
            .await
            .is_err());
    }

    /// The example this provider offers is one of ITS OWN identifiers.
    ///
    /// The field where a seller pastes one used to show a different provider's
    /// shape whatever account was selected — a hint that is actively wrong is
    /// worse than none. a Price object id starts with `price_`.
    #[test]
    fn the_price_identifier_example_is_this_providers_own() {
        let caps = StripeProvider::new(create_test_config("https://unused.example".to_string()))
            .capabilities();
        assert!(
            caps.price_id_example.starts_with("price_"),
            "example {:?} is not this provider's shape",
            caps.price_id_example
        );
    }
}

#[cfg(test)]
mod checkout_email_tests {
    use super::*;
    use std::collections::BTreeMap;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, Request, ResponseTemplate,
    };

    fn params(email: Option<&str>) -> CheckoutParams {
        let mut metadata = BTreeMap::new();
        metadata.insert("sawabona_tenant".to_string(), "acme".to_string());
        if let Some(e) = email {
            metadata.insert("customer_email".to_string(), e.to_string());
        }
        CheckoutParams {
            price_id: "price_123".into(),
            success_url: "https://example.test/ok".into(),
            cancel_url: "https://example.test/no".into(),
            metadata,
            checkout_page_url: None,
            one_off: false,
            seats: 1,
            amount_minor: None,
            currency: None,
        }
    }

    async fn form_sent(p: CheckoutParams) -> String {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/checkout/sessions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "cs_test_1", "url": "https://checkout.test/1"
            })))
            .mount(&server)
            .await;
        let cfg = ProviderConfig {
            enabled: true,
            api_key: "sk_test".into(),
            webhook_secret: None,
            test_mode: true,
            merchant_account: None,
            base_url: Some(server.uri()),
            notification_url: None,
        };
        let provider = StripeProvider::with_base_url(cfg, server.uri());
        provider.create_checkout_session(&p).await.unwrap();
        let reqs: Vec<Request> = server.received_requests().await.unwrap();
        String::from_utf8(reqs[0].body.clone()).unwrap()
    }

    #[tokio::test]
    async fn the_buyer_s_address_reaches_stripe() {
        // **The defect this pins.** The address travelled in metadata only, so
        // Stripe asked for it again on its own page and nothing tied the two
        // together: a buyer could pay as one address and have the licence
        // delivered to another. Sent here, the receipt, the Stripe customer and
        // the licence all name the same person.
        let body = form_sent(params(Some("buyer@acme.test"))).await;
        assert!(
            body.contains("customer_email=buyer%40acme.test"),
            "the session must carry the address, got: {body}"
        );
    }

    #[tokio::test]
    async fn no_address_means_no_field() {
        // Stripe rejects an empty customer_email outright, which would turn a
        // missing address into a failed checkout instead of one that asks.
        let body = form_sent(params(None)).await;
        assert!(!body.contains("customer_email="), "got: {body}");
    }

    #[tokio::test]
    async fn a_blank_address_is_not_sent() {
        let body = form_sent(params(Some("   "))).await;
        assert!(!body.contains("customer_email=%20"), "got: {body}");
    }
}

#[cfg(test)]
mod plan_change_tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    async fn setup_mock_server() -> MockServer {
        MockServer::start().await
    }

    fn create_test_config(base_url: String) -> ProviderConfig {
        ProviderConfig {
            enabled: true,
            api_key: "test_api_key".to_string(),
            webhook_secret: Some("test_webhook_secret".to_string()),
            test_mode: true,
            merchant_account: Some("test_merchant".to_string()),
            base_url: Some(base_url),
            notification_url: None,
        }
    }

    /// The body Stripe is actually sent, so the encoding is asserted and not
    /// assumed. `create_subscription` posted JSON for months: Stripe does not
    /// reject a JSON body, it receives it with no parameters at all.
    async fn captured_body(server: &MockServer) -> String {
        let requests = server.received_requests().await.unwrap();
        let post = requests
            .iter()
            .rfind(|r| r.method == wiremock::http::Method::POST)
            .expect("no POST reached the server");
        String::from_utf8(post.body.clone()).unwrap()
    }

    fn one_line_subscription(price: &str) -> serde_json::Value {
        json!({
            "id": "sub_1",
            "customer": "cus_1",
            "current_period_start": 1_700_000_000,
            "current_period_end": 1_702_000_000,
            "cancel_at_period_end": false,
            "items": {"data": [{"id": "si_1", "price": {"id": price}}]},
        })
    }

    #[tokio::test]
    async fn upgrade_replaces_the_line_and_invoices_now() {
        let server = setup_mock_server().await;
        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(one_line_subscription("price_old")),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/subscriptions/sub_1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(one_line_subscription("price_new")),
            )
            .mount(&server)
            .await;

        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        let out = provider
            .change_subscription_price("sub_1", "price_new", Proration::Immediate)
            .await
            .unwrap();

        let body = captured_body(&server).await;
        // The item ID is what makes this a REPLACEMENT. Without it Stripe adds
        // a second line and the customer pays for both plans at once.
        assert!(body.contains("items%5B0%5D%5Bid%5D=si_1"), "{body}");
        assert!(body.contains("items%5B0%5D%5Bprice%5D=price_new"), "{body}");
        assert!(body.contains("proration_behavior=always_invoice"), "{body}");
        // A declined card must leave the subscription where it was, not on the
        // new plan and unpaid.
        assert!(
            body.contains("payment_behavior=error_if_incomplete"),
            "{body}"
        );
        // The period end is READ. It is the date a deferred move takes effect.
        assert_eq!(out.current_period_end.timestamp(), 1_702_000_000);
    }

    #[tokio::test]
    async fn downgrade_bills_nothing_now() {
        let server = setup_mock_server().await;
        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(one_line_subscription("price_old")),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/subscriptions/sub_1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(one_line_subscription("price_new")),
            )
            .mount(&server)
            .await;

        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        provider
            .change_subscription_price("sub_1", "price_new", Proration::AtRenewal)
            .await
            .unwrap();

        let body = captured_body(&server).await;
        assert!(body.contains("proration_behavior=none"), "{body}");
    }

    #[tokio::test]
    async fn moving_to_the_price_it_is_already_on_posts_nothing() {
        let server = setup_mock_server().await;
        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(one_line_subscription("price_same")),
            )
            .mount(&server)
            .await;

        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        provider
            .change_subscription_price("sub_1", "price_same", Proration::Immediate)
            .await
            .unwrap();

        // No POST was mounted: a second click must not raise a second
        // proration invoice for a change that is not one.
        let requests = server.received_requests().await.unwrap();
        assert!(requests
            .iter()
            .all(|r| r.method == wiremock::http::Method::GET));
    }

    #[tokio::test]
    async fn a_subscription_with_two_lines_is_refused_not_guessed() {
        let server = setup_mock_server().await;
        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_1",
                "items": {"data": [
                    {"id": "si_1", "price": {"id": "price_a"}},
                    {"id": "si_2", "price": {"id": "price_b"}},
                ]},
            })))
            .mount(&server)
            .await;

        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        let err = provider
            .change_subscription_price("sub_1", "price_new", Proration::Immediate)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("exactly one"), "{err}");
    }

    #[tokio::test]
    async fn stripes_own_sentence_survives_a_refusal() {
        let server = setup_mock_server().await;
        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_1"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(one_line_subscription("price_old")),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(402).set_body_json(json!({
                "error": {"message": "Your card was declined."}
            })))
            .mount(&server)
            .await;

        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        let err = provider
            .change_subscription_price("sub_1", "price_new", Proration::Immediate)
            .await
            .unwrap_err()
            .to_string();
        // "no attached payment source" and "card was declined" need different
        // things from the customer; one flat message would hide which.
        assert!(err.contains("card was declined"), "{err}");
    }

    #[tokio::test]
    async fn metadata_is_form_encoded_not_json() {
        let server = setup_mock_server().await;
        Mock::given(method("POST"))
            .and(path("/v1/subscriptions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "sub_1"})))
            .mount(&server)
            .await;

        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        provider
            .create_subscription("cus_1", "price_1", Some(json!({"tenant": "acme"})))
            .await
            .unwrap();

        let body = captured_body(&server).await;
        assert!(body.contains("customer=cus_1"), "{body}");
        assert!(body.contains("items%5B0%5D%5Bprice%5D=price_1"), "{body}");
        assert!(body.contains("metadata%5Btenant%5D=acme"), "{body}");
    }
}

#[cfg(test)]
mod usage_tests {
    use super::*;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    fn cfg(uri: &str) -> ProviderConfig {
        ProviderConfig {
            enabled: true,
            api_key: "sk_test".into(),
            webhook_secret: None,
            test_mode: true,
            merchant_account: None,
            base_url: Some(uri.to_string()),
            notification_url: None,
        }
    }

    fn report(total: u64, already: u64) -> UsageReport {
        UsageReport {
            subscription_ref: "sub_1".into(),
            meter: "evidence_entries".into(),
            quantity: total,
            already_reported: already,
            period: "2026-09".into(),
            idempotency_key: "tenant-7:evidence_entries:2026-09".into(),
            price_lookup_key: Some("evidence_entries_alchemy".into()),
        }
    }

    async fn mount_subscription(server: &MockServer, items: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                serde_json::json!({ "id": "sub_1", "customer": "cus_1", "items": { "data": items } }),
            ))
            .mount(server)
            .await;
    }

    async fn mount_meter_event(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/v1/billing/meter_events"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "object": "billing.meter_event"
            })))
            .mount(server)
            .await;
    }

    fn metered_line() -> serde_json::Value {
        serde_json::json!([{
            "id": "si_metered",
            "price": { "recurring": { "usage_type": "metered", "meter": "mtr_1" } }
        }])
    }

    fn posted<'a>(reqs: &'a [Request], suffix: &str) -> Option<&'a Request> {
        reqs.iter()
            .find(|r| r.method == wiremock::http::Method::POST && r.url.path().ends_with(suffix))
    }

    #[test]
    fn the_capability_and_the_method_agree() {
        // A capability that were true beside a defaulted `report_usage` would
        // send a gateway on accepting volume nothing can invoice.
        let provider =
            StripeProvider::with_base_url(cfg("https://x.test"), "https://x.test".into());
        assert!(provider.capabilities().meters_usage);
    }

    #[tokio::test]
    async fn the_event_carries_the_difference_not_the_total() {
        // A meter sums what it receives. Sending 1400 twice would bill 2800.
        let server = MockServer::start().await;
        mount_subscription(&server, metered_line()).await;
        mount_meter_event(&server).await;

        let provider = StripeProvider::with_base_url(cfg(&server.uri()), server.uri());
        provider.report_usage(&report(1400, 1000)).await.unwrap();

        let reqs: Vec<Request> = server.received_requests().await.unwrap();
        let post = posted(&reqs, "/meter_events").expect("a meter event");
        let body = String::from_utf8(post.body.clone()).unwrap();
        assert!(body.contains("payload%5Bvalue%5D=400"), "{body}");
        assert!(body.contains("event_name=evidence_entries"), "{body}");
        assert!(body.contains("stripe_customer_id%5D=cus_1"), "{body}");
        // The identifier ends with the total, so the same report twice is
        // dropped by Stripe rather than added again.
        assert!(
            body.contains("identifier=tenant-7%3Aevidence_entries%3A2026-09%3A1400"),
            "{body}"
        );
    }

    #[tokio::test]
    async fn a_total_already_delivered_sends_nothing() {
        let server = MockServer::start().await;
        mount_subscription(&server, metered_line()).await;
        mount_meter_event(&server).await;

        let provider = StripeProvider::with_base_url(cfg(&server.uri()), server.uri());
        provider.report_usage(&report(1400, 1400)).await.unwrap();

        let reqs: Vec<Request> = server.received_requests().await.unwrap();
        assert!(posted(&reqs, "/meter_events").is_none(), "nothing to send");
    }

    #[tokio::test]
    async fn a_subscription_without_a_metered_line_is_given_one() {
        // Every subscription sold before the price existed has none, and an
        // operator should not have to go and find them.
        let server = MockServer::start().await;
        mount_subscription(
            &server,
            serde_json::json!([{
                "id": "si_flat",
                "price": { "recurring": { "usage_type": "licensed" } }
            }]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path("/v1/prices"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{ "id": "price_metered_1" }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/subscription_items"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "si_new"
            })))
            .mount(&server)
            .await;
        mount_meter_event(&server).await;

        let provider = StripeProvider::with_base_url(cfg(&server.uri()), server.uri());
        provider.report_usage(&report(1400, 0)).await.unwrap();

        let reqs: Vec<Request> = server.received_requests().await.unwrap();
        let attach = posted(&reqs, "/subscription_items").expect("the line was attached");
        let body = String::from_utf8(attach.body.clone()).unwrap();
        assert!(body.contains("price=price_metered_1"), "{body}");
        assert!(body.contains("subscription=sub_1"), "{body}");
        // No quantity on a metered item: the meter supplies it.
        assert!(!body.contains("quantity="), "{body}");
    }

    #[tokio::test]
    async fn a_price_that_does_not_exist_is_a_fault_not_a_success() {
        // Answering Ok to a report nothing will ever invoice is the silence
        // this whole path exists to remove.
        let server = MockServer::start().await;
        mount_subscription(
            &server,
            serde_json::json!([{ "id": "si_flat", "price": { "recurring": {} } }]),
        )
        .await;
        Mock::given(method("GET"))
            .and(path("/v1/prices"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": [] })),
            )
            .mount(&server)
            .await;

        let provider = StripeProvider::with_base_url(cfg(&server.uri()), server.uri());
        let err = provider.report_usage(&report(1400, 0)).await.unwrap_err();
        assert!(format!("{err}").contains("lookup_key"), "{err}");
    }

    #[tokio::test]
    async fn cancelling_invoices_what_was_used_and_not_yet_billed() {
        // A subscription cancelled mid-period never reaches the moment its
        // metered volume would have been invoiced. Without `invoice_now` the
        // customer keeps everything consumed since the last invoice — and the
        // customer who cancels is exactly the one who will not be billed later.
        let server = MockServer::start().await;
        Mock::given(method("DELETE"))
            .and(path("/v1/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "id": "sub_1", "customer": "cus_1", "status": "canceled"
            })))
            .mount(&server)
            .await;

        let provider = StripeProvider::with_base_url(cfg(&server.uri()), server.uri());
        provider.cancel_subscription("sub_1").await.unwrap();

        let reqs: Vec<Request> = server.received_requests().await.unwrap();
        let body = String::from_utf8(reqs[0].body.clone()).unwrap();
        assert!(body.contains("invoice_now=true"), "{body}");
        // The flat fee for a period already begun is not refunded.
        assert!(body.contains("prorate=false"), "{body}");
    }

    #[tokio::test]
    async fn a_refusal_is_propagated_rather_than_swallowed() {
        let server = MockServer::start().await;
        mount_subscription(&server, metered_line()).await;
        Mock::given(method("POST"))
            .and(path("/v1/billing/meter_events"))
            .respond_with(ResponseTemplate::new(400).set_body_string("no such meter"))
            .mount(&server)
            .await;

        let provider = StripeProvider::with_base_url(cfg(&server.uri()), server.uri());
        assert!(provider.report_usage(&report(1400, 0)).await.is_err());
    }
}

#[cfg(test)]
mod cancel_usage_tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    async fn setup_mock_server() -> MockServer {
        MockServer::start().await
    }

    fn create_test_config(base_url: String) -> ProviderConfig {
        ProviderConfig {
            enabled: true,
            api_key: "test_api_key".to_string(),
            webhook_secret: Some("test_webhook_secret".to_string()),
            test_mode: true,
            merchant_account: None,
            base_url: Some(base_url),
            notification_url: None,
        }
    }

    /// The caller decides whether consumed usage is invoiced on the way out.
    #[tokio::test]
    async fn a_cancellation_invoices_pending_usage_only_when_asked() {
        use sawabona_core::services::payments::PendingUsage;
        for (usage, expected) in [
            (PendingUsage::Invoice, "invoice_now=true"),
            (PendingUsage::Waive, "invoice_now=false"),
        ] {
            let server = setup_mock_server().await;
            let provider =
                StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
            Mock::given(method("DELETE"))
                .and(path("/v1/subscriptions/sub_9"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "id": "sub_9", "customer": "cus_9", "status": "canceled"
                })))
                .expect(1)
                .mount(&server)
                .await;
            provider
                .cancel_subscription_with("sub_9", usage)
                .await
                .unwrap();
            let body = String::from_utf8(server.received_requests().await.unwrap()[0].body.clone())
                .unwrap();
            assert!(body.contains(expected), "{usage:?}: {body}");
            assert!(body.contains("prorate=false"), "{body}");
        }
        // The plain call keeps its old meaning.
        let server = setup_mock_server().await;
        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        Mock::given(method("DELETE"))
            .and(path("/v1/subscriptions/sub_9"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"id": "sub_9"})))
            .mount(&server)
            .await;
        provider.cancel_subscription("sub_9").await.unwrap();
        let body =
            String::from_utf8(server.received_requests().await.unwrap()[0].body.clone()).unwrap();
        assert!(body.contains("invoice_now=true"), "{body}");
    }

    #[tokio::test]
    async fn a_subscription_already_cancelled_at_stripe_is_cancelled() {
        let server = setup_mock_server().await;
        let provider =
            StripeProvider::with_base_url(create_test_config(server.uri()), server.uri());
        Mock::given(method("DELETE"))
            .and(path("/v1/subscriptions/sub_9"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": {"code": "resource_missing"}
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/subscriptions/sub_9"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_9", "customer": "cus_9", "status": "canceled"
            })))
            .mount(&server)
            .await;
        assert!(provider.cancel_subscription("sub_9").await.is_ok());
    }
}
