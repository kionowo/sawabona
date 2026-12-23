//! Flutterwave payment provider implementation

use async_trait::async_trait;
use chrono::Utc;
use serde_json::json;
use tracing::debug;

use sawabona_core::error::{Error, Result};
use sawabona_core::services::payments::{
    hosted, CheckoutParams, CheckoutSession, HealthStatus, PaymentProvider, PaymentProviderTrait,
    PaymentReceipt, ProviderCapabilities, ProviderConfig, SubscriptionData, SubscriptionStatus,
    WebhookEvent,
};

/// Default Flutterwave API base URL. Override via `ProviderConfig::base_url`
/// (populated from `SAWABONA_PAYMENT__FLUTTERWAVE__BASE_URL` at factory load).
const DEFAULT_BASE_URL: &str = "https://api.flutterwave.com/v3";

/// A decimal amount as Flutterwave writes it — a JSON number, sometimes a
/// string — as text, ready for the currency-aware conversion.
fn major_decimal(v: &serde_json::Value) -> Option<String> {
    v.as_str()
        .map(str::to_string)
        .or_else(|| v.as_f64().map(|f| f.to_string()))
}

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

/// Classify a health-probe HTTP response. A reachable endpoint is **not**
/// sufficient: a non-2xx status (e.g. 401 for bad credentials, 5xx for a
/// provider outage) is reported as unhealthy, with the status code and a short
/// snippet of the response body so the admin console surfaces the cause.
async fn classify_health_response(
    provider_name: &str,
    response: reqwest::Result<reqwest::Response>,
) -> (bool, String) {
    match response {
        Ok(resp) => {
            let status = resp.status();
            if status.is_success() {
                (true, format!("{} API is healthy", provider_name))
            } else {
                let body = resp.text().await.unwrap_or_default();
                let snippet: String = body.chars().take(200).collect();
                (
                    false,
                    format!("{} API returned {}: {}", provider_name, status, snippet),
                )
            }
        }
        Err(e) => (
            false,
            format!("{} API is unreachable: {}", provider_name, e),
        ),
    }
}

/// Flutterwave payment provider
pub struct FlutterwaveProvider {
    config: ProviderConfig,
    client: reqwest::Client,
    base_url: String,
}

impl FlutterwaveProvider {
    /// Create a new Flutterwave provider
    pub fn new(config: ProviderConfig) -> Self {
        // Flutterwave's REST surface is versioned at `/v3`. The default base URL
        // already includes it; per-method paths below are therefore expressed
        // relative to that root (e.g. `/subscriptions`, not `/v1/subscriptions`).
        // Trim any trailing slash so `{base}/subscriptions` never yields `//`.
        let base_url = config
            .base_url
            .clone()
            .unwrap_or_else(|| DEFAULT_BASE_URL.to_string())
            .trim_end_matches('/')
            .to_string();

        Self {
            config,
            client: sawabona_core::services::payments::http::client(),
            base_url,
        }
    }
}

impl FlutterwaveProvider {
    /// The `meta` a transaction was created with, read back from the provider.
    ///
    /// Looked up by OUR OWN reference rather than the provider's id: `tx_ref`
    /// is what we generated when the payment was opened, so it is present on
    /// every event shape and needs no id mapping.
    async fn fetch_transaction_meta(&self, tx_ref: &str) -> Result<Option<serde_json::Value>> {
        let resp = self
            .client
            .get(format!(
                "{}/transactions/verify_by_reference?tx_ref={}",
                self.base_url,
                urlencoding_minimal(tx_ref)
            ))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| {
                sawabona_core::services::payments::http::request_error("Flutterwave", e)
            })?;

        if !resp.status().is_success() {
            return Ok(None);
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let meta = &body["data"]["meta"];
        Ok(meta
            .as_object()
            .filter(|m| !m.is_empty())
            .map(|_| meta.clone()))
    }
}

/// Percent-encode the few characters a reference could carry that a query
/// string cannot. Our references are `saw-<hex>-<millis>`, so this is a guard
/// against a future format rather than a general encoder.
fn urlencoding_minimal(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' | '~' => c.to_string(),
            other => format!("%{:02X}", other as u32),
        })
        .collect()
}

#[async_trait]
impl PaymentProviderTrait for FlutterwaveProvider {
    /// `FLWSECK_TEST-…` is a test secret; `FLWSECK-…` is live.
    fn is_test_mode(&self) -> Option<bool> {
        Some(self.config.api_key.contains("_TEST"))
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            hosted_checkout: true,
            // The reason this provider is wired at all. A wallet cannot be
            // tokenised, so it cannot carry a subscription — a single payment
            // is the ONLY shape that reaches the customers it serves.
            one_off_checkout: true,
            mobile_money: true,
            // Neither exists here. A hosted portal is Stripe's; and no payload
            // this provider publishes states a paid-through date, so a renewal
            // is extended from the cadence pinned on the price mapping instead.
            billing_portal: false,
            states_period_end: false,
            // Verified 2026-08-03 on a real payment: the buyer received the
            // provider's own receipt — amount, method and a PDF — in the
            // inbox. Ours beside it was a second receipt for one payment, and
            // it was the one that landed in spam.
            // No price object at all: a hosted payment is opened with an
            // amount and a currency, so ours is the only place it can live.
            owns_prices: false,
            emails_receipt: true,
            // No price object exists here, so there is nothing to copy from a
            // dashboard: the identifier is a NAME the seller chooses, and it is
            // what the amount beside it is filed under.
            price_id_example: "starter-monthly",
            // A Flutterwave payment plan is fixed for the life of the
            // subscription: the API cancels and re-subscribes, it does not
            // move one. Same reason as Paystack.
            changes_plan_in_place: false,
            // Mobile money and cards on a fixed plan. Nothing here invoices a
            // quantity somebody measured.
            meters_usage: false,
            // Its own cancellation announces the subscription as over at
            // once, and the engine ends the licence on that event: a period-end
            // cancel here would cut off somebody who has paid.
            bills_plan_change_now: false,
            cancels_at_period_end: false,
            resumes_cancellation: false,
            reactivates_suspended: false,
        }
    }

    /// What a completed payment amounted to, read back from the provider.
    ///
    /// Looked up by OUR reference, like the metadata: `tx_ref` is present on
    /// every shape and needs no id mapping.
    ///
    /// **There is no hosted receipt URL to give.** This provider mails its own
    /// receipt to the buyer and keeps the PDF behind a merchant dashboard
    /// login, so there is nothing a customer could open. The receipt we send
    /// therefore carries the amount and the reference and no link — which is
    /// still a receipt, and is more than the nothing that was sent before.
    async fn payment_receipt(&self, payment_ref: &str) -> Result<Option<PaymentReceipt>> {
        // **Two kinds of reference reach here.** The receipt paths pass OUR
        // `tx_ref` (always `saw-…`). The refund path passes the refund's
        // `charge_id`, which is Flutterwave's numeric transaction id — and
        // looking that up as a `tx_ref` found nothing, so every refund was
        // sized against no payment and read as partial. A number is asked by
        // id; anything else by reference.
        let url = if !payment_ref.is_empty() && payment_ref.bytes().all(|b| b.is_ascii_digit()) {
            format!("{}/transactions/{}/verify", self.base_url, payment_ref)
        } else {
            format!(
                "{}/transactions/verify_by_reference?tx_ref={}",
                self.base_url,
                urlencoding_minimal(payment_ref)
            )
        };
        let resp = self
            .client
            .get(url)
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| {
                sawabona_core::services::payments::http::request_error("Flutterwave", e)
            })?;

        // **"No such payment" and "could not ask" are different answers.**
        // Every failure used to be `Ok(None)`, which the refund path reads as
        // "partial": an outage while a full refund arrived kept the licence
        // valid and acknowledged the event. Flutterwave answers an unknown
        // transaction with 400 ("No transaction was found") or 404; those are
        // `None`. Anything else is an error, so the event is refused and sent
        // again.
        let status = resp.status();
        if !status.is_success() {
            if hosted::payment_is_absent(status) || status == reqwest::StatusCode::BAD_REQUEST {
                debug!(
                    "Flutterwave does not know payment {} (HTTP {}); no receipt",
                    payment_ref, status
                );
                return Ok(None);
            }
            return Err(hosted::payment_unreadable(
                "Flutterwave",
                payment_ref,
                status,
            ));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let data = &body["data"];
        if data["status"].as_str() != Some("successful") {
            return Ok(None);
        }

        // MAJOR units on the wire here, minor units in ours — the mirror of
        // the conversion done when the payment was opened, and by the same
        // currency-aware rule: 5000 XOF is 5000, not 500000.
        let currency = data["currency"].as_str().unwrap_or("").to_string();
        let amount = major_decimal(&data["amount"])
            .and_then(|a| hosted::minor_units_for(&a, &currency))
            .unwrap_or(0);
        Ok(Some(PaymentReceipt {
            receipt_url: None,
            // The provider's own reference for the payment, which is what a
            // buyer would quote when asking about it.
            receipt_number: data["flw_ref"]
                .as_str()
                .or_else(|| data["tx_ref"].as_str())
                .map(str::to_string),
            amount,
            currency,
            paid_at: data["created_at"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.timestamp()),
            method: data["payment_type"].as_str().map(str::to_string),
        }))
    }

    /// Open a hosted payment page — the route to a mobile-money wallet.
    ///
    /// **Why this could not be written before now.** This provider is told an
    /// AMOUNT; it has no price object to point at. `CheckoutParams` carried
    /// only a `price_id`, which is Stripe's model, so there was nothing to send
    /// and the one path to a wallet was unbuildable. The amount now travels,
    /// read from the price mapping.
    ///
    /// Refuses rather than guesses when it is missing. Opening a payment page
    /// for an amount nobody chose is the worst failure available here — worse
    /// than not opening one, because the customer finds out by being charged.
    fn can_verify_credentials(&self) -> bool {
        true
    }

    /// Prove the key before anything is stored against it.
    ///
    /// `/balances` is the cheapest authenticated read this provider offers: it
    /// needs a valid key and touches no customer and no transaction.
    async fn verify_credentials(&self) -> Result<()> {
        let resp = self
            .client
            .get(format!("{}/balances", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| {
                sawabona_core::services::payments::http::request_error("Flutterwave", e)
            })?;

        let status = resp.status();
        let payload: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        // Reports failure inside a 200 as well as by status, as it does
        // everywhere else.
        if status.is_success() && payload["status"].as_str() != Some("error") {
            return Ok(());
        }
        Err(hosted::refuse(
            "Flutterwave",
            status,
            &payload,
            &[&["message"]],
        ))
    }

    /// Registration is a dashboard field here, and there are TWO of them.
    ///
    /// This provider keeps one webhook URL per environment — live and test are
    /// configured separately — set by hand, with no API to change either. An
    /// ISV who fills in only one gets a rail that works in exactly one mode and
    /// says nothing about the other.
    ///
    /// Worth naming rather than answering "not supported": the second field is
    /// the one people miss.
    fn webhook_setup_url(&self) -> Option<&'static str> {
        Some("https://app.flutterwave.com/dashboard/settings/webhooks/live")
    }

    async fn create_checkout_session(&self, params: &CheckoutParams) -> Result<CheckoutSession> {
        let Some(amount_minor) = params.amount_minor else {
            return Err(Error::ValidationError(
                "this provider is told an amount, not a price id, and the price \
                 mapping states none. Set amount_minor and currency on the \
                 mapping before selling through it."
                    .to_string(),
            ));
        };
        let currency = params.currency.clone().unwrap_or_else(|| "NGN".to_string());

        // This provider requires a customer email and answers "One or more
        // required parameters missing" without one — a message that names
        // nothing and sends the reader looking through five fields. Refuse
        // here, naming the one that is absent.
        let email = params
            .metadata
            .get("customer_email")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                Error::ValidationError(
                    "this provider requires the buyer's email; pass it as \
                     `customer_email` in the checkout metadata"
                        .to_string(),
                )
            })?
            .to_string();

        // Seats multiply the charge, exactly as a quantity does elsewhere. A
        // provider that is told a total must be told the TOTAL.
        let seats = params.seats.max(1) as i64;
        let total_minor = amount_minor.saturating_mul(seats);
        // Major units: this provider is given "12.50", not 1250. Sending minor
        // units here would charge a hundred times the price.
        //
        // And by the CURRENCY's exponent. XOF, XAF, UGX and RWF have no minor
        // unit: 5000 XOF is "5000", and dividing by a hundred as for naira
        // charged a West African buyer fifty francs for a five-thousand-franc
        // licence.
        let amount = hosted::major_units_for(total_minor, &currency);

        // Our own reference for this attempt. It is echoed back on the webhook
        // and is what makes a redelivery identifiable — the provider does not
        // supply one before the payment exists.
        let tx_ref = format!(
            "saw-{}-{}",
            params
                .metadata
                .get("sawabona_tenant")
                .map(|t| t.replace('-', ""))
                .unwrap_or_else(|| "notenant".to_string()),
            Utc::now().timestamp_millis()
        );

        let mut meta = serde_json::Map::new();
        for (k, v) in &params.metadata {
            meta.insert(k.clone(), serde_json::Value::String(v.clone()));
        }
        // The price the session was opened for. A hosted payment carries no
        // line items, so without this the webhook has nothing to resolve a
        // product from — the same gap that made Stripe's session event useless
        // until it was stamped.
        meta.insert(
            "sawabona_plan_id".to_string(),
            serde_json::Value::String(params.price_id.clone()),
        );

        let body = json!({
            "tx_ref": tx_ref,
            "amount": amount,
            "currency": currency,
            "redirect_url": params.success_url,
            // Comma-separated, and the wallet options are the point. Cards stay
            // in the list: a customer who has one should not be forced onto a
            // wallet to buy from a provider that takes both.
            "payment_options": "card,mobilemoney,ussd,banktransfer",
            "meta": serde_json::Value::Object(meta),
            "customer": {"email": email},
        });

        let resp = self
            .client
            .post(format!("{}/payments", self.base_url))
            .bearer_auth(&self.config.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                sawabona_core::services::payments::http::request_error("Flutterwave", e)
            })?;

        let status = resp.status();
        let payload: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        if !status.is_success() || payload["status"].as_str() == Some("error") {
            let message = payload["message"].as_str().unwrap_or("unknown error");
            return Err(Error::InternalError(format!(
                "Flutterwave refused the payment (HTTP {status}): {message}"
            )));
        }

        let url = payload["data"]["link"]
            .as_str()
            .ok_or_else(|| {
                Error::InternalError(
                    "Flutterwave accepted the payment but returned no hosted link".to_string(),
                )
            })?
            .to_string();

        Ok(CheckoutSession { id: tx_ref, url })
    }

    async fn create_subscription(
        &self,
        customer_id: &str,
        price_id: &str,
        metadata: Option<serde_json::Value>,
    ) -> Result<SubscriptionData> {
        debug!(
            "Creating Flutterwave subscription for customer: {}",
            customer_id
        );

        let mut body = json!({
            "customer": customer_id,
            "price": price_id,
        });

        if let Some(meta) = metadata {
            body["metadata"] = meta;
        }

        let response = self
            .client
            .post(format!("{}/subscriptions", self.base_url))
            .bearer_auth(&self.config.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                sawabona_core::services::payments::http::request_error("Flutterwave", e)
            })?;

        if !response.status().is_success() {
            return Err(Error::InternalError(
                "Failed to create Flutterwave subscription".to_string(),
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

    async fn cancel_subscription(&self, subscription_id: &str) -> Result<SubscriptionData> {
        debug!("Canceling Flutterwave subscription: {}", subscription_id);

        let response = self
            .client
            .put(format!(
                "{}/subscriptions/{}/cancel",
                self.base_url, subscription_id
            ))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| {
                sawabona_core::services::payments::http::request_error("Flutterwave", e)
            })?;

        if !response.status().is_success() {
            return Err(Error::InternalError(
                "Failed to cancel Flutterwave subscription".to_string(),
            ));
        }

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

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
        debug!("Updating Flutterwave subscription: {}", subscription_id);

        let _ = metadata; // Flutterwave's subscription API has no metadata patch.

        // Flutterwave exposes no generic "update subscription" call; the closest
        // valid v3 endpoint is re-activation (`PUT /v3/subscriptions/:id/activate`).
        let response = self
            .client
            .put(format!(
                "{}/subscriptions/{}/activate",
                self.base_url, subscription_id
            ))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| {
                sawabona_core::services::payments::http::request_error("Flutterwave", e)
            })?;

        if !response.status().is_success() {
            return Err(Error::InternalError(
                "Failed to update Flutterwave subscription".to_string(),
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

    async fn verify_webhook(&self, _payload: &[u8], signature: &str) -> Result<bool> {
        debug!("Verifying Flutterwave webhook signature");

        let webhook_secret = self
            .config
            .webhook_secret
            .as_ref()
            .ok_or_else(|| Error::InternalError("Webhook secret not configured".to_string()))?;

        // Flutterwave does NOT sign the payload. You configure a `secret_hash`
        // in the dashboard and Flutterwave echoes it verbatim in the `verif-hash`
        // header; verification is a constant-time equality check of that header
        // against the configured secret. (The previous HMAC-over-body check
        // could never match a real Flutterwave webhook.) `webhook_secret` holds
        // the configured secret_hash. No timestamp ⇒ replay handled by event-id
        // idempotency.
        Ok(constant_time_compare(
            signature.as_bytes(),
            webhook_secret.as_bytes(),
        ))
    }

    async fn process_webhook(&self, payload: serde_json::Value) -> Result<WebhookEvent> {
        debug!("Processing Flutterwave webhook");

        let mut payload = payload;

        // ── The metadata is on the TRANSACTION, not always on the event ──
        //
        // A hosted payment is opened against a mapping identifier we stamp into
        // `meta`, and that identifier is the only thing on the way back that
        // says which plan was bought. The provider stores it faithfully — but
        // whether it is COPIED onto the webhook is a checkbox in the merchant's
        // dashboard ("Add meta to webhook").
        //
        // A purchase that only works when somebody remembered a checkbox is not
        // a purchase. Measured on the first real mobile-money payment: the
        // event arrived, verified, with no meta at all, and the licence was
        // never minted although the transaction held every field needed.
        //
        // So it is fetched. One extra call, only when the event is silent.
        if payload["data"]["meta"]
            .as_object()
            .is_none_or(|m| m.is_empty())
        {
            if let Some(tx_ref) = payload["data"]["tx_ref"].as_str() {
                match self.fetch_transaction_meta(tx_ref).await {
                    Ok(Some(meta)) => {
                        debug!("Flutterwave webhook carried no meta; read it from {tx_ref}");
                        payload["data"]["meta"] = meta;
                    }
                    Ok(None) => debug!("No meta on transaction {tx_ref} either"),
                    // Not fatal here: the caller fails to resolve a product and
                    // answers 503, so the provider retries and this is tried
                    // again. Swallowing it silently is what must not happen.
                    Err(e) => debug!("Could not read transaction {tx_ref}: {e}"),
                }
            }
        }

        // The provider sends a NUMBER at `data.id` and no top-level `id`, so
        // reading `payload["id"]` as a string produced an empty event id — and
        // an empty id defeats the idempotency gate, which is what stops a
        // redelivered payment minting a second licence.
        // Tried in order, because the shapes genuinely differ between event
        // families: a subscription event carries a top-level `id`, a charge
        // does not and puts a NUMBER at `data.id`. Reading only the first
        // produced an empty id on every real payment.
        let event_id = payload["id"]
            .as_str()
            .map(|s| s.to_string())
            .or_else(|| payload["data"]["id"].as_i64().map(|n| n.to_string()))
            .or_else(|| payload["data"]["id"].as_str().map(|s| s.to_string()))
            // Last resort, and a good one: our own reference is unique per
            // attempt and present on every shape.
            .or_else(|| payload["data"]["tx_ref"].as_str().map(|s| s.to_string()))
            .unwrap_or_default();
        let event_type = payload["event"].as_str().unwrap_or("").to_string();

        Ok(WebhookEvent {
            event_id,
            event_type,
            provider: PaymentProvider::Flutterwave,
            subscription_id: payload["data"]["id"].as_str().map(|s| s.to_string()),
            customer_id: payload["data"]["customer_id"]
                .as_str()
                .map(|s| s.to_string()),
            timestamp: Utc::now(),
            data: payload,
        })
    }

    async fn get_health(&self) -> Result<HealthStatus> {
        debug!("Checking Flutterwave provider health");

        let response = self
            .client
            .get(format!("{}/subscriptions", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await;

        let (healthy, message) = classify_health_response("Flutterwave", response).await;

        Ok(HealthStatus {
            provider: PaymentProvider::Flutterwave,
            healthy,
            message,
            checked_at: Utc::now(),
        })
    }

    async fn sync_webhook(&self, event_id: &str) -> Result<WebhookEvent> {
        debug!("Syncing Flutterwave webhook event: {}", event_id);

        let response = self
            .client
            .get(format!("{}/subscriptions/{}", self.base_url, event_id))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| {
                sawabona_core::services::payments::http::request_error("Flutterwave", e)
            })?;

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        Ok(WebhookEvent {
            event_id: event_id.to_string(),
            event_type: data["event"].as_str().unwrap_or("").to_string(),
            provider: PaymentProvider::Flutterwave,
            subscription_id: data["id"].as_str().map(|s| s.to_string()),
            customer_id: data["customer"].as_str().map(|s| s.to_string()),
            timestamp: Utc::now(),
            data,
        })
    }

    async fn verify_payment(&self, subscription_id: &str) -> Result<SubscriptionData> {
        debug!(
            "Verifying Flutterwave payment for subscription: {}",
            subscription_id
        );

        let response = self
            .client
            .get(format!(
                "{}/subscriptions/{}",
                self.base_url, subscription_id
            ))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| {
                sawabona_core::services::payments::http::request_error("Flutterwave", e)
            })?;

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        let status = match data["status"].as_str() {
            Some("active") => SubscriptionStatus::Active,
            Some("cancelled") => SubscriptionStatus::Canceled,
            Some("pending") => SubscriptionStatus::Incomplete,
            _ => SubscriptionStatus::Active,
        };

        Ok(SubscriptionData {
            provider_subscription_id: subscription_id.to_string(),
            customer_id: data["customer"].as_str().unwrap_or("").to_string(),
            status,
            current_period_start: Utc::now(),
            current_period_end: Utc::now(),
            cancel_at_period_end: false,
            metadata: data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        matchers::{header, method, path},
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

    #[test]
    fn test_default_base_url_is_v3() {
        // No override → the compiled-in default already carries the `/v3` root.
        let mut cfg = create_test_config(String::new());
        cfg.base_url = None;
        let provider = FlutterwaveProvider::new(cfg);
        assert_eq!(provider.base_url, "https://api.flutterwave.com/v3");
    }

    #[test]
    fn test_base_url_trailing_slash_trimmed() {
        let mut cfg = create_test_config(String::new());
        cfg.base_url = Some("https://api.flutterwave.com/v3/".to_string());
        let provider = FlutterwaveProvider::new(cfg);
        assert_eq!(provider.base_url, "https://api.flutterwave.com/v3");
    }

    #[tokio::test]
    async fn test_create_subscription_success() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("POST"))
            .and(path("/subscriptions"))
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
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("POST"))
            .and(path("/subscriptions"))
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

    /// Contract: outbound calls must use bearer-token auth (not basic) and hit
    /// a `/v3`-relative subscriptions path (no `/v1` prefix).
    #[tokio::test]
    async fn test_create_subscription_uses_bearer_auth_and_v3_path() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("POST"))
            .and(path("/subscriptions"))
            .and(header("authorization", "Bearer test_api_key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "customer": "cus_123",
                "status": "active"
            })))
            .expect(1)
            .mount(&server)
            .await;

        let result = provider
            .create_subscription("cus_123", "price_123", None)
            .await;
        assert!(
            result.is_ok(),
            "expected bearer-auth POST /subscriptions to match"
        );
    }

    #[tokio::test]
    async fn test_cancel_subscription_success() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("PUT"))
            .and(path("/subscriptions/sub_123/cancel"))
            .and(header("authorization", "Bearer test_api_key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "status": "cancelled"
            })))
            .mount(&server)
            .await;

        let result = provider.cancel_subscription("sub_123").await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn test_cancel_subscription_not_found() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("PUT"))
            .and(path("/subscriptions/invalid_id/cancel"))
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
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("PUT"))
            .and(path("/subscriptions/sub_123/activate"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "price": "price_456",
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
        let provider = FlutterwaveProvider::new(config);

        let payload = r#"{"id":"evt_123","type":"subscription.updated"}"#;
        // A valid Flutterwave webhook carries the configured secret_hash verbatim
        // in the verif-hash header (here the test config's webhook_secret).
        let signature = "test_webhook_secret";

        let result = provider.verify_webhook(payload.as_bytes(), signature).await;
        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[tokio::test]
    async fn test_verify_webhook_invalid_signature() {
        let config = create_test_config("http://localhost:8000".to_string());
        let provider = FlutterwaveProvider::new(config);

        let payload = r#"{"id":"evt_123","type":"subscription.updated"}"#;
        let invalid_signature = "invalid_signature";

        let result = provider
            .verify_webhook(payload.as_bytes(), invalid_signature)
            .await;
        assert!(result.is_ok());
        assert!(!result.unwrap()); // Should return false for invalid signature
    }

    #[tokio::test]
    async fn test_process_webhook_subscription_updated() {
        let config = create_test_config("http://localhost:8000".to_string());
        let provider = FlutterwaveProvider::new(config);

        let payload_json = json!({
            "id": "evt_123",
            "type": "subscription.updated",
            "data": {"subscription_id": "sub_123"}
        });

        let result = provider.process_webhook(payload_json).await;
        assert!(result.is_ok());
        let event = result.unwrap();
        assert_eq!(event.event_id, "evt_123");
    }

    #[tokio::test]
    async fn test_get_health_success() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("GET"))
            .and(path("/subscriptions"))
            .and(header("authorization", "Bearer test_api_key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "ok"
            })))
            .mount(&server)
            .await;

        let result = provider.get_health().await.unwrap();
        assert!(result.healthy);
        assert_eq!(result.message, "Flutterwave API is healthy");
    }

    #[tokio::test]
    async fn test_get_health_unauthorized_is_unhealthy() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("GET"))
            .and(path("/subscriptions"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "status": "error",
                "message": "Authorization required"
            })))
            .mount(&server)
            .await;

        let result = provider.get_health().await.unwrap();
        assert!(!result.healthy, "401 must be reported as unhealthy");
        assert!(
            result.message.contains("401"),
            "message should carry the status: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_get_health_server_error_is_unhealthy() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("GET"))
            .and(path("/subscriptions"))
            .respond_with(ResponseTemplate::new(500).set_body_json(json!({
                "error": "Internal server error"
            })))
            .mount(&server)
            .await;

        let result = provider.get_health().await.unwrap();
        assert!(!result.healthy, "500 must be reported as unhealthy");
        assert!(
            result.message.contains("500"),
            "message should carry the status: {}",
            result.message
        );
    }

    #[tokio::test]
    async fn test_sync_webhook_success() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("GET"))
            .and(path("/subscriptions/evt_123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "evt_123",
                "type": "subscription.updated",
                "data": {"subscription_id": "sub_123"}
            })))
            .mount(&server)
            .await;

        let result = provider.sync_webhook("evt_123").await;
        assert!(result.is_ok());
        let event = result.unwrap();
        assert_eq!(event.event_id, "evt_123");
    }

    #[tokio::test]
    async fn test_verify_payment_active() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("GET"))
            .and(path("/subscriptions/sub_123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "customer": "cus_123",
                "status": "active"
            })))
            .mount(&server)
            .await;

        let result = provider.verify_payment("sub_123").await;
        assert!(result.is_ok());
        let sub_data = result.unwrap();
        assert_eq!(sub_data.status, SubscriptionStatus::Active);
    }

    #[tokio::test]
    async fn test_verify_payment_cancelled() {
        let server = setup_mock_server().await;
        let config = create_test_config(server.uri());
        let provider = FlutterwaveProvider::new(config);

        Mock::given(method("GET"))
            .and(path("/subscriptions/sub_123"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "sub_123",
                "customer": "cus_123",
                "status": "cancelled"
            })))
            .mount(&server)
            .await;

        let result = provider.verify_payment("sub_123").await;
        assert!(result.is_ok());
        let sub_data = result.unwrap();
        assert_eq!(sub_data.status, SubscriptionStatus::Canceled);
    }

    // ── Hosted payment: the route to a wallet ───────────────────────────

    fn checkout_params(amount: Option<i64>) -> CheckoutParams {
        let mut metadata = std::collections::BTreeMap::new();
        metadata.insert("sawabona_tenant".to_string(), "abc-def".to_string());
        metadata.insert("customer_email".to_string(), "buyer@acme.test".to_string());
        CheckoutParams {
            price_id: "jag_alchemy_90d".to_string(),
            success_url: "https://acme.test/ok".to_string(),
            cancel_url: "https://acme.test/no".to_string(),
            metadata,
            checkout_page_url: None,
            one_off: true,
            seats: 1,
            amount_minor: amount,
            currency: Some("NGN".to_string()),
        }
    }

    #[tokio::test]
    async fn a_payment_with_no_amount_is_refused_rather_than_guessed() {
        // This provider is TOLD an amount; it has no price object to point at.
        // Opening a page for a figure nobody chose is worse than not opening
        // one, because the customer finds out by being charged.
        let provider = FlutterwaveProvider::new(create_test_config("http://unused".into()));
        let err = provider
            .create_checkout_session(&checkout_params(None))
            .await
            .expect_err("no amount, no payment");
        assert!(
            format!("{err}").contains("amount_minor"),
            "the error must name the field to set, got: {err}"
        );
    }

    #[tokio::test]
    async fn the_amount_is_sent_in_major_units() {
        // 44700 minor units is 447.00, not 44700. Sending minor units here
        // would charge a hundred times the price — the single most expensive
        // unit mistake available in this file.
        let server = setup_mock_server().await;
        Mock::given(method("POST"))
            .and(path("/payments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success",
                "data": {"link": "https://checkout.flutterwave.test/pay/abc"}
            })))
            .mount(&server)
            .await;

        let provider = FlutterwaveProvider::new(create_test_config(server.uri()));
        let session = provider
            .create_checkout_session(&checkout_params(Some(44700)))
            .await
            .expect("session");
        assert_eq!(session.url, "https://checkout.flutterwave.test/pay/abc");

        let sent = &server.received_requests().await.unwrap()[0];
        let body: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
        assert_eq!(body["amount"], "447.00");
        assert_eq!(body["currency"], "NGN");
    }

    #[tokio::test]
    async fn seats_multiply_the_total() {
        // A provider told a total must be told the TOTAL. Elsewhere the
        // quantity does this; here there is no line to put it on.
        let server = setup_mock_server().await;
        Mock::given(method("POST"))
            .and(path("/payments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success", "data": {"link": "https://x.test/p"}
            })))
            .mount(&server)
            .await;

        let mut params = checkout_params(Some(2900));
        params.seats = 4;
        let provider = FlutterwaveProvider::new(create_test_config(server.uri()));
        provider
            .create_checkout_session(&params)
            .await
            .expect("session");

        let sent = &server.received_requests().await.unwrap()[0];
        let body: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
        assert_eq!(body["amount"], "116.00", "4 x 29.00");
    }

    #[tokio::test]
    async fn a_wallet_is_among_the_ways_to_pay() {
        // The entire reason this provider is wired. Cards stay on the list too:
        // a customer who has one should not be pushed onto a wallet.
        let server = setup_mock_server().await;
        Mock::given(method("POST"))
            .and(path("/payments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success", "data": {"link": "https://x.test/p"}
            })))
            .mount(&server)
            .await;

        let provider = FlutterwaveProvider::new(create_test_config(server.uri()));
        provider
            .create_checkout_session(&checkout_params(Some(1000)))
            .await
            .expect("session");

        let sent = &server.received_requests().await.unwrap()[0];
        let body: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
        let options = body["payment_options"].as_str().unwrap();
        assert!(options.contains("mobilemoney"), "got {options}");
        assert!(options.contains("card"), "got {options}");
    }

    #[tokio::test]
    async fn the_price_travels_to_the_webhook() {
        // A hosted payment carries no line items, so the event that follows has
        // nothing to resolve a product from unless the price is stamped in the
        // metadata. The same gap made Stripe's session event useless until it
        // was stamped, and it cost a dead-lettered purchase to find.
        let server = setup_mock_server().await;
        Mock::given(method("POST"))
            .and(path("/payments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success", "data": {"link": "https://x.test/p"}
            })))
            .mount(&server)
            .await;

        let provider = FlutterwaveProvider::new(create_test_config(server.uri()));
        provider
            .create_checkout_session(&checkout_params(Some(1000)))
            .await
            .expect("session");

        let sent = &server.received_requests().await.unwrap()[0];
        let body: serde_json::Value = serde_json::from_slice(&sent.body).unwrap();
        assert_eq!(body["meta"]["sawabona_plan_id"], "jag_alchemy_90d");
        assert_eq!(body["meta"]["sawabona_tenant"], "abc-def");
        assert!(body["tx_ref"].as_str().unwrap().starts_with("saw-"));
    }

    #[tokio::test]
    async fn a_refusal_is_surfaced_rather_than_swallowed() {
        // The provider answers 200 with `status: "error"` for a rejected
        // request. Reading only the HTTP status would hand the caller a session
        // with no link and a confusing panic three lines later.
        let server = setup_mock_server().await;
        Mock::given(method("POST"))
            .and(path("/payments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "error", "message": "Currency not supported on this account"
            })))
            .mount(&server)
            .await;

        let provider = FlutterwaveProvider::new(create_test_config(server.uri()));
        let err = provider
            .create_checkout_session(&checkout_params(Some(1000)))
            .await
            .expect_err("a refusal must be an error");
        assert!(
            format!("{err}").contains("Currency not supported"),
            "got {err}"
        );
    }

    #[test]
    fn it_declares_what_it_can_actually_do() {
        let provider = FlutterwaveProvider::new(create_test_config("http://x".into()));
        let caps = provider.capabilities();
        assert!(caps.hosted_checkout);
        assert!(caps.one_off_checkout);
        assert!(caps.mobile_money, "the reason this provider exists here");
        // Stated false rather than left to be discovered at a checkout: no
        // payload this provider publishes carries a paid-through date, so a
        // renewal is extended from the pinned cadence instead.
        assert!(!caps.states_period_end);
        assert!(!caps.billing_portal);
    }

    // ── The webhook that arrives without its metadata ───────────────────

    #[tokio::test]
    async fn a_webhook_with_no_meta_reads_it_from_the_transaction() {
        // Whether the provider copies `meta` onto the event is a checkbox in
        // the merchant's dashboard. A purchase that only works when somebody
        // remembered a checkbox is not a purchase — measured on the first real
        // mobile-money payment, which arrived verified, with no meta, and
        // minted nothing while the transaction held every field needed.
        let server = setup_mock_server().await;
        Mock::given(method("GET"))
            .and(path("/transactions/verify_by_reference"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success",
                "data": {"meta": {"sawabona_plan_id": "jag_alchemy_90d_kes",
                                  "sawabona_tenant": "11111111-2222-3333-4444-555555555555"}}
            })))
            .mount(&server)
            .await;

        let provider = FlutterwaveProvider::new(create_test_config(server.uri()));
        let event = provider
            .process_webhook(serde_json::json!({
                "event": "charge.completed",
                "data": {"id": 10409241, "tx_ref": "saw-abc-123", "status": "successful"}
            }))
            .await
            .expect("processed");

        assert_eq!(
            event.data["data"]["meta"]["sawabona_plan_id"], "jag_alchemy_90d_kes",
            "the mapping identifier must reach the fulfilment path"
        );
    }

    #[tokio::test]
    async fn a_webhook_that_already_has_meta_is_not_refetched() {
        // One extra call, only when the event is silent. A lookup on every
        // event would double the traffic and add a failure mode to the path
        // that mints licences.
        let server = setup_mock_server().await;
        let provider = FlutterwaveProvider::new(create_test_config(server.uri()));
        let event = provider
            .process_webhook(serde_json::json!({
                "event": "charge.completed",
                "data": {"id": 1, "tx_ref": "saw-abc-123",
                         "meta": {"sawabona_plan_id": "already_here"}}
            }))
            .await
            .expect("processed");

        assert_eq!(
            event.data["data"]["meta"]["sawabona_plan_id"],
            "already_here"
        );
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "nothing should have been fetched"
        );
    }

    #[tokio::test]
    async fn the_event_id_is_the_one_the_provider_actually_sends() {
        // `data.id` is a NUMBER and there is no top-level `id`, so reading
        // `payload["id"]` as a string produced an empty event id — and an empty
        // id defeats the idempotency gate, which is the only thing standing
        // between a redelivered payment and a second licence.
        let server = setup_mock_server().await;
        let provider = FlutterwaveProvider::new(create_test_config(server.uri()));
        let event = provider
            .process_webhook(serde_json::json!({
                "event": "charge.completed",
                "data": {"id": 10409241, "tx_ref": "saw-abc-123", "meta": {"x": "y"}}
            }))
            .await
            .expect("processed");
        assert_eq!(event.event_id, "10409241");
    }

    #[tokio::test]
    async fn with_no_id_at_all_our_own_reference_identifies_the_event() {
        let server = setup_mock_server().await;
        let provider = FlutterwaveProvider::new(create_test_config(server.uri()));
        let event = provider
            .process_webhook(serde_json::json!({
                "event": "charge.completed",
                "data": {"tx_ref": "saw-abc-123", "meta": {"x": "y"}}
            }))
            .await
            .expect("processed");
        assert_eq!(event.event_id, "saw-abc-123");
    }

    #[test]
    fn a_test_key_never_mints_a_live_licence() {
        // The licence carries `live` or `test`, and that stamp is what tells an
        // operator whether a key in the wild came from real money. This
        // provider states nothing on its payloads, so the engine fell back to
        // its OWN environment — and every mobile-money licence issued on
        // 2026-08-03 was stamped `live` for a payment that never moved.
        //
        // The credential knows, and it is the thing that took the money.
        let mut cfg = create_test_config("http://x".into());
        cfg.api_key = "FLWSECK_TEST-abc123-X".to_string();
        assert_eq!(FlutterwaveProvider::new(cfg).is_test_mode(), Some(true));

        let mut live = create_test_config("http://x".into());
        live.api_key = "FLWSECK-abc123-X".to_string();
        assert_eq!(FlutterwaveProvider::new(live).is_test_mode(), Some(false));
    }

    /// No price object exists here, so the example must read as a NAME the
    /// seller chooses — not as something to copy out of a dashboard, which is
    /// what a `price_…`-shaped hint tells them to go and look for.
    #[test]
    fn the_price_identifier_example_is_a_name_not_an_id() {
        let caps =
            FlutterwaveProvider::new(create_test_config("https://unused.example".to_string()))
                .capabilities();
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

    // ── Currency exponents: XOF has no minor unit ───────────────────────

    async fn checkout_body(amount_minor: i64, currency: &str) -> serde_json::Value {
        let server = setup_mock_server().await;
        Mock::given(method("POST"))
            .and(path("/payments"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "status": "success", "data": {"link": "https://x.test/p"}
            })))
            .mount(&server)
            .await;
        let mut params = checkout_params(Some(amount_minor));
        params.currency = Some(currency.to_string());
        FlutterwaveProvider::new(create_test_config(server.uri()))
            .create_checkout_session(&params)
            .await
            .expect("session");
        let sent = &server.received_requests().await.unwrap()[0];
        serde_json::from_slice(&sent.body).unwrap()
    }

    #[tokio::test]
    async fn the_checkout_amount_follows_the_currency_exponent() {
        // USD and NGN have cents and kobo; XOF has none. 5000 XOF sent as
        // "50.00" charged a hundredth of the price.
        assert_eq!(checkout_body(4999, "USD").await["amount"], "49.99");
        assert_eq!(checkout_body(44700, "NGN").await["amount"], "447.00");
        assert_eq!(checkout_body(5000, "XOF").await["amount"], "5000");
    }

    async fn receipt_for(
        route: &str,
        reference: &str,
        amount: serde_json::Value,
        currency: &str,
    ) -> Option<PaymentReceipt> {
        let server = setup_mock_server().await;
        Mock::given(method("GET"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "status": "success",
                "data": {
                    "id": 12345, "tx_ref": "saw-acme-1", "flw_ref": "FLW-1",
                    "status": "successful", "amount": amount, "currency": currency,
                    "payment_type": "mobilemoneyfranco",
                    "created_at": "2026-10-01T10:00:00.000Z"
                }
            })))
            .mount(&server)
            .await;
        FlutterwaveProvider::new(create_test_config(server.uri()))
            .payment_receipt(reference)
            .await
            .expect("Flutterwave answered")
    }

    #[tokio::test]
    async fn the_receipt_amount_follows_the_currency_exponent() {
        let by_ref = "/transactions/verify_by_reference";
        let usd = receipt_for(by_ref, "saw-acme-1", json!(49.99), "USD")
            .await
            .unwrap();
        assert_eq!(usd.amount, 4999);
        let ngn = receipt_for(by_ref, "saw-acme-1", json!(447), "NGN")
            .await
            .unwrap();
        assert_eq!(ngn.amount, 44700);
        let xof = receipt_for(by_ref, "saw-acme-1", json!(5000), "XOF")
            .await
            .unwrap();
        assert_eq!(xof.amount, 5000, "XOF has no minor unit");
        assert_eq!(xof.currency, "XOF");
    }

    #[tokio::test]
    async fn a_numeric_reference_is_read_by_transaction_id() {
        // A refund names the payment by its numeric `charge_id`, not by our
        // `tx_ref`; looking it up as a reference found nothing.
        let r = receipt_for("/transactions/12345/verify", "12345", json!("5000"), "XOF")
            .await
            .expect("the transaction exists");
        assert_eq!(r.amount, 5000);
        assert_eq!(r.receipt_number.as_deref(), Some("FLW-1"));
    }

    #[tokio::test]
    async fn an_outage_is_an_error_and_an_unknown_payment_is_none() {
        for (status, absent) in [
            (500u16, false),
            (503, false),
            (429, false),
            (401, false),
            (404, true),
            (400, true),
        ] {
            let server = setup_mock_server().await;
            Mock::given(method("GET"))
                .and(path("/transactions/12345/verify"))
                .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                    "status": "error", "message": "No transaction was found for this id"
                })))
                .mount(&server)
                .await;
            let got = FlutterwaveProvider::new(create_test_config(server.uri()))
                .payment_receipt("12345")
                .await;
            if absent {
                assert!(matches!(got, Ok(None)), "HTTP {status}: {got:?}");
            } else {
                assert!(got.is_err(), "HTTP {status} must be an error: {got:?}");
            }
        }
    }
}
