//! paddle (Paddle Billing) payment provider implementation
//!
//! Webhook verification follows Paddle's documented scheme exactly:
//! <https://developer.paddle.com/webhooks/about/signature-verification>
//! The `Paddle-Signature` header is `ts=<unix>;h1=<hex>` (one or more `h1`
//! during secret rotation). The signed payload is `"{ts}:{raw_body}"`, HMAC'd
//! with the notification-destination secret using HMAC-SHA256, hex-encoded, and
//! compared in constant time. A timestamp tolerance guards against replay.

use async_trait::async_trait;
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use serde_json::json;
use sha2::Sha256;
use tracing::debug;

use sawabona_core::error::{Error, Result};
use sawabona_core::services::payments::{
    hosted, CheckoutParams, CheckoutSession, HealthStatus, PaymentProvider, PaymentProviderTrait,
    PaymentReceipt, PriceDescription, Proration, ProviderCapabilities, ProviderConfig,
    SubscriptionData, SubscriptionStatus, UsageReport, UsageSettlement, WebhookEndpointState,
    WebhookEvent,
};

type HmacSha256 = Hmac<Sha256>;

/// Default Paddle Billing API base URL. Override via `ProviderConfig::base_url`
/// (populated from `SAWABONA_PAYMENT__PADDLE__BASE_URL` at factory load).
const DEFAULT_BASE_URL: &str = "https://api.paddle.com";

/// Paddle's sandbox lives on a DIFFERENT HOST, not on a flag.
const SANDBOX_BASE_URL: &str = "https://sandbox-api.paddle.com";

/// The prefix Paddle puts on every sandbox key.
const SANDBOX_KEY_PREFIX: &str = "pdl_sdbx_";

/// Paddle's code for a `checkout.url` on a domain it has not approved.
const APPROVAL_ERROR_CODE: &str = "transaction_checkout_url_domain_is_not_approved";

/// Which Paddle a key belongs to, decided by the key itself.
///
/// **The environment belongs to the credential, not to the deployment.** The
/// base URL is a single engine-wide setting, while credentials are per tenant:
/// so one vendor's sandbox key would have to point every other vendor's live
/// key at the sandbox too. It cannot, so a sandbox key was simply unusable —
/// it reached `api.paddle.com` and came back `403 Forbidden — You aren't
/// permitted to perform this request`, which names neither the cause nor the
/// fix.
///
/// Paddle removes the guesswork: a sandbox key is prefixed `pdl_sdbx_`. An
/// explicit `base_url` still wins, because an operator pointing the engine at a
/// mock or a proxy means it.
fn resolve_base_url(config: &ProviderConfig) -> String {
    if let Some(explicit) = config.base_url.clone() {
        return explicit;
    }
    if config.api_key.starts_with(SANDBOX_KEY_PREFIX) {
        return SANDBOX_BASE_URL.to_string();
    }
    DEFAULT_BASE_URL.to_string()
}

/// Tolerance (seconds) for the `Paddle-Signature` timestamp. Paddle's own SDK
/// helpers default to 5s; we allow a wider window to absorb server clock skew,
/// matching the Stripe provider's posture. Events whose `ts` falls outside this
/// window are rejected to mitigate replay attacks.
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

/// paddle payment provider
pub struct PaddleProvider {
    config: ProviderConfig,
    client: reqwest::Client,
    base_url: String,
}

impl PaddleProvider {
    /// A price id from the key it is known by.
    ///
    /// A lookup key rather than an id, for the same reason as everywhere else
    /// here: the key is the same string in sandbox and in production, and an id
    /// is not. Paddle keeps it in `custom_data.lookup_key`, since it has no
    /// lookup-key field of its own.
    async fn price_by_lookup_key(&self, lookup_key: &str) -> Result<String> {
        let response = self
            .client
            .get(format!(
                "{}/prices?status=active&per_page=200",
                self.base_url
            ))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;
        if !response.status().is_success() {
            return Err(Error::InternalError(
                "Paddle could not be asked for its prices".to_string(),
            ));
        }
        let body: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let found = body["data"].as_array().into_iter().flatten().find(|price| {
            price["custom_data"]["lookup_key"].as_str() == Some(lookup_key)
                || price["name"].as_str() == Some(lookup_key)
        });
        match found.and_then(|p| p["id"].as_str()) {
            Some(id) => Ok(id.to_string()),
            // A configuration fault, and reported as one: answering Ok to a
            // settlement nothing will invoice is the silence this path exists
            // to remove.
            None => Err(Error::ValidationError(format!(
                "no active Paddle price carrying lookup_key {lookup_key:?}; create \
                 it before measured volume can be billed"
            ))),
        }
    }

    /// Create a new paddle provider
    pub fn new(config: ProviderConfig) -> Self {
        let base_url = resolve_base_url(&config);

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

/// A Paddle subscription payload, as the engine's own shape.
///
/// `current_billing_period.ends_at` is READ, not stamped with `now()`. It is
/// the date a deferred downgrade takes effect, and telling a customer their
/// plan changes today when it changes in three weeks is telling them something
/// untrue.
fn subscription_from(subscription_id: &str, d: &serde_json::Value) -> SubscriptionData {
    let ends_at = d["current_billing_period"]["ends_at"]
        .as_str()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);
    let starts_at = d["current_billing_period"]["starts_at"]
        .as_str()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);
    SubscriptionData {
        provider_subscription_id: subscription_id.to_string(),
        customer_id: d["customer_id"].as_str().unwrap_or("").to_string(),
        status: SubscriptionStatus::Active,
        current_period_start: starts_at,
        current_period_end: ends_at,
        cancel_at_period_end: d["scheduled_change"]["action"].as_str() == Some("cancel"),
        metadata: d.clone(),
    }
}

/// A Paddle subscription's status in the engine's words.
fn status_of(d: &serde_json::Value) -> SubscriptionStatus {
    match d["status"].as_str() {
        Some("active") => SubscriptionStatus::Active,
        Some("trialing") => SubscriptionStatus::Trialing,
        Some("past_due") => SubscriptionStatus::PastDue,
        Some("paused") => SubscriptionStatus::Paused,
        Some("canceled") => SubscriptionStatus::Canceled,
        _ => SubscriptionStatus::Incomplete,
    }
}

impl PaddleProvider {
    /// One call about one subscription, read back as the engine's shape.
    ///
    /// Paddle's refusal is kept in its own words: "the subscription has
    /// already been canceled" and "the key lacks subscription.write" need
    /// different things from whoever reads it.
    async fn subscription_call(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<SubscriptionData> {
        let subscription_id = path.split('/').next().unwrap_or(path);
        let mut request = self
            .client
            .request(method, format!("{}/subscriptions/{}", self.base_url, path))
            .bearer_auth(&self.config.api_key);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;
        let status = response.status();
        let payload: serde_json::Value = response.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            let detail = payload["error"]["detail"]
                .as_str()
                .unwrap_or("Paddle refused the request");
            return Err(Error::PaymentProviderError(format!(
                "Paddle refused subscription {subscription_id} (HTTP {status}): {detail}"
            )));
        }
        let mut sub = subscription_from(subscription_id, &payload["data"]);
        sub.status = status_of(&payload["data"]);
        Ok(sub)
    }
}

#[async_trait]
impl PaymentProviderTrait for PaddleProvider {
    fn usage_report_is_side_effect_free(&self) -> bool {
        true
    }

    async fn subscription_state(&self, subscription_id: &str) -> Result<SubscriptionData> {
        self.subscription_call(reqwest::Method::GET, subscription_id, None)
            .await
    }

    /// The `ctm_…` a subscription belongs to — what Paddle opens its portal for.
    ///
    /// **Missing until 2026-12-16**, while `billing_portal` said true: every
    /// "Invoices and payment method" button on a Paddle subscription ended in
    /// "cannot resolve a subscription's customer" and a 502.
    async fn customer_for_subscription(&self, subscription_id: &str) -> Result<String> {
        let sub = self
            .subscription_call(reqwest::Method::GET, subscription_id, None)
            .await?;
        Some(sub.customer_id)
            .filter(|c| c.starts_with("ctm_"))
            .ok_or_else(|| {
                Error::PaymentProviderError(format!(
                    "Paddle subscription {subscription_id} names no customer"
                ))
            })
    }

    /// `effective_from: next_billing_period` — Paddle keeps charging nothing
    /// more, sends `subscription.updated` with the scheduled change now, and
    /// `subscription.canceled` when the period actually ends. Both are already
    /// handled: the first trims the renewal grace, the second ends the licence.
    async fn cancel_subscription_at_period_end(
        &self,
        subscription_id: &str,
    ) -> Result<SubscriptionData> {
        self.subscription_call(
            reqwest::Method::POST,
            &format!("{subscription_id}/cancel"),
            Some(json!({ "effective_from": "next_billing_period" })),
        )
        .await
    }

    /// Removing the scheduled change is how Paddle takes a cancellation back.
    /// The subscription keeps its id, so nothing has to be re-linked.
    async fn resume_subscription(
        &self,
        subscription_id: &str,
        _paid_through: chrono::DateTime<Utc>,
    ) -> Result<SubscriptionData> {
        self.subscription_call(
            reqwest::Method::PATCH,
            subscription_id,
            Some(json!({ "scheduled_change": null })),
        )
        .await
    }
    async fn create_subscription(
        &self,
        _customer_id: &str,
        _price_id: &str,
        _metadata: Option<serde_json::Value>,
    ) -> Result<SubscriptionData> {
        // Paddle Billing subscriptions are not created via a single REST call
        // from customer + price: they originate from a checkout/transaction
        // flow (Paddle.js or a hosted checkout) and arrive back via the
        // `subscription.created` webhook. We surface a clear error rather than
        // POST to a non-existent endpoint.
        Err(Error::InternalError(
            "Paddle subscriptions are created via hosted checkout/transactions, \
             not the provider API; consume the subscription.created webhook instead"
                .to_string(),
        ))
    }

    async fn cancel_subscription(&self, subscription_id: &str) -> Result<SubscriptionData> {
        debug!("Canceling paddle subscription: {}", subscription_id);

        let response = self
            .client
            .post(format!(
                "{}/subscriptions/{}/cancel",
                self.base_url, subscription_id
            ))
            .bearer_auth(&self.config.api_key)
            .json(&json!({ "effective_from": "immediately" }))
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;

        if !response.status().is_success() {
            let status = response.status();
            let code = response
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|e| e["error"]["code"].as_str().map(str::to_string))
                .unwrap_or_default();
            // **Already cancelled is done, not failed.** Paddle refuses to
            // cancel a subscription twice, and the second ask is the normal
            // case: a refund heard again, or a subscription the customer or an
            // operator ended first. Read back, and a `canceled` one is the
            // answer the caller wanted.
            if let Ok(current) = self
                .client
                .get(format!(
                    "{}/subscriptions/{}",
                    self.base_url, subscription_id
                ))
                .bearer_auth(&self.config.api_key)
                .send()
                .await
            {
                if current.status().is_success() {
                    if let Ok(body) = current.json::<serde_json::Value>().await {
                        if body["data"]["status"].as_str() == Some("canceled") {
                            let mut sub = subscription_from(subscription_id, &body["data"]);
                            sub.status = SubscriptionStatus::Canceled;
                            return Ok(sub);
                        }
                    }
                }
            }
            // Said precisely: a key without the permission is fixed in the
            // Paddle dashboard, not by retrying.
            let hint = if status == reqwest::StatusCode::FORBIDDEN {
                " — the API key needs the subscription.write permission"
            } else {
                ""
            };
            return Err(Error::PaymentProviderError(format!(
                "Paddle refused to cancel subscription {subscription_id}: HTTP {status} {code}{hint}"
            )));
        }

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let d = &data["data"];

        Ok(SubscriptionData {
            provider_subscription_id: subscription_id.to_string(),
            customer_id: d["customer_id"].as_str().unwrap_or("").to_string(),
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
        debug!("Updating paddle subscription: {}", subscription_id);

        let mut body = json!({});
        if let Some(meta) = metadata {
            body["custom_data"] = meta;
        }

        let response = self
            .client
            .patch(format!(
                "{}/subscriptions/{}",
                self.base_url, subscription_id
            ))
            .bearer_auth(&self.config.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;

        if !response.status().is_success() {
            return Err(Error::InternalError(
                "Failed to update Paddle subscription".to_string(),
            ));
        }

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let d = &data["data"];

        Ok(SubscriptionData {
            provider_subscription_id: subscription_id.to_string(),
            customer_id: d["customer_id"].as_str().unwrap_or("").to_string(),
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
        debug!(
            "Moving paddle subscription {} to price {}",
            subscription_id, new_price_id
        );

        // Paddle replaces the whole item list, so the new list must be built
        // rather than patched: sending one item drops any other the
        // subscription carries. Ours carry one, and a subscription that does
        // not is refused below rather than silently reduced to a single line.
        let current = self
            .client
            .get(format!(
                "{}/subscriptions/{}",
                self.base_url, subscription_id
            ))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;
        if !current.status().is_success() {
            return Err(Error::InternalError(format!(
                "Paddle does not know subscription {subscription_id}"
            )));
        }
        let current: serde_json::Value = current
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        let items = current["data"]["items"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let [item] = items else {
            return Err(Error::ValidationError(format!(
                "subscription {subscription_id} has {} lines; a plan change needs exactly one",
                items.len()
            )));
        };
        if item["price"]["id"].as_str() == Some(new_price_id) {
            return Ok(subscription_from(subscription_id, &current["data"]));
        }
        let quantity = item["quantity"].as_i64().unwrap_or(1);

        let body = json!({
            "items": [{ "price_id": new_price_id, "quantity": quantity }],
            "proration_billing_mode": match proration {
                // Charge the difference now, so Paddle raises a transaction the
                // engine can move the licence off.
                Proration::Immediate => "prorated_immediately",
                // Nothing is charged and nothing is credited; the new price is
                // what the next renewal bills, and the licence moves then.
                Proration::AtRenewal => "do_not_bill",
            },
        });

        let response = self
            .client
            .patch(format!(
                "{}/subscriptions/{}",
                self.base_url, subscription_id
            ))
            .bearer_auth(&self.config.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;

        if !response.status().is_success() {
            // Paddle's own sentence, kept: a declined card and an unpayable
            // currency need different things from the customer.
            let detail = response
                .json::<serde_json::Value>()
                .await
                .ok()
                .and_then(|e| e["error"]["detail"].as_str().map(str::to_string))
                .unwrap_or_else(|| "Paddle refused the plan change".to_string());
            return Err(Error::ValidationError(detail));
        }

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        Ok(subscription_from(subscription_id, &data["data"]))
    }

    async fn verify_webhook(&self, payload: &[u8], signature: &str) -> Result<bool> {
        debug!("Verifying paddle webhook signature");

        let webhook_secret = self
            .config
            .webhook_secret
            .as_ref()
            .ok_or_else(|| Error::InternalError("Webhook secret not configured".to_string()))?;

        // Parse the `Paddle-Signature` header: `;`-separated `key=value` pairs,
        // e.g. `ts=1671552777;h1=eb4d...`. There may be more than one `h1`
        // during secret rotation.
        let mut timestamp: Option<&str> = None;
        let mut h1_signatures: Vec<&str> = Vec::new();
        for part in signature.split(';') {
            let mut kv = part.splitn(2, '=');
            match (kv.next(), kv.next()) {
                (Some("ts"), Some(value)) => timestamp = Some(value.trim()),
                (Some("h1"), Some(value)) => h1_signatures.push(value.trim()),
                _ => {}
            }
        }

        let timestamp = match timestamp {
            Some(t) => t,
            None => {
                debug!("Paddle signature header missing timestamp (ts=)");
                return Ok(false);
            }
        };
        if h1_signatures.is_empty() {
            debug!("Paddle signature header missing h1 signature");
            return Ok(false);
        }

        // Replay protection.
        let ts: i64 = match timestamp.parse() {
            Ok(n) => n,
            Err(_) => {
                debug!("Paddle signature timestamp is not an integer");
                return Ok(false);
            }
        };
        let now = Utc::now().timestamp();
        if (now - ts).abs() > WEBHOOK_TOLERANCE_SECS {
            debug!("Paddle signature timestamp outside tolerance window");
            return Ok(false);
        }

        // Signed payload = "{ts}:{raw_body}".
        let mut mac = HmacSha256::new_from_slice(webhook_secret.as_bytes())
            .map_err(|_| Error::InternalError("Invalid webhook secret".to_string()))?;
        mac.update(timestamp.as_bytes());
        mac.update(b":");
        mac.update(payload);
        let expected = hex::encode(mac.finalize().into_bytes());

        Ok(h1_signatures
            .iter()
            .any(|sig| constant_time_compare(expected.as_bytes(), sig.as_bytes())))
    }

    async fn process_webhook(&self, payload: serde_json::Value) -> Result<WebhookEvent> {
        debug!("Processing paddle webhook");

        let event_id = payload["event_id"].as_str().unwrap_or("").to_string();
        let event_type = payload["event_type"].as_str().unwrap_or("").to_string();
        let data = &payload["data"];

        // **`data.id` is not the subscription on every event.** On a
        // `subscription.*` event it is; on `transaction.completed` it is the
        // TRANSACTION, and the subscription is beside it. Reading `id`
        // regardless put a `txn_…` in the field every caller uses as a
        // subscription reference, and three things went wrong at once:
        //
        // * one purchase produced TWO licences — Paddle sends
        //   `transaction.completed` AND `subscription.created`, and the
        //   idempotency key is derived from this field, so the two events
        //   looked like two purchases;
        // * the licence was filed under a transaction id, so a later
        //   `subscription.canceled` — which carries the real `sub_…` — matched
        //   nothing and cut nothing off;
        // * a renewal, deduplicated per subscription, had nothing to match.
        //
        // A ONE-OFF transaction has no subscription and answers `None`, which
        // is right: the caller then keys on the purchase instead.
        let subscription_id = if event_type.starts_with("subscription.") {
            data["id"].as_str()
        } else {
            data["subscription_id"].as_str()
        }
        .map(|s| s.to_string());

        Ok(WebhookEvent {
            event_id,
            event_type,
            provider: PaymentProvider::Paddle,
            subscription_id,
            customer_id: data["customer_id"].as_str().map(|s| s.to_string()),
            timestamp: Utc::now(),
            data: payload,
        })
    }

    async fn get_health(&self) -> Result<HealthStatus> {
        debug!("Checking paddle provider health");

        let response = self
            .client
            .get(format!("{}/event-types", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await;

        let (healthy, message) = classify_health_response("Paddle", response).await;

        Ok(HealthStatus {
            provider: PaymentProvider::Paddle,
            healthy,
            message,
            checked_at: Utc::now(),
        })
    }

    async fn sync_webhook(&self, event_id: &str) -> Result<WebhookEvent> {
        debug!("Syncing paddle webhook event: {}", event_id);

        let response = self
            .client
            .get(format!("{}/notifications/{}", self.base_url, event_id))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let d = &data["data"];

        Ok(WebhookEvent {
            event_id: event_id.to_string(),
            event_type: d["type"].as_str().unwrap_or("").to_string(),
            provider: PaymentProvider::Paddle,
            subscription_id: d["payload"]["data"]["id"].as_str().map(|s| s.to_string()),
            customer_id: d["payload"]["data"]["customer_id"]
                .as_str()
                .map(|s| s.to_string()),
            timestamp: Utc::now(),
            data,
        })
    }

    async fn verify_payment(&self, subscription_id: &str) -> Result<SubscriptionData> {
        debug!(
            "Verifying paddle payment for subscription: {}",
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
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;

        let data: serde_json::Value = response
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let d = &data["data"];

        let status = match d["status"].as_str() {
            Some("active") => SubscriptionStatus::Active,
            Some("trialing") => SubscriptionStatus::Trialing,
            Some("past_due") => SubscriptionStatus::PastDue,
            Some("paused") => SubscriptionStatus::Paused,
            Some("canceled") => SubscriptionStatus::Canceled,
            _ => SubscriptionStatus::Active,
        };

        Ok(SubscriptionData {
            provider_subscription_id: subscription_id.to_string(),
            customer_id: d["customer_id"].as_str().unwrap_or("").to_string(),
            status,
            current_period_start: Utc::now(),
            current_period_end: Utc::now(),
            cancel_at_period_end: d["scheduled_change"]["action"].as_str() == Some("cancel"),
            metadata: data,
        })
    }

    /// Accept the measurement. Paddle is billed when the period closes.
    ///
    /// **Nothing is charged here, on purpose.** Paddle has no usage-reporting
    /// endpoint: the only way to bill volume is `POST /subscriptions/{id}/charge`,
    /// which adds an item — so calling it on every report would put dozens of
    /// lines on one invoice, and calling it twice after a timeout would charge
    /// twice, since Paddle has no idempotency keys. The engine keeps the
    /// running total and settles it once, through [`Self::settle_usage`].
    async fn report_usage(&self, _report: &UsageReport) -> Result<()> {
        Ok(())
    }

    /// Charge the blocks owed: on the next invoice, or now if there is no next.
    ///
    /// **`effective_from` is the whole question your customer asked.** A charge
    /// queued for the next billing period rides the ordinary invoice, which is
    /// the good experience — one document, no surprise receipt. But a
    /// subscription that is ending has no next billing period, and the charge
    /// would simply never be raised. So a settlement that is told the
    /// subscription is closing charges immediately.
    ///
    /// Paddle provides no stable idempotency key for this call. The engine
    /// reserves one immutable operation and fences dispatch in PostgreSQL.
    /// An uncertain outcome requires explicit provider reconciliation; matching
    /// a recent price and quantity cannot identify the operation.
    async fn settle_usage(&self, settlement: &UsageSettlement) -> Result<()> {
        if settlement.blocks == 0 {
            return Ok(());
        }
        let price_id = self
            .price_by_lookup_key(&settlement.price_lookup_key)
            .await?;
        let body = json!({
            "effective_from": if settlement.immediate {
                "immediately"
            } else {
                "next_billing_period"
            },
            "items": [{
                "price_id": price_id,
                "quantity": settlement.blocks,
            }],
        });
        let response = self
            .client
            .post(format!(
                "{}/subscriptions/{}/charge",
                self.base_url, settlement.subscription_ref
            ))
            .bearer_auth(&self.config.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;
        let status = response.status();
        if !status.is_success() {
            let detail = response.text().await.unwrap_or_default();
            return Err(Error::InternalError(format!(
                "Paddle refused the usage charge for {} (HTTP {status}): {detail}",
                settlement.subscription_ref
            )));
        }
        Ok(())
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            hosted_checkout: true,
            one_off_checkout: true,
            // `POST /customers/{id}/portal-sessions` — authenticated links a
            // customer can manage their own subscription from.
            billing_portal: true,
            // `current_billing_period.ends_at`, already read by the webhook
            // handler.
            states_period_end: true,
            mobile_money: false,
            // Prices are objects here (`pri_…`) and the amount lives on them.
            // An amount typed into our catalogue would be a second copy of a
            // figure Paddle already holds.
            owns_prices: true,
            // Paddle is the merchant of record: it is the legal seller, and it
            // invoices the buyer itself. A receipt from us on top of Paddle's
            // is a second receipt for one payment — clutter, with a spam risk
            // attached.
            emails_receipt: true,
            // A Price object's id, `pri_` followed by a ULID.
            price_id_example: "pri_01abc…",
            // `PATCH /subscriptions/{id}` replaces the item list, with the
            // proration billing mode stated per call.
            changes_plan_in_place: true,
            // Not by metering — Paddle has no usage-reporting endpoint — but by
            // raising a charge against the subscription when a period closes.
            // See `settle_usage`. What a gateway needs to know is whether the
            // volume it is about to accept can EVER be billed, and here it can.
            meters_usage: true,
            // `prorated_immediately` raises the transaction at once.
            bills_plan_change_now: true,
            // `effective_from: next_billing_period`, and a scheduled change
            // that can be removed again.
            cancels_at_period_end: true,
            resumes_cancellation: true,
            // Paddle cancels a subscription whose dunning ran out
            // (`subscription.canceled`); a pause is the customer's own and is
            // reported as `paused`, never as a suspension carrying a debt.
            reactivates_suspended: false,
        }
    }

    fn is_test_mode(&self) -> Option<bool> {
        // Two independent signals, and the key wins because a base URL can be
        // overridden by an environment variable while the key cannot.
        let key = self.config.api_key.trim();
        if key.contains("_sdbx_") {
            return Some(true);
        }
        if key.contains("_live_") {
            return Some(false);
        }
        // Sandbox is a separate host here, so the URL still tells us something
        // when the key shape is unrecognised.
        if self.base_url.contains("sandbox") {
            return Some(true);
        }
        None
    }

    fn can_verify_credentials(&self) -> bool {
        true
    }

    /// Prove the key before anything is stored against it.
    ///
    /// `/event-types` is the cheapest authenticated read Paddle offers: it
    /// needs a valid key and touches no customer, no transaction and no money.
    async fn verify_credentials(&self) -> Result<()> {
        let resp = self
            .client
            .get(format!("{}/event-types", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;

        if resp.status().is_success() {
            return Ok(());
        }
        let status = resp.status();
        let payload: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        Err(hosted::refuse(
            "Paddle",
            status,
            &payload,
            &[&["error", "detail"], &["error", "code"]],
        ))
    }

    /// Point Paddle at our intake, on the ISV's own account.
    ///
    /// **Listed before created.** The secret is readable exactly once, at
    /// creation, so a second registration for the same URL would hand us a new
    /// secret while the old destination keeps delivering with the old one —
    /// every event then failing its signature. Paddle's own docs say to list
    /// first for this reason.
    async fn remove_webhook_endpoint(&self, url: &str) -> Result<bool> {
        // Same reason as Stripe's: an endpoint that outlives the credentials
        // that made it retries a delivery nobody can verify, and makes the NEXT
        // setup permanently broken — Paddle reveals a notification setting's
        // secret only when it is created, so a second setup that reuses the
        // existing one stores no secret and every payment fails its signature
        // check.
        let existing = self
            .client
            .get(format!("{}/notification-settings", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;
        if !existing.status().is_success() {
            return Err(Error::InternalError(format!(
                "Paddle refused to list notification settings (HTTP {})",
                existing.status()
            )));
        }
        let payload: serde_json::Value = existing
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let id = payload["data"]
            .as_array()
            .and_then(|rows| {
                rows.iter()
                    .find(|r| r["destination"].as_str() == Some(url))
                    .and_then(|r| r["id"].as_str())
            })
            .map(|s| s.to_string());
        let Some(id) = id else {
            return Ok(false);
        };
        let resp = self
            .client
            .delete(format!("{}/notification-settings/{}", self.base_url, id))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;
        if !resp.status().is_success() {
            return Err(Error::InternalError(format!(
                "Paddle refused to delete notification setting {} (HTTP {})",
                id,
                resp.status()
            )));
        }
        Ok(true)
    }

    /// The transaction behind a payment, read back.
    ///
    /// **Why this exists.** A Paddle refund (`adjustment.created`) states how
    /// much went back but not what was paid, so the refund path has to ask.
    /// Without this method the trait's default answered "this provider cannot
    /// produce a receipt" — an ERROR — so every Paddle refund of a payment that
    /// bought a licence was refused with 503, retried by Paddle until it gave
    /// up, and never revoked anything.
    ///
    /// Paddle mails its own receipt (`emails_receipt`), so no receipt mail is
    /// built from this; it is the amount that matters. 404/410 is `None`; any
    /// other failure is an error, so the event is delivered again.
    async fn payment_receipt(&self, payment_ref: &str) -> Result<Option<PaymentReceipt>> {
        let resp = self
            .client
            .get(format!("{}/transactions/{}", self.base_url, payment_ref))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;
        let status = resp.status();
        if !status.is_success() {
            if hosted::payment_is_absent(status) {
                return Ok(None);
            }
            return Err(hosted::payment_unreadable("Paddle", payment_ref, status));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
        let data = &body["data"];
        let totals = &data["details"]["totals"];
        // Minor units, as a STRING — the same unit the adjustment's
        // `totals.total` is stated in, tax included on both sides. The grand
        // total is what the buyer actually paid after credits.
        let minor = |v: &serde_json::Value| {
            v.as_str()
                .and_then(|s| s.parse::<i64>().ok())
                .or_else(|| v.as_i64())
        };
        let amount = minor(&totals["grand_total"])
            .or_else(|| minor(&totals["total"]))
            .unwrap_or(0);
        Ok(Some(PaymentReceipt {
            receipt_url: None,
            receipt_number: data["invoice_number"]
                .as_str()
                .or_else(|| data["id"].as_str())
                .map(str::to_string),
            amount,
            currency: data["currency_code"]
                .as_str()
                .or_else(|| totals["currency_code"].as_str())
                .unwrap_or("")
                .to_string(),
            paid_at: data["billed_at"]
                .as_str()
                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.timestamp()),
            method: data["payments"][0]["method_details"]["type"]
                .as_str()
                .map(str::to_string),
        }))
    }

    /// Read the amounts back from Paddle, so a page never states a figure the
    /// checkout will not charge.
    ///
    /// **Paddle owns the prices** — `capabilities().owns_prices` says so — and
    /// this is what made that usable: without it the engine answered "this
    /// payment provider cannot describe its prices", every mapped offer came
    /// back with a null amount, and a vendor's own pricing page showed four
    /// plans and no figures.
    ///
    /// One unknown price is skipped rather than fatal, exactly as at the other
    /// provider that implements this: a mapping outlives the price it points at
    /// — wrong account, deleted in a reset — and the other plans are still
    /// sellable.
    async fn describe_prices(&self, price_ids: &[String]) -> Result<Vec<PriceDescription>> {
        let mut out = Vec::with_capacity(price_ids.len());
        for price_id in price_ids {
            let resp = self
                .client
                .get(format!("{}/prices/{}", self.base_url, price_id))
                .bearer_auth(&self.config.api_key)
                .send()
                .await
                .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;

            if !resp.status().is_success() {
                debug!(
                    "Paddle does not know price {} (HTTP {}); omitted from the price list",
                    price_id,
                    resp.status()
                );
                continue;
            }

            let body: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
            let data = &body["data"];

            // Paddle states the amount as a STRING of minor units. Parsed, not
            // cast: a float would round, and money that rounds is money that
            // disagrees with the invoice.
            let unit_amount = data["unit_price"]["amount"]
                .as_str()
                .and_then(|a| a.parse::<i64>().ok())
                .unwrap_or(0);

            // `billing_cycle` is null on a one-time price — that IS Paddle's
            // answer to "will this be charged again", so it is read rather than
            // inferred from our own mapping, which could disagree with it.
            let recurring_interval = data["billing_cycle"]["interval"]
                .as_str()
                .map(str::to_string);

            out.push(PriceDescription {
                price_id: price_id.clone(),
                unit_amount,
                currency: data["unit_price"]["currency_code"]
                    .as_str()
                    .unwrap_or("EUR")
                    .to_lowercase(),
                one_time: recurring_interval.is_none(),
                recurring_interval,
            });
        }
        Ok(out)
    }

    async fn ensure_webhook_endpoint(
        &self,
        url: &str,
        events: &[&str],
    ) -> Result<WebhookEndpointState> {
        let existing = self
            .client
            .get(format!("{}/notification-settings", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;

        if existing.status().is_success() {
            let payload: serde_json::Value = existing
                .json()
                .await
                .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;
            let already = payload["data"].as_array().and_then(|rows| {
                rows.iter().find(|r| {
                    r["destination"].as_str() == Some(url) && r["active"].as_bool().unwrap_or(true)
                })
            });
            if let Some(row) = already {
                // **An endpoint that exists is not an endpoint that is current.**
                // The engine's event list grows — a scheduled cancellation was
                // added to it today — and every account registered before that
                // would simply never be told, with nothing anywhere saying so.
                // The union, never a replacement: a seller may have subscribed
                // this destination to something of their own.
                let have: Vec<String> = row["subscribed_events"]
                    .as_array()
                    .map(|es| {
                        es.iter()
                            .filter_map(|e| e["name"].as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                let missing: Vec<&str> = events
                    .iter()
                    .copied()
                    .filter(|e| !have.iter().any(|h| h == e))
                    .collect();
                if !missing.is_empty() {
                    if let Some(id) = row["id"].as_str() {
                        let mut wanted: Vec<String> = have.clone();
                        wanted.extend(missing.iter().map(|e| e.to_string()));
                        let resp = self
                            .client
                            .patch(format!("{}/notification-settings/{}", self.base_url, id))
                            .bearer_auth(&self.config.api_key)
                            .json(&json!({"subscribed_events": wanted}))
                            .send()
                            .await;
                        match resp {
                            Ok(r) if r.status().is_success() => debug!(
                                "Added {:?} to the existing Paddle destination {}",
                                missing, id
                            ),
                            // Not fatal: the endpoint still receives everything
                            // it did before, and the signing secret is intact.
                            // Saying so is what makes the gap findable.
                            other => debug!(
                                "Could not add {:?} to Paddle destination {}: {:?}",
                                missing,
                                id,
                                other.map(|r| r.status())
                            ),
                        }
                    }
                }
                return Ok(WebhookEndpointState::AlreadyPresent);
            }
        }

        let body = json!({
            "description": "Sawabona licence fulfilment",
            "type": "url",
            "destination": url,
            "subscribed_events": events,
            // Names and addresses are not needed to mint a licence, and the
            // engine is a licensing authority rather than a CRM.
            "include_sensitive_fields": false,
        });

        let resp = self
            .client
            .post(format!("{}/notification-settings", self.base_url))
            .bearer_auth(&self.config.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;

        let status = resp.status();
        let payload: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        if !status.is_success() {
            return Err(hosted::refuse(
                "Paddle",
                status,
                &payload,
                &[&["error", "detail"], &["error", "code"]],
            ));
        }

        // `pdl_ntfset_…`, and this is the only moment it can ever be read. A
        // destination created without capturing it is a destination whose
        // events we can never verify.
        payload["data"]["endpoint_secret_key"]
            .as_str()
            .map(|s| WebhookEndpointState::Created(s.to_string()))
            .ok_or_else(|| {
                Error::InternalError(
                    "Paddle created the notification destination but returned no \
                     endpoint_secret_key — its events could never be verified, and the \
                     secret cannot be read again. Delete it in the dashboard and retry."
                        .to_string(),
                )
            })
    }

    /// An authenticated link the customer manages their own subscription from.
    ///
    /// Sessions are temporary by design and must not be cached — Paddle appends
    /// a short-lived token, so a stored link stops working and looks like a
    /// broken portal.
    async fn create_billing_portal_session(
        &self,
        customer_id: &str,
        subscription_id: &str,
        _return_url: &str,
        _configuration: Option<&str>,
    ) -> Result<String> {
        // No return URL and no configuration id here: Paddle's portal decides
        // both from the account's own checkout settings. Accepting them and
        // silently dropping them is the honest shape — the trait is shared, and
        // pretending to honour them would be worse.
        //
        // The subscription IS passed: Paddle then returns deep links for it
        // (cancel, update payment method) beside the overview.
        let body = if subscription_id.starts_with("sub_") {
            json!({ "subscription_ids": [subscription_id] })
        } else {
            json!({})
        };
        let resp = self
            .client
            .post(format!(
                "{}/customers/{}/portal-sessions",
                self.base_url, customer_id
            ))
            .bearer_auth(&self.config.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;

        let status = resp.status();
        let payload: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        if !status.is_success() {
            return Err(hosted::refuse(
                "Paddle",
                status,
                &payload,
                &[&["error", "detail"], &["error", "code"]],
            ));
        }

        hosted::hosted_url(&payload, &["data", "urls", "general", "overview"], "Paddle")
    }

    async fn create_checkout_session(&self, params: &CheckoutParams) -> Result<CheckoutSession> {
        // No amount: this provider owns its prices, and `pri_…` is the whole
        // answer. Seats are the line quantity rather than a multiplier on a
        // figure we hold.
        let mut body = json!({
            "items": [{
                "price_id": params.price_id,
                "quantity": params.seats.max(1),
            }],
            // Collect through a checkout rather than issuing an invoice —
            // `manual` produces a transaction nobody can pay from a browser.
            "collection_mode": "automatic",
            // Echoed back at `data.custom_data` on the webhook, which is where
            // the engine already looks for the tenant.
            "custom_data": hosted::stamped_metadata(params),
        });

        // `checkout.url` names the page that HOSTS the payment. It is NOT the
        // post-payment redirect — that is `success_url`, and putting it here
        // sends the buyer to a thank-you page to pay on.
        //
        // **Paddle hosts no checkout page a seller can send anyone to.** The
        // page is ours, on a domain Paddle has approved; it refuses an unknown
        // domain and refuses a subdomain of its own. Omitted, Paddle answers
        // with the ONE page configured account-wide — which is right for a
        // seller with a single product and wrong here, where a customer buying
        // one product would pay on a page named after another.
        //
        // So the gateway says, because it is the only party that knows whose
        // product is being bought. Nothing is sent when it does not, and the
        // account-wide page is used exactly as before.
        if let Some(url) = params
            .checkout_page_url
            .as_deref()
            .filter(|u| !u.is_empty())
        {
            body["checkout"] = json!({ "url": url });
        }

        let resp = self
            .client
            .post(format!("{}/transactions", self.base_url))
            .bearer_auth(&self.config.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("Paddle", e))?;

        let status = resp.status();
        let payload: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {}", e)))?;

        if !status.is_success() {
            // The one refusal a seller cannot act on from Paddle's own wording.
            // "does not contain a domain that has been approved" names neither
            // the domain nor the page that approves it, and it arrives at the
            // moment a customer is trying to pay.
            if payload["error"]["code"].as_str() == Some(APPROVAL_ERROR_CODE) {
                return Err(Error::ValidationError(format!(
                    "Paddle has not approved the domain of {}, so it will not \
                     host a payment there. Add it under Checkout > Website \
                     approval in the Paddle dashboard; each subdomain is \
                     approved separately.",
                    params
                        .checkout_page_url
                        .as_deref()
                        .unwrap_or("the configured payment page"),
                )));
            }
            return Err(hosted::refuse(
                "Paddle",
                status,
                &payload,
                &[&["error", "detail"], &["error", "code"]],
            ));
        }

        // A transaction with no checkout link means the account has no default
        // payment link set. Paddle answers 200 and simply omits it, so without
        // this the buyer is handed an empty URL and the cause is a dashboard
        // setting nobody would think to look at.
        let url = payload["data"]["checkout"]["url"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| {
                Error::ValidationError(
                    "Paddle created the transaction but returned no payment link. \
                     Set a default payment link under Checkout settings in the \
                     Paddle dashboard — without one there is nowhere to send \
                     the buyer."
                        .to_string(),
                )
            })?;

        Ok(CheckoutSession {
            id: payload["data"]["id"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            url,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> ProviderConfig {
        ProviderConfig {
            enabled: true,
            api_key: "pdl_test_key".to_string(),
            webhook_secret: Some("pdl_ntfset_secret".to_string()),
            test_mode: true,
            merchant_account: None,
            base_url: None,
            notification_url: None,
        }
    }

    #[tokio::test]
    async fn the_customers_cancel_waits_for_the_period_end_and_can_be_taken_back() {
        use wiremock::{
            matchers::{body_json, method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        let scheduled = json!({"data": {
            "id": "sub_1", "status": "active", "customer_id": "ctm_1",
            "current_billing_period": {
                "starts_at": "2026-12-01T00:00:00Z", "ends_at": "2027-01-01T00:00:00Z"
            },
            "scheduled_change": {"action": "cancel", "effective_at": "2027-01-01T00:00:00Z"}
        }});
        Mock::given(method("POST"))
            .and(path("/subscriptions/sub_1/cancel"))
            .and(body_json(json!({"effective_from": "next_billing_period"})))
            .respond_with(ResponseTemplate::new(200).set_body_json(scheduled))
            .expect(1)
            .mount(&server)
            .await;
        let mut renewing = json!({"data": {
            "id": "sub_1", "status": "active", "customer_id": "ctm_1",
            "current_billing_period": {
                "starts_at": "2026-12-01T00:00:00Z", "ends_at": "2027-01-01T00:00:00Z"
            },
            "scheduled_change": null
        }});
        Mock::given(method("PATCH"))
            .and(path("/subscriptions/sub_1"))
            .and(body_json(json!({"scheduled_change": null})))
            .respond_with(ResponseTemplate::new(200).set_body_json(renewing.clone()))
            .expect(1)
            .mount(&server)
            .await;

        let cancelled = provider
            .cancel_subscription_at_period_end("sub_1")
            .await
            .unwrap();
        // Still active: nothing is cut off before the period ends.
        assert_eq!(cancelled.status, SubscriptionStatus::Active);
        assert!(cancelled.cancel_at_period_end);
        assert_eq!(
            cancelled.current_period_end.to_rfc3339(),
            "2027-01-01T00:00:00+00:00"
        );

        let resumed = provider
            .resume_subscription("sub_1", cancelled.current_period_end)
            .await
            .unwrap();
        assert!(!resumed.cancel_at_period_end);
        assert_eq!(resumed.provider_subscription_id, "sub_1");

        renewing["data"]["status"] = json!("past_due");
        Mock::given(method("GET"))
            .and(path("/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(renewing))
            .mount(&server)
            .await;
        let state = provider.subscription_state("sub_1").await.unwrap();
        assert_eq!(state.status, SubscriptionStatus::PastDue);
        server.verify().await;
    }

    #[tokio::test]
    async fn a_refused_cancel_keeps_paddles_explanation() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("POST"))
            .and(path("/subscriptions/sub_1/cancel"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": {"detail": "subscription is already canceled"}
            })))
            .mount(&server)
            .await;
        let err = provider
            .cancel_subscription_at_period_end("sub_1")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("already canceled"), "{err}");
    }

    #[tokio::test]
    async fn the_portal_is_opened_for_the_subscriptions_customer() {
        use wiremock::{
            matchers::{body_json, method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("GET"))
            .and(path("/subscriptions/sub_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {
                "id": "sub_1", "status": "active", "customer_id": "ctm_1"
            }})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/customers/ctm_1/portal-sessions"))
            .and(body_json(json!({"subscription_ids": ["sub_1"]})))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"data": {
                "urls": {"general": {"overview": "https://customer-portal.paddle.com/cpl_1"}}
            }})))
            .expect(1)
            .mount(&server)
            .await;

        let customer = provider.customer_for_subscription("sub_1").await.unwrap();
        assert_eq!(customer, "ctm_1");
        let url = provider
            .create_billing_portal_session(&customer, "sub_1", "https://x.test", None)
            .await
            .unwrap();
        assert!(
            url.starts_with("https://customer-portal.paddle.com/"),
            "{url}"
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn a_subscription_without_a_customer_is_an_error_not_an_empty_id() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("GET"))
            .and(path("/subscriptions/sub_1"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"data": {"id": "sub_1", "status": "active"}})),
            )
            .mount(&server)
            .await;
        assert!(provider.customer_for_subscription("sub_1").await.is_err());
    }

    #[test]
    fn paddle_says_it_can_stop_renewals_and_take_that_back() {
        let caps = PaddleProvider::new(test_config()).capabilities();
        assert!(caps.cancels_at_period_end);
        assert!(caps.resumes_cancellation);
        assert!(caps.bills_plan_change_now);
    }

    /// A sandbox key reaches the sandbox, and nothing else has to be set.
    ///
    /// The base URL is one engine-wide setting and credentials are per tenant,
    /// so before this a vendor's sandbox key was routed to the live host and
    /// came back `403 Forbidden`. There is no guessing involved: Paddle
    /// prefixes every sandbox key `pdl_sdbx_`.
    #[test]
    fn sandbox_key_reaches_the_sandbox_host() {
        let mut cfg = test_config();
        cfg.api_key = "pdl_sdbx_apikey_01abc_secretpart".to_string();
        assert_eq!(resolve_base_url(&cfg), "https://sandbox-api.paddle.com");
    }

    #[test]
    fn a_live_key_reaches_the_live_host() {
        let mut cfg = test_config();
        cfg.api_key = "pdl_live_apikey_01abc_secretpart".to_string();
        assert_eq!(resolve_base_url(&cfg), "https://api.paddle.com");
    }

    #[test]
    fn an_explicit_base_url_still_wins_over_the_key() {
        // An operator pointing the engine at a mock or a proxy means it, and
        // must not be overruled by what the key happens to look like.
        let mut cfg = test_config();
        cfg.api_key = "pdl_sdbx_apikey_01abc_secretpart".to_string();
        cfg.base_url = Some("http://127.0.0.1:9999".to_string());
        assert_eq!(resolve_base_url(&cfg), "http://127.0.0.1:9999");
    }

    /// Build a valid `Paddle-Signature` header for a body, the way Paddle does.
    fn sign(secret: &str, ts: i64, body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(ts.to_string().as_bytes());
        mac.update(b":");
        mac.update(body);
        let h1 = hex::encode(mac.finalize().into_bytes());
        format!("ts={};h1={}", ts, h1)
    }

    #[tokio::test]
    async fn test_verify_webhook_accepts_valid_signature() {
        let provider = PaddleProvider::new(test_config());
        let body = br#"{"event_id":"evt_1","event_type":"subscription.created"}"#;
        let sig = sign("pdl_ntfset_secret", Utc::now().timestamp(), body);

        assert!(provider.verify_webhook(body, &sig).await.unwrap());
    }

    #[tokio::test]
    async fn test_verify_webhook_rejects_tampered_body() {
        let provider = PaddleProvider::new(test_config());
        let body = br#"{"event_id":"evt_1"}"#;
        let sig = sign("pdl_ntfset_secret", Utc::now().timestamp(), body);

        let tampered = br#"{"event_id":"evt_2"}"#;
        assert!(!provider.verify_webhook(tampered, &sig).await.unwrap());
    }

    #[tokio::test]
    async fn test_verify_webhook_rejects_wrong_secret() {
        let provider = PaddleProvider::new(test_config());
        let body = br#"{"event_id":"evt_1"}"#;
        let sig = sign("pdl_ntfset_other", Utc::now().timestamp(), body);

        assert!(!provider.verify_webhook(body, &sig).await.unwrap());
    }

    #[tokio::test]
    async fn test_verify_webhook_rejects_stale_timestamp() {
        let provider = PaddleProvider::new(test_config());
        let body = br#"{"event_id":"evt_1"}"#;
        let stale = Utc::now().timestamp() - (WEBHOOK_TOLERANCE_SECS + 60);
        let sig = sign("pdl_ntfset_secret", stale, body);

        assert!(!provider.verify_webhook(body, &sig).await.unwrap());
    }

    #[tokio::test]
    async fn test_verify_webhook_rejects_malformed_header() {
        let provider = PaddleProvider::new(test_config());
        let body = br#"{"event_id":"evt_1"}"#;
        assert!(!provider.verify_webhook(body, "garbage").await.unwrap());
    }

    #[tokio::test]
    async fn test_process_webhook_extracts_fields() {
        let provider = PaddleProvider::new(test_config());
        let payload = json!({
            "event_id": "evt_abc",
            "event_type": "subscription.updated",
            "data": {"id": "sub_123", "customer_id": "ctm_1"}
        });
        let event = provider.process_webhook(payload).await.unwrap();
        assert_eq!(event.event_id, "evt_abc");
        assert_eq!(event.event_type, "subscription.updated");
        assert_eq!(event.subscription_id.as_deref(), Some("sub_123"));
        assert_eq!(event.customer_id.as_deref(), Some("ctm_1"));
    }

    #[tokio::test]
    async fn test_create_subscription_is_checkout_driven_error() {
        let provider = PaddleProvider::new(test_config());
        assert!(provider
            .create_subscription("ctm_1", "pri_1", None)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn test_with_base_url_helper() {
        let provider =
            PaddleProvider::with_base_url(test_config(), "http://localhost:9999".to_string());
        assert_eq!(provider.base_url, "http://localhost:9999");
    }

    #[tokio::test]
    async fn test_get_health_success() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());

        Mock::given(method("GET"))
            .and(path("/event-types"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
            .mount(&server)
            .await;

        let health = provider.get_health().await.unwrap();
        assert!(health.healthy);
        assert_eq!(health.message, "Paddle API is healthy");
    }

    #[tokio::test]
    async fn test_get_health_unauthorized_is_unhealthy() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());

        Mock::given(method("GET"))
            .and(path("/event-types"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "authentication_missing"}
            })))
            .mount(&server)
            .await;

        let health = provider.get_health().await.unwrap();
        assert!(!health.healthy, "403 must be reported as unhealthy");
        assert!(
            health.message.contains("403"),
            "message should carry the status: {}",
            health.message
        );
    }

    #[tokio::test]
    async fn test_get_health_server_error_is_unhealthy() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());

        Mock::given(method("GET"))
            .and(path("/event-types"))
            .respond_with(ResponseTemplate::new(500).set_body_json(json!({"error": "boom"})))
            .mount(&server)
            .await;

        let health = provider.get_health().await.unwrap();
        assert!(!health.healthy, "500 must be reported as unhealthy");
        assert!(
            health.message.contains("500"),
            "message should carry the status: {}",
            health.message
        );
    }

    // ── Hosted checkout ──────────────────────────────────────────────────

    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    fn checkout_params() -> CheckoutParams {
        let mut metadata = std::collections::BTreeMap::new();
        metadata.insert("sawabona_tenant".to_string(), "acme".to_string());
        CheckoutParams {
            price_id: "pri_01h".to_string(),
            success_url: "https://example.test/ok".to_string(),
            cancel_url: "https://example.test/no".to_string(),
            metadata,
            checkout_page_url: None,
            one_off: false,
            seats: 1,
            amount_minor: None,
            currency: None,
        }
    }

    #[tokio::test]
    async fn a_checkout_names_the_price_and_never_an_amount() {
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("POST"))
            .and(path("/transactions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "id": "txn_01h",
                    "checkout": {"url": "https://pay.paddle.test/?_ptxn=txn_01h"}
                }
            })))
            .mount(&server)
            .await;

        let session = provider
            .create_checkout_session(&checkout_params())
            .await
            .unwrap();
        assert_eq!(session.id, "txn_01h");
        assert_eq!(session.url, "https://pay.paddle.test/?_ptxn=txn_01h");

        let sent: serde_json::Value =
            serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
        assert_eq!(sent["items"][0]["price_id"], "pri_01h");
        assert_eq!(sent["collection_mode"], "automatic");
        // This provider owns its prices. An amount here would be a second copy
        // of a figure Paddle already holds, and the two would drift.
        assert!(sent.get("amount").is_none(), "{sent}");
        // `checkout.url` names the page that HOSTS the payment, not where the
        // buyer lands afterwards. The caller did not name one here, so nothing
        // is sent and Paddle uses the page configured account-wide.
        assert!(sent.get("checkout").is_none(), "{sent}");
        // Read back from `data.custom_data` on the webhook.
        assert_eq!(sent["custom_data"]["sawabona_plan_id"], "pri_01h");
        assert_eq!(sent["custom_data"]["sawabona_tenant"], "acme");
    }

    #[tokio::test]
    async fn seats_are_the_line_quantity() {
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("POST"))
            .and(path("/transactions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {"id": "txn_01h", "checkout": {"url": "https://pay.paddle.test/x"}}
            })))
            .mount(&server)
            .await;

        let mut params = checkout_params();
        params.seats = 7;
        provider.create_checkout_session(&params).await.unwrap();

        let sent: serde_json::Value =
            serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
        assert_eq!(sent["items"][0]["quantity"], 7);
    }

    /// The seat count is sent verbatim, right across Paddle's default ceiling.
    ///
    /// **This is why the PRICE has to declare a maximum.** A new Paddle price
    /// caps quantity at 100 unless it says otherwise, and the engine accepts up
    /// to `MAX_SEATS` (1000). Nothing here clamps or splits: 101 is sent as
    /// 101, so a price left on the default refuses the checkout this opened —
    /// in front of the buyer, not in front of us.
    ///
    /// `scripts/sync-provider-prices.py` states the ceiling when it creates the
    /// price, and its own test reads `MAX_SEATS` out of the engine's source so
    /// the two cannot drift.
    #[tokio::test]
    async fn the_seat_count_crosses_paddles_default_ceiling_unchanged() {
        for seats in [100u32, 101, 1_000] {
            let server = MockServer::start().await;
            let provider = PaddleProvider::with_base_url(test_config(), server.uri());
            Mock::given(method("POST"))
                .and(path("/transactions"))
                .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                    "data": {"id": "txn_01h", "checkout": {"url": "https://pay.paddle.test/x"}}
                })))
                .mount(&server)
                .await;

            let mut params = checkout_params();
            params.seats = seats;
            provider.create_checkout_session(&params).await.unwrap();

            let sent: serde_json::Value =
                serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
            assert_eq!(
                sent["items"][0]["quantity"], seats,
                "{seats} seats must be asked for as {seats} — a price capped at \
                 Paddle's default 100 is what refuses this, and it refuses it at \
                 the buyer"
            );
        }
    }

    #[tokio::test]
    async fn the_buyer_pays_on_the_page_the_gateway_names() {
        // Paddle hosts no checkout page a seller can send anyone to. Without
        // this the payment opens on the ONE page configured account-wide, so a
        // customer buying one product pays on a page named after another.
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("POST"))
            .and(path("/transactions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {
                    "id": "txn_01h",
                    "checkout": {"url": "https://account.acme.test/checkout?_ptxn=txn_01h"}
                }
            })))
            .mount(&server)
            .await;

        let mut params = checkout_params();
        params.checkout_page_url = Some("https://account.acme.test/checkout".to_string());
        provider.create_checkout_session(&params).await.unwrap();

        let sent: serde_json::Value =
            serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
        assert_eq!(
            sent["checkout"]["url"],
            "https://account.acme.test/checkout"
        );
        // And it is NOT where the buyer lands afterwards, which is a different
        // page and a different field.
        assert_ne!(sent["checkout"]["url"], "https://example.test/ok");
    }

    #[tokio::test]
    async fn an_empty_page_url_is_the_same_as_none() {
        // An unset setting reaches here as "" rather than as absent. Sent on,
        // Paddle refuses the whole transaction and a customer cannot pay at
        // all — worse than the account-wide fallback it replaced.
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("POST"))
            .and(path("/transactions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {"id": "txn_01h", "checkout": {"url": "https://pay.paddle.test/"}}
            })))
            .mount(&server)
            .await;

        let mut params = checkout_params();
        params.checkout_page_url = Some(String::new());
        provider.create_checkout_session(&params).await.unwrap();

        let sent: serde_json::Value =
            serde_json::from_slice(&server.received_requests().await.unwrap()[0].body).unwrap();
        assert!(sent.get("checkout").is_none(), "{sent}");
    }

    #[tokio::test]
    async fn an_unapproved_domain_says_where_to_approve_it() {
        // Paddle's own wording names neither the domain nor the page that
        // approves it, and it arrives while a customer is trying to pay.
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("POST"))
            .and(path("/transactions"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": {
                    "type": "request_error",
                    "code": "transaction_checkout_url_domain_is_not_approved",
                    "detail": "The value you passed for `checkout.url` does not \
                               contain a domain that has been approved by Paddle"
                }
            })))
            .mount(&server)
            .await;

        let mut params = checkout_params();
        params.checkout_page_url = Some("https://account.acme.test/checkout".to_string());
        let err = provider
            .create_checkout_session(&params)
            .await
            .unwrap_err()
            .to_string();

        assert!(err.contains("account.acme.test"), "{err}");
        assert!(err.contains("Website"), "{err}");
        assert!(err.contains("subdomain is"), "{err}");
    }

    #[tokio::test]
    async fn no_default_payment_link_names_the_setting_to_fix() {
        // Paddle answers 200 and simply omits the link. Without this check the
        // buyer is handed an empty URL and the cause is a dashboard setting
        // nobody would think to look at.
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("POST"))
            .and(path("/transactions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": {"id": "txn_01h", "checkout": null}
            })))
            .mount(&server)
            .await;

        let err = provider
            .create_checkout_session(&checkout_params())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("default payment link"), "{err}");
    }

    #[tokio::test]
    async fn a_refusal_keeps_paddles_own_explanation() {
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("POST"))
            .and(path("/transactions"))
            .respond_with(ResponseTemplate::new(400).set_body_json(json!({
                "error": {"code": "price_not_found", "detail": "price pri_01h does not exist"}
            })))
            .mount(&server)
            .await;

        let err = provider
            .create_checkout_session(&checkout_params())
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("does not exist"), "{err}");
    }

    // ── Closing the automation gaps ──────────────────────────────────────

    #[tokio::test]
    async fn a_bad_key_is_refused_before_anything_is_stored() {
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("GET"))
            .and(path("/event-types"))
            .respond_with(ResponseTemplate::new(403).set_body_json(json!({
                "error": {"code": "forbidden", "detail": "Invalid API key"}
            })))
            .mount(&server)
            .await;

        assert!(provider.can_verify_credentials());
        let err = provider.verify_credentials().await.unwrap_err().to_string();
        assert!(err.contains("Invalid API key"), "{err}");
    }

    #[tokio::test]
    async fn an_existing_destination_is_not_registered_twice() {
        // The secret is readable exactly once. Registering the same URL again
        // hands us a NEW secret while the old destination keeps delivering with
        // the old one — every event then failing its signature.
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("GET"))
            .and(path("/notification-settings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "data": [{"destination": "https://engine.test/hook", "active": true}]
            })))
            .mount(&server)
            .await;

        let state = provider
            .ensure_webhook_endpoint("https://engine.test/hook", &["transaction.completed"])
            .await
            .unwrap();
        assert!(matches!(state, WebhookEndpointState::AlreadyPresent));
        // And nothing was created.
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn a_new_destination_returns_the_secret_that_is_readable_once() {
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("GET"))
            .and(path("/notification-settings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/notification-settings"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "data": {"id": "ntfset_1", "endpoint_secret_key": "pdl_ntfset_abc"}
            })))
            .mount(&server)
            .await;

        let state = provider
            .ensure_webhook_endpoint("https://engine.test/hook", &["transaction.completed"])
            .await
            .unwrap();
        match state {
            WebhookEndpointState::Created(secret) => assert_eq!(secret, "pdl_ntfset_abc"),
            other => panic!("expected Created, got {other:?}"),
        }

        let sent: serde_json::Value = serde_json::from_slice(
            &server
                .received_requests()
                .await
                .unwrap()
                .last()
                .unwrap()
                .body,
        )
        .unwrap();
        assert_eq!(sent["type"], "url");
        assert_eq!(sent["destination"], "https://engine.test/hook");
        // Names and addresses are not needed to mint a licence, and this engine
        // is not a CRM.
        assert_eq!(sent["include_sensitive_fields"], false);
    }

    #[tokio::test]
    async fn a_destination_created_without_a_secret_is_an_error_not_a_success() {
        // Silently accepting it would leave a destination delivering events we
        // can never verify, with a secret that cannot be read again.
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("GET"))
            .and(path("/notification-settings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/notification-settings"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "data": {"id": "ntfset_1"}
            })))
            .mount(&server)
            .await;

        let err = provider
            .ensure_webhook_endpoint("https://engine.test/hook", &["transaction.completed"])
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("endpoint_secret_key"), "{err}");
    }

    #[tokio::test]
    async fn the_portal_link_comes_from_the_general_overview() {
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("POST"))
            .and(path("/customers/ctm_1/portal-sessions"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({
                "data": {"urls": {"general": {"overview": "https://portal.paddle.test/?token=x"}}}
            })))
            .mount(&server)
            .await;

        let url = provider
            .create_billing_portal_session("ctm_1", "sub_1", "https://example.test/back", None)
            .await
            .unwrap();
        assert_eq!(url, "https://portal.paddle.test/?token=x");
    }

    #[tokio::test]
    async fn a_portal_response_with_no_link_names_the_path_it_looked_at() {
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        Mock::given(method("POST"))
            .and(path("/customers/ctm_1/portal-sessions"))
            .respond_with(ResponseTemplate::new(201).set_body_json(json!({"data": {}})))
            .mount(&server)
            .await;

        let err = provider
            .create_billing_portal_session("ctm_1", "sub_1", "https://example.test/back", None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("data.urls.general.overview"), "{err}");
    }

    #[test]
    fn sandbox_is_recognised_from_the_key_and_then_the_host() {
        let mut config = test_config();
        config.api_key = "pdl_sdbx_apikey_01h".to_string();
        assert_eq!(
            PaddleProvider::new(config.clone()).is_test_mode(),
            Some(true)
        );

        config.api_key = "pdl_live_apikey_01h".to_string();
        assert_eq!(
            PaddleProvider::new(config.clone()).is_test_mode(),
            Some(false)
        );

        // Unrecognised key, sandbox host — still knowable.
        config.api_key = "whatever".to_string();
        let p = PaddleProvider::with_base_url(
            config.clone(),
            "https://sandbox-api.paddle.com".to_string(),
        );
        assert_eq!(p.is_test_mode(), Some(true));

        // Nothing states it: say nothing rather than guess "live", which would
        // mint a live licence for money that never moved.
        let p = PaddleProvider::with_base_url(config, "https://api.paddle.com".to_string());
        assert_eq!(p.is_test_mode(), None);
    }

    #[test]
    fn paddle_is_the_seller_so_it_sends_the_receipt() {
        assert!(
            PaddleProvider::new(test_config())
                .capabilities()
                .billing_portal
        );
        // Merchant of record: a receipt from us on top of Paddle's is a second
        // receipt for one payment.
        assert!(
            PaddleProvider::new(test_config())
                .capabilities()
                .emails_receipt
        );
        assert!(
            PaddleProvider::new(test_config())
                .capabilities()
                .owns_prices
        );
    }

    // ── Taking our intake back off their account ────────────────────────
    //
    // Paddle reveals a notification setting's secret only when it is created,
    // so an endpoint left behind by a removal makes the NEXT setup permanently
    // broken: it is reused, no secret is stored, and every payment fails its
    // signature check.

    #[tokio::test]
    async fn removing_an_endpoint_deletes_the_one_on_that_destination() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/notification-settings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [
                    {"id": "ntfset_other", "destination": "https://example.test/other"},
                    {"id": "ntfset_ours", "destination": "https://engine.test/hook"}
                ]
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/notification-settings/ntfset_ours"))
            .respond_with(ResponseTemplate::new(204))
            .mount(&server)
            .await;

        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        assert!(provider
            .remove_webhook_endpoint("https://engine.test/hook")
            .await
            .expect("Paddle answered"));
    }

    #[tokio::test]
    async fn removing_an_endpoint_that_is_not_there_is_not_an_error() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/notification-settings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": []})))
            .mount(&server)
            .await;

        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        assert!(!provider
            .remove_webhook_endpoint("https://engine.test/hook")
            .await
            .expect("Paddle answered"));
    }

    #[tokio::test]
    async fn a_refused_delete_is_reported_rather_than_swallowed() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/notification-settings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{"id": "ntfset_ours", "destination": "https://engine.test/hook"}]
            })))
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .and(path("/notification-settings/ntfset_ours"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;

        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        assert!(provider
            .remove_webhook_endpoint("https://engine.test/hook")
            .await
            .is_err());
    }

    /// Paddle states an amount as a STRING of minor units, and a cadence in a
    /// `billing_cycle` that is null on a one-time price.
    ///
    /// Both matter: parsing the string as a float would round, and inferring
    /// the cadence from our own mapping instead of reading Paddle's answer is
    /// how a mapping that claims one-off over a recurring price survives until
    /// a customer meets the checkout.
    #[tokio::test]
    async fn describe_prices_reads_the_amount_and_the_cadence() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/prices/pri_recurring"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "id": "pri_recurring",
                    "unit_price": {"amount": "1800", "currency_code": "EUR"},
                    "billing_cycle": {"interval": "month", "frequency": 1}
                }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/prices/pri_once"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "id": "pri_once",
                    "unit_price": {"amount": "9900", "currency_code": "EUR"},
                    "billing_cycle": null
                }
            })))
            .mount(&server)
            .await;
        // A mapping can outlive the price it points at. One unknown must not
        // blank the whole catalogue.
        Mock::given(method("GET"))
            .and(path("/prices/pri_gone"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;

        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        let out = provider
            .describe_prices(&[
                "pri_recurring".to_string(),
                "pri_gone".to_string(),
                "pri_once".to_string(),
            ])
            .await
            .unwrap();

        assert_eq!(
            out.len(),
            2,
            "the missing price should be skipped, not fatal"
        );
        assert_eq!(out[0].unit_amount, 1800);
        assert_eq!(out[0].currency, "eur");
        assert_eq!(out[0].recurring_interval.as_deref(), Some("month"));
        assert!(!out[0].one_time);
        assert_eq!(out[1].unit_amount, 9900);
        assert!(out[1].one_time);
        assert_eq!(out[1].recurring_interval, None);
    }

    /// The example this provider offers is one of ITS OWN identifiers.
    ///
    /// The field where a seller pastes one used to show a different provider's
    /// shape whatever account was selected — a hint that is actively wrong is
    /// worse than none. a Price object id starts with `pri_`.
    #[test]
    fn the_price_identifier_example_is_this_providers_own() {
        let caps = PaddleProvider::new(test_config()).capabilities();
        assert!(
            caps.price_id_example.starts_with("pri_"),
            "example {:?} is not this provider's shape",
            caps.price_id_example
        );
    }

    /// One purchase, one subscription reference — whichever event announces it.
    ///
    /// Paddle sends `transaction.completed` AND `subscription.created` for a
    /// single sale. Reading `data.id` on both filed one under a `txn_…`: the
    /// buyer got two licences, and the one filed under the transaction was
    /// invisible to the cancellation that carries the real `sub_…`.
    #[tokio::test]
    async fn the_subscription_reference_is_the_subscription_on_every_event() {
        let provider = PaddleProvider::new(test_config());

        let from_transaction = provider
            .process_webhook(serde_json::json!({
                "event_id": "evt_1",
                "event_type": "transaction.completed",
                "data": {"id": "txn_01", "subscription_id": "sub_01", "customer_id": "ctm_01"}
            }))
            .await
            .unwrap();
        let from_subscription = provider
            .process_webhook(serde_json::json!({
                "event_id": "evt_2",
                "event_type": "subscription.created",
                "data": {"id": "sub_01", "customer_id": "ctm_01"}
            }))
            .await
            .unwrap();

        assert_eq!(from_transaction.subscription_id.as_deref(), Some("sub_01"));
        assert_eq!(from_subscription.subscription_id.as_deref(), Some("sub_01"));
        assert_eq!(
            from_transaction.subscription_id, from_subscription.subscription_id,
            "two events for one sale must name the same subscription"
        );
    }

    /// A single payment has no subscription, and must not borrow one.
    ///
    /// `None` is what tells the caller to key on the purchase instead; a
    /// transaction id smuggled into this field would make every one-off sale
    /// look like a subscription to the cancellation path.
    #[tokio::test]
    async fn a_one_off_transaction_names_no_subscription() {
        let provider = PaddleProvider::new(test_config());
        let event = provider
            .process_webhook(serde_json::json!({
                "event_id": "evt_3",
                "event_type": "transaction.completed",
                "data": {"id": "txn_02", "customer_id": "ctm_02"}
            }))
            .await
            .unwrap();
        assert_eq!(event.subscription_id, None);
    }

    /// An endpoint that exists is not an endpoint that is current.
    ///
    /// The engine's event list grows. Every account registered before an
    /// addition would simply never be told, with nothing anywhere saying so —
    /// which is how a cancellation stops arriving and a licence keeps a grace
    /// nothing will renew.
    #[tokio::test]
    async fn an_existing_destination_gains_the_events_it_is_missing() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/notification-settings"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [{
                    "id": "ntfset_1",
                    "destination": "https://engine.test/hook",
                    "active": true,
                    "subscribed_events": [
                        {"name": "transaction.completed"},
                        // Something the SELLER added. It must survive.
                        {"name": "customer.created"}
                    ]
                }]
            })))
            .mount(&server)
            .await;
        Mock::given(method("PATCH"))
            .and(path("/notification-settings/ntfset_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({"data": {}})))
            .mount(&server)
            .await;

        let provider = PaddleProvider::with_base_url(test_config(), server.uri());
        let state = provider
            .ensure_webhook_endpoint(
                "https://engine.test/hook",
                &["transaction.completed", "subscription.updated"],
            )
            .await
            .unwrap();
        assert!(matches!(state, WebhookEndpointState::AlreadyPresent));

        let patched = server.received_requests().await.unwrap();
        let body: serde_json::Value = patched
            .iter()
            .find(|r| r.method == "PATCH")
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .expect("the missing event should have been added");
        let names: Vec<&str> = body["subscribed_events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(names.contains(&"subscription.updated"), "{names:?}");
        assert!(
            names.contains(&"customer.created"),
            "the seller's own subscription must survive: {names:?}"
        );
    }
}

#[cfg(test)]
mod usage_tests {
    use super::*;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, Request, ResponseTemplate};

    fn cfg(uri: &str) -> ProviderConfig {
        ProviderConfig {
            enabled: true,
            api_key: "pdl_test_key".into(),
            webhook_secret: None,
            test_mode: true,
            merchant_account: None,
            base_url: Some(uri.to_string()),
            notification_url: None,
        }
    }

    fn settlement(immediate: bool, blocks: u64) -> UsageSettlement {
        UsageSettlement {
            subscription_ref: "sub_01".into(),
            price_lookup_key: "evidence_entries_alchemy".into(),
            blocks,
            immediate,
            reference: "tenant-7:evidence_entries:2026-09".into(),
        }
    }

    async fn mount_prices(server: &MockServer) {
        Mock::given(method("GET"))
            .and(path("/prices"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": [
                    { "id": "pri_other", "custom_data": {} },
                    { "id": "pri_metered",
                      "custom_data": { "lookup_key": "evidence_entries_alchemy" } }
                ]
            })))
            .mount(server)
            .await;
    }

    /// Paddle echoes the subscription's own custom data and drops ours, so a
    /// prior charge is recognised by what it charged, not by a reference.
    async fn mount_transactions(server: &MockServer, charges: Vec<(&str, u64, &str)>) {
        let data: Vec<serde_json::Value> = charges
            .into_iter()
            .map(|(price, qty, created)| {
                serde_json::json!({
                    "created_at": created,
                    "items": [{ "price": { "id": price }, "quantity": qty }]
                })
            })
            .collect();
        Mock::given(method("GET"))
            .and(path("/transactions"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": data })),
            )
            .mount(server)
            .await;
    }

    async fn mount_charge(server: &MockServer) {
        Mock::given(method("POST"))
            .and(path("/subscriptions/sub_01/charge"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "data": { "id": "txn_01" } })),
            )
            .mount(server)
            .await;
    }

    fn charge_body(reqs: &[Request]) -> Option<serde_json::Value> {
        reqs.iter()
            .find(|r| r.method == wiremock::http::Method::POST)
            .map(|r| serde_json::from_slice(&r.body).unwrap())
    }

    #[test]
    fn the_capability_says_volume_can_be_billed_here() {
        // Not "meters continuously" — Paddle cannot. What a gateway needs to
        // know is whether the volume it is about to accept can ever be billed.
        let provider =
            PaddleProvider::with_base_url(cfg("https://x.test"), "https://x.test".into());
        assert!(provider.capabilities().meters_usage);
    }

    #[tokio::test]
    async fn a_report_charges_nothing() {
        // Charging per report would put dozens of lines on one invoice, and
        // twice after a timeout — Paddle has no idempotency keys.
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(cfg(&server.uri()), server.uri());
        provider
            .report_usage(&UsageReport {
                subscription_ref: "sub_01".into(),
                meter: "evidence_entries".into(),
                quantity: 2600,
                already_reported: 0,
                period: "2026-09".into(),
                idempotency_key: "k".into(),
                price_lookup_key: None,
            })
            .await
            .unwrap();
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn an_ordinary_settlement_rides_the_next_invoice() {
        let server = MockServer::start().await;
        mount_transactions(&server, vec![]).await;
        mount_prices(&server).await;
        mount_charge(&server).await;

        let provider = PaddleProvider::with_base_url(cfg(&server.uri()), server.uri());
        provider.settle_usage(&settlement(false, 3)).await.unwrap();

        let body = charge_body(&server.received_requests().await.unwrap()).expect("a charge");
        assert_eq!(body["effective_from"], "next_billing_period");
        assert_eq!(body["items"][0]["price_id"], "pri_metered");
        assert_eq!(body["items"][0]["quantity"], 3);
    }

    #[tokio::test]
    async fn a_closing_subscription_is_charged_now() {
        // The question this whole method exists for: a charge queued for "the
        // next billing period" is never raised when there is no next one, and
        // the customer who cancels is exactly the one who will not be billed
        // later.
        let server = MockServer::start().await;
        mount_transactions(&server, vec![]).await;
        mount_prices(&server).await;
        mount_charge(&server).await;

        let provider = PaddleProvider::with_base_url(cfg(&server.uri()), server.uri());
        provider.settle_usage(&settlement(true, 3)).await.unwrap();

        let body = charge_body(&server.received_requests().await.unwrap()).expect("a charge");
        assert_eq!(body["effective_from"], "immediately");
    }

    #[tokio::test]
    async fn matching_price_quantity_and_time_do_not_identify_this_operation() {
        // A different operation can legitimately buy the same price and
        // quantity moments later. Only the engine's durable operation ledger
        // determines whether this operation was already dispatched.
        let now = chrono::Utc::now().to_rfc3339();
        let server = MockServer::start().await;
        mount_transactions(&server, vec![("pri_metered", 3, &now)]).await;
        mount_prices(&server).await;
        mount_charge(&server).await;

        let provider = PaddleProvider::with_base_url(cfg(&server.uri()), server.uri());
        provider.settle_usage(&settlement(false, 3)).await.unwrap();

        assert!(charge_body(&server.received_requests().await.unwrap()).is_some());
    }

    #[tokio::test]
    async fn last_month_s_charge_does_not_suppress_this_month_s() {
        // The window is ten minutes for exactly this reason: a settlement of
        // the same size a month later is a different debt.
        let old = (chrono::Utc::now() - chrono::Duration::days(30)).to_rfc3339();
        let server = MockServer::start().await;
        mount_transactions(&server, vec![("pri_metered", 3, &old)]).await;
        mount_prices(&server).await;
        mount_charge(&server).await;

        let provider = PaddleProvider::with_base_url(cfg(&server.uri()), server.uri());
        provider.settle_usage(&settlement(false, 3)).await.unwrap();

        assert!(charge_body(&server.received_requests().await.unwrap()).is_some());
    }

    #[tokio::test]
    async fn nothing_owed_settles_nothing() {
        let server = MockServer::start().await;
        let provider = PaddleProvider::with_base_url(cfg(&server.uri()), server.uri());
        provider.settle_usage(&settlement(false, 0)).await.unwrap();
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_missing_price_is_a_fault_not_a_success() {
        let server = MockServer::start().await;
        mount_transactions(&server, vec![]).await;
        Mock::given(method("GET"))
            .and(path("/prices"))
            .and(query_param("status", "active"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "data": [] })),
            )
            .mount(&server)
            .await;

        let provider = PaddleProvider::with_base_url(cfg(&server.uri()), server.uri());
        let err = provider
            .settle_usage(&settlement(false, 3))
            .await
            .unwrap_err();
        assert!(format!("{err}").contains("lookup_key"), "{err}");
    }

    #[tokio::test]
    async fn a_transaction_is_read_back_for_its_amount() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/transactions/txn_1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "id": "txn_1", "status": "completed", "currency_code": "EUR",
                    "invoice_number": "325-10566",
                    "billed_at": "2026-10-01T10:00:00Z",
                    "details": {"totals": {"total": "11900", "grand_total": "11900"}},
                    "payments": [{"method_details": {"type": "card"}}]
                }
            })))
            .mount(&server)
            .await;
        let r = PaddleProvider::new(cfg(&server.uri()))
            .payment_receipt("txn_1")
            .await
            .expect("Paddle answered")
            .expect("the transaction exists");
        assert_eq!(r.amount, 11900);
        assert_eq!(r.currency, "EUR");
        assert_eq!(r.receipt_number.as_deref(), Some("325-10566"));
    }

    #[tokio::test]
    async fn an_outage_is_an_error_and_an_unknown_transaction_is_none() {
        for (status, absent) in [(500u16, false), (503, false), (429, false), (404, true)] {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/transactions/txn_1"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
            let got = PaddleProvider::new(cfg(&server.uri()))
                .payment_receipt("txn_1")
                .await;
            if absent {
                assert!(matches!(got, Ok(None)), "HTTP {status}: {got:?}");
            } else {
                assert!(got.is_err(), "HTTP {status} must be an error: {got:?}");
            }
        }
    }
}

#[cfg(test)]
mod cancellation_tests {
    //! Cancelling a subscription when its payment was refunded in full.
    use super::*;
    use wiremock::matchers::{body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn provider(server: &MockServer) -> PaddleProvider {
        PaddleProvider::with_base_url(
            ProviderConfig {
                enabled: true,
                api_key: "pdl_test_key".into(),
                webhook_secret: None,
                test_mode: true,
                merchant_account: None,
                base_url: Some(server.uri()),
                notification_url: None,
            },
            server.uri(),
        )
    }

    async fn subscription_reads(server: &MockServer, status: &str) {
        Mock::given(method("GET"))
            .and(path("/subscriptions/sub_01"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "id": "sub_01", "status": status, "customer_id": "ctm_01" }
            })))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn a_cancellation_takes_effect_now() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/subscriptions/sub_01/cancel"))
            .and(body_json(
                serde_json::json!({ "effective_from": "immediately" }),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "id": "sub_01", "status": "canceled", "customer_id": "ctm_01" }
            })))
            .expect(1)
            .mount(&server)
            .await;

        let sub = provider(&server)
            .cancel_subscription("sub_01")
            .await
            .unwrap();
        assert_eq!(sub.status, SubscriptionStatus::Canceled);
    }

    #[tokio::test]
    async fn a_subscription_already_cancelled_is_done_not_failed() {
        // Paddle refuses a second cancellation. A refund heard twice, or one
        // whose subscription the customer ended first, asks it again.
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/subscriptions/sub_01/cancel"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": { "code": "subscription_update_when_canceled" }
            })))
            .mount(&server)
            .await;
        subscription_reads(&server, "canceled").await;

        let sub = provider(&server)
            .cancel_subscription("sub_01")
            .await
            .unwrap();
        assert_eq!(sub.status, SubscriptionStatus::Canceled);
    }

    #[tokio::test]
    async fn a_refusal_on_a_live_subscription_is_an_error() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/subscriptions/sub_01/cancel"))
            .respond_with(ResponseTemplate::new(400).set_body_json(serde_json::json!({
                "error": { "code": "bad_request" }
            })))
            .mount(&server)
            .await;
        subscription_reads(&server, "active").await;

        let err = provider(&server)
            .cancel_subscription("sub_01")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("sub_01"), "{err}");
    }

    #[tokio::test]
    async fn a_key_without_the_permission_says_so() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/subscriptions/sub_01/cancel"))
            .respond_with(ResponseTemplate::new(403).set_body_json(serde_json::json!({
                "error": { "code": "forbidden" }
            })))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/subscriptions/sub_01"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;

        let err = provider(&server)
            .cancel_subscription("sub_01")
            .await
            .unwrap_err();
        assert!(err.to_string().contains("subscription.write"), "{err}");
    }
}
