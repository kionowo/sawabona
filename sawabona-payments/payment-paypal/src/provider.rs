//! PayPal provider.
//!
//! What it sells and what it refuses:
//!
//! * **sells** a hosted approval flow — a subscription against a PayPal
//!   billing plan, or a period paid once through an order;
//! * **refuses** to subscribe a customer who is not there. PayPal has no
//!   "charge this saved buyer again on demand": a subscription starts when its
//!   owner approves it on PayPal's own page, which is the point of PayPal.
//!
//! **Credentials.** `api_key` holds `client_id:client_secret`, the pair
//! PayPal issues together and checks together — one secret, one field, and the
//! engine already encrypts it. `webhook_secret` holds the WEBHOOK ID, because
//! PayPal does not give you a signing secret: it verifies a notification for
//! you, against the id of the webhook that sent it.
//!
//! **Sandbox.** A different host with different credentials, like pawaPay, so
//! `is_test_mode` can be answered from the address: sandbox credentials are
//! refused in production and production credentials in the sandbox, and the
//! two cannot disagree about which world a payment happened in.

use async_trait::async_trait;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use sawabona_core::error::{Error, Result};
use sawabona_core::services::payments::{
    hosted, CheckoutParams, CheckoutSession, HealthStatus, OutstandingBalance, PaymentProvider,
    PaymentProviderTrait, PaymentReceipt, PriceDescription, ProviderCapabilities, ProviderConfig,
    Reactivation, SubscriptionData, SubscriptionStatus, WebhookEvent,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};
use tracing::debug;

/// Production. The sandbox is `api-m.sandbox.paypal.com`.
const DEFAULT_BASE_URL: &str = "https://api-m.paypal.com";

/// How early a cached token is treated as spent.
///
/// PayPal's tokens last nine hours; a minute of slack costs nothing and stops
/// a token expiring between the check and the call it was fetched for.
const TOKEN_SLACK_SECS: i64 = 60;

pub struct PayPalProvider {
    config: ProviderConfig,
    client: reqwest::Client,
    base_url: String,
}

/// Access tokens by `{base_url}|{fingerprint of client_id:client_secret}`.
///
/// Process-wide because a provider instance is built per request: a cache on
/// the struct would be thrown away before it was read twice, and every sale
/// would start with an extra round trip to PayPal while a customer waits.
///
/// **Keyed on the whole pair, never on the id alone.** A client id is not a
/// secret — it sits in the checkout page's script tag — and the cache used to
/// be keyed on it: whoever named another vendor's client id beside any secret
/// at all was handed that vendor's live token, and the credential probe at
/// setup, which went through this cache, pronounced the wrong secret good.
/// The key is a SHA-256 of the pair, so the secret never sits in memory as a
/// map key and a wrong secret is simply a different entry that nothing has
/// filled. `{base_url}|{fingerprint}` → (access token, when it stops being
/// valid).
type TokenCache = RwLock<HashMap<String, (String, DateTime<Utc>)>>;

fn token_cache() -> &'static TokenCache {
    static CACHE: OnceLock<TokenCache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

impl PayPalProvider {
    pub fn new(config: ProviderConfig) -> Self {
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

    fn is_sandbox(&self) -> bool {
        self.base_url.contains("sandbox")
    }

    /// `client_id` and `client_secret`, split from the one field that holds
    /// them.
    ///
    /// Refused rather than guessed when the colon is missing: a client id used
    /// as a secret fails at PayPal with "invalid client", which reads as wrong
    /// credentials rather than as a wrongly-written configuration.
    fn credentials(&self) -> Result<(&str, &str)> {
        self.config.api_key.split_once(':').ok_or_else(|| {
            Error::ValidationError(
                "PayPal credentials are written `client_id:client_secret` in one value — the \
                 pair is issued together and checked together"
                    .to_string(),
            )
        })
    }

    /// Where this configuration's token lives in the cache.
    fn cache_key(&self) -> Result<String> {
        use sha2::{Digest, Sha256};
        let (client_id, client_secret) = self.credentials()?;
        let fingerprint = Sha256::digest(format!("{client_id}:{client_secret}").as_bytes());
        Ok(format!("{}|{}", self.base_url, hex::encode(fingerprint)))
    }

    /// A bearer token, from the cache when it is still good.
    async fn token(&self) -> Result<String> {
        let key = self.cache_key()?;
        if let Some((token, expires)) = token_cache().read().ok().and_then(|c| c.get(&key).cloned())
        {
            if expires > Utc::now() {
                return Ok(token);
            }
        }
        self.fetch_token().await
    }

    /// A bearer token from PayPal itself, whatever the cache holds.
    ///
    /// This is the only call that proves a credential pair: it is what
    /// `verify_credentials` uses, so a pair is pronounced good by PayPal and
    /// never by a token some other pair earned.
    async fn fetch_token(&self) -> Result<String> {
        let (client_id, client_secret) = self.credentials()?;
        let key = self.cache_key()?;
        let basic = base64::engine::general_purpose::STANDARD
            .encode(format!("{client_id}:{client_secret}"));
        let resp = self
            .client
            .post(format!("{}/v1/oauth2/token", self.base_url))
            .header("Authorization", format!("Basic {basic}"))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .body("grant_type=client_credentials")
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("PayPal", e))?;

        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        if !status.is_success() {
            return Err(Error::PaymentProviderError(format!(
                "PayPal refused these credentials at {} (HTTP {}): {}. A sandbox pair is \
                 refused in production and a production pair in the sandbox — check which \
                 host this configuration points at.",
                self.base_url,
                status,
                body["error_description"]
                    .as_str()
                    .unwrap_or("no reason given")
            )));
        }
        let token = body["access_token"]
            .as_str()
            .ok_or_else(|| {
                Error::PaymentProviderError("PayPal returned no access token".to_string())
            })?
            .to_string();
        let ttl = body["expires_in"].as_i64().unwrap_or(32_400);
        if let Ok(mut cache) = token_cache().write() {
            cache.insert(
                key,
                (
                    token.clone(),
                    Utc::now() + Duration::seconds((ttl - TOKEN_SLACK_SECS).max(30)),
                ),
            );
        }
        Ok(token)
    }

    async fn get_raw(&self, path: &str) -> Result<(reqwest::StatusCode, Value)> {
        let token = self.token().await?;
        let resp = self
            .client
            .get(format!("{}{path}", self.base_url))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("PayPal", e))?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        Ok((status, body))
    }

    fn get_failed(path: &str, status: reqwest::StatusCode, body: &Value) -> Error {
        Error::PaymentProviderError(format!(
            "PayPal GET {path} failed (HTTP {status}): {}",
            body["message"].as_str().unwrap_or("no message")
        ))
    }

    async fn get(&self, path: &str) -> Result<Value> {
        let (status, body) = self.get_raw(path).await?;
        if !status.is_success() {
            return Err(Self::get_failed(path, status, &body));
        }
        Ok(body)
    }

    /// [`Self::get`], where "PayPal has no such thing" is an answer (`None`)
    /// and every other failure is still an error.
    async fn get_found(&self, path: &str) -> Result<Option<Value>> {
        let (status, body) = self.get_raw(path).await?;
        if status.is_success() {
            return Ok(Some(body));
        }
        if hosted::payment_is_absent(status) {
            return Ok(None);
        }
        Err(Self::get_failed(path, status, &body))
    }

    /// A POST whose refusal is the caller's to read, optionally carrying a
    /// `PayPal-Request-Id` so that PayPal performs it once however often it is
    /// sent.
    async fn post_raw(
        &self,
        path: &str,
        payload: &Value,
        request_id: Option<&str>,
    ) -> Result<(reqwest::StatusCode, Value)> {
        let token = self.token().await?;
        let mut req = self
            .client
            .post(format!("{}{path}", self.base_url))
            .bearer_auth(token)
            .json(payload);
        if let Some(id) = request_id {
            req = req.header("PayPal-Request-Id", id);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("PayPal", e))?;
        let status = resp.status();
        // 204 No Content (activate, suspend, cancel) has no body to read.
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({}));
        Ok((status, body))
    }

    async fn post(&self, path: &str, payload: &Value) -> Result<Value> {
        let (status, body) = self.post_raw(path, payload, None).await?;
        if !status.is_success() {
            return Err(Error::PaymentProviderError(format!(
                "PayPal POST {path} failed (HTTP {status}): {}",
                body["message"].as_str().unwrap_or("no message")
            )));
        }
        Ok(body)
    }

    /// The metadata PayPal will carry back, packed for a field of 127 bytes.
    ///
    /// `custom_id` is the only place a subscription remembers anything of ours,
    /// and PayPal caps it. Two identifiers fit; the rest — the slug, the plan,
    /// the seat count — is on the checkout intent this id names, which the
    /// engine reads anyway before it delivers anything.
    fn custom_id(params: &CheckoutParams) -> String {
        let md = &params.metadata;
        let intent = md
            .get(sawabona_core::services::payments::INTENT_METADATA_KEY)
            .cloned()
            .unwrap_or_default();
        let tenant = md
            .get(sawabona_core::services::payments::TENANT_METADATA_KEY)
            .cloned()
            .unwrap_or_default();
        let packed = json!({"i": intent, "t": tenant}).to_string();
        if packed.len() <= 127 {
            packed
        } else {
            // The intent alone still finds everything, and a truncated JSON
            // finds nothing at all.
            json!({ "i": intent }).to_string()
        }
    }
}

/// Read back what [`PayPalProvider::custom_id`] packed.
pub fn unpack_custom_id(custom_id: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Ok(v) = serde_json::from_str::<Value>(custom_id) {
        if let Some(i) = v["i"].as_str().filter(|s| !s.is_empty()) {
            out.insert(
                sawabona_core::services::payments::INTENT_METADATA_KEY.to_string(),
                i.to_string(),
            );
        }
        if let Some(t) = v["t"].as_str().filter(|s| !s.is_empty()) {
            out.insert(
                sawabona_core::services::payments::TENANT_METADATA_KEY.to_string(),
                t.to_string(),
            );
        }
    }
    out
}

fn status_from_paypal(raw: &str) -> SubscriptionStatus {
    match raw {
        "ACTIVE" => SubscriptionStatus::Active,
        "APPROVAL_PENDING" | "APPROVED" => SubscriptionStatus::Incomplete,
        // PayPal suspends a subscription once its payment failures reach the
        // plan's threshold. Not a pause the customer chose: it carries a debt.
        "SUSPENDED" => SubscriptionStatus::Suspended,
        "CANCELLED" | "EXPIRED" => SubscriptionStatus::Canceled,
        _ => SubscriptionStatus::Incomplete,
    }
}

/// The debt PayPal states on a subscription — `billing_info.outstanding_balance`,
/// "the total pending bill amount, to be paid by the subscriber" — or `None`
/// when it states none or nothing is owed.
pub fn outstanding_from(resource: &Value) -> Option<OutstandingBalance> {
    let balance = &resource["billing_info"]["outstanding_balance"];
    let currency = balance["currency_code"].as_str()?.to_uppercase();
    let amount_minor = hosted::minor_units_for(balance["value"].as_str()?, &currency)?;
    (amount_minor > 0).then_some(OutstandingBalance {
        amount_minor,
        currency,
    })
}

/// The `PayPal-Request-Id` of one reactivation's capture.
///
/// The same debt, asked twice (a double click, a retried request), is the same
/// key, so PayPal collects it once. A NEW debt — a later failure moved
/// `last_failed_payment` — is a new key. Hashed because the inputs are longer
/// than PayPal accepts in that header.
fn capture_request_id(
    subscription_id: &str,
    owed: &OutstandingBalance,
    resource: &Value,
) -> String {
    use sha2::{Digest, Sha256};
    let last_failure = resource["billing_info"]["last_failed_payment"]["time"]
        .as_str()
        .unwrap_or_default();
    let digest = Sha256::digest(
        format!(
            "reactivate|{subscription_id}|{}|{}|{last_failure}",
            owed.amount_minor, owed.currency
        )
        .as_bytes(),
    );
    hex::encode(digest)[..32].to_string()
}

/// Map a PayPal subscription resource onto the engine's shape.
pub fn subscription_from(resource: &Value) -> Result<SubscriptionData> {
    let id = resource["id"]
        .as_str()
        .ok_or_else(|| Error::PaymentProviderError("PayPal subscription has no id".into()))?
        .to_string();
    let billing = &resource["billing_info"];
    let start = billing["last_payment"]["time"]
        .as_str()
        .or_else(|| resource["start_time"].as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(Utc::now);
    let end = billing["next_billing_time"]
        .as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        // No next billing time means nothing is going to renew this — a
        // cancelled or expired subscription. The period it already paid for is
        // what the engine anchored on, so the fallback is today rather than a
        // year from now.
        .unwrap_or(start);

    Ok(SubscriptionData {
        provider_subscription_id: id,
        customer_id: resource["subscriber"]["payer_id"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        status: status_from_paypal(resource["status"].as_str().unwrap_or("")),
        current_period_start: start,
        current_period_end: end,
        // PayPal states a cancellation by moving the status, not by a flag on
        // a still-active subscription.
        cancel_at_period_end: false,
        metadata: json!({
            "plan_id": resource["plan_id"],
            "custom_id": resource["custom_id"],
        }),
    })
}

#[async_trait]
impl PaymentProviderTrait for PayPalProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            hosted_checkout: true,
            one_off_checkout: true,
            // PayPal's own subscription management page is the buyer's, inside
            // their PayPal account, and we cannot open it for them.
            billing_portal: false,
            // `next_billing_time` is exactly that.
            states_period_end: true,
            mobile_money: false,
            // Billing plans live at PayPal and carry the figure.
            owns_prices: true,
            emails_receipt: true,
            price_id_example: "P-5ML4271244454362WXNWU5NQ",
            // A plan change is a `revise`, which the buyer approves; it is not
            // a price swapped underneath them.
            changes_plan_in_place: false,
            meters_usage: false,
            // Its own cancellation announces the subscription as over at
            // once, and the engine ends the licence on that event: a period-end
            // cancel here would cut off somebody who has paid.
            bills_plan_change_now: false,
            cancels_at_period_end: false,
            resumes_cancellation: false,
            // `SUSPENDED` after failed payments, and `activate` brings it back.
            // See `reactivate_suspended_subscription`.
            reactivates_suspended: true,
        }
    }

    fn is_test_mode(&self) -> Option<bool> {
        Some(self.is_sandbox())
    }

    fn webhook_setup_url(&self) -> Option<&'static str> {
        Some(if self.is_sandbox() {
            "https://developer.paypal.com/dashboard/applications/sandbox"
        } else {
            "https://developer.paypal.com/dashboard/applications/live"
        })
    }

    fn can_verify_credentials(&self) -> bool {
        true
    }

    async fn verify_credentials(&self) -> Result<()> {
        // Never the cache: the pair being checked is the one that must answer.
        self.fetch_token().await.map(|_| ())
    }

    async fn create_subscription(
        &self,
        _plan_id: &str,
        _customer_id: &str,
        _metadata: Option<Value>,
    ) -> Result<SubscriptionData> {
        Err(Error::ValidationError(
            "PayPal has no way to subscribe a customer who is not there: a subscription starts \
             when its owner approves it on PayPal's page. Open a checkout instead — that is \
             the same flow, with the approval where it belongs."
                .to_string(),
        ))
    }

    async fn create_checkout_session(&self, params: &CheckoutParams) -> Result<CheckoutSession> {
        let custom_id = Self::custom_id(params);

        let (path, payload) = if params.one_off {
            let total_minor = hosted::total_minor(params)?;
            let currency = params
                .currency
                .clone()
                .ok_or_else(|| {
                    Error::ValidationError(
                        "a one-off PayPal order needs a currency: PayPal is told an amount, \
                         not a price to look up"
                            .to_string(),
                    )
                })?
                .to_uppercase();
            (
                "/v2/checkout/orders",
                json!({
                    "intent": "CAPTURE",
                    "purchase_units": [{
                        "custom_id": custom_id,
                        "amount": {
                            "currency_code": currency,
                            "value": hosted::major_units_for(total_minor, &currency),
                        },
                    }],
                    "payment_source": {"paypal": {"experience_context": {
                        "return_url": params.success_url,
                        "cancel_url": params.cancel_url,
                        "user_action": "PAY_NOW",
                    }}},
                }),
            )
        } else {
            (
                "/v1/billing/subscriptions",
                json!({
                    "plan_id": params.price_id,
                    "quantity": params.seats.max(1).to_string(),
                    "custom_id": custom_id,
                    "application_context": {
                        "return_url": params.success_url,
                        "cancel_url": params.cancel_url,
                        "user_action": "SUBSCRIBE_NOW",
                        "shipping_preference": "NO_SHIPPING",
                    },
                }),
            )
        };

        let body = self.post(path, &payload).await?;
        let id = body["id"]
            .as_str()
            .ok_or_else(|| {
                Error::PaymentProviderError("PayPal opened a checkout with no id".to_string())
            })?
            .to_string();

        // The approval link, by its relation and not by its position: PayPal
        // returns several links and their order is not a contract.
        let url = body["links"]
            .as_array()
            .and_then(|links| {
                links
                    .iter()
                    .find(|l| matches!(l["rel"].as_str(), Some("approve") | Some("payer-action")))
                    .and_then(|l| l["href"].as_str())
            })
            .ok_or_else(|| {
                Error::PaymentProviderError(
                    "PayPal returned no approval link — there is nothing to send the customer to"
                        .to_string(),
                )
            })?
            .to_string();

        debug!("PayPal checkout {id} opened");
        Ok(CheckoutSession { id, url })
    }

    async fn payment_receipt(&self, payment_ref: &str) -> Result<Option<PaymentReceipt>> {
        // A capture states what was taken; PayPal's own email is the buyer's
        // receipt, so what is useful here is the amount and the reference.
        //
        // **"No such payment" and "could not ask" are different answers.** Any
        // failure used to become `Ok(None)`, and the refund path reads `None`
        // as "the provider states no amount", which it treats as PARTIAL — so
        // a PayPal outage while a full refund arrived left the licence valid
        // for good and acknowledged the event, and PayPal never asked again.
        // Only a 404/410 is `None` now; anything else is an error, which the
        // webhook route answers with 503 so PayPal redelivers.
        //
        // **Two places to look.** A one-off order is paid by a v2 CAPTURE. A
        // subscription renewal is a v1 SALE, which the v2 captures endpoint
        // does not know — so a sale refund was sized against nothing and read
        // as partial. The sale is asked only when the capture is absent.
        let (body, amount, currency) = match self
            .get_found(&format!("/v2/payments/captures/{payment_ref}"))
            .await?
        {
            Some(capture) => {
                let amount = capture["amount"]["value"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string();
                let currency = capture["amount"]["currency_code"]
                    .as_str()
                    .unwrap_or("USD")
                    .to_string();
                (capture, amount, currency)
            }
            None => match self
                .get_found(&format!("/v1/payments/sale/{payment_ref}"))
                .await?
            {
                Some(sale) => {
                    let amount = sale["amount"]["total"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                    let currency = sale["amount"]["currency"]
                        .as_str()
                        .unwrap_or("USD")
                        .to_string();
                    (sale, amount, currency)
                }
                None => return Ok(None),
            },
        };
        Ok(Some(PaymentReceipt {
            amount: hosted::minor_units_for(&amount, &currency).unwrap_or(0),
            currency,
            // PayPal shows the buyer their own receipt in their account, and
            // gives no link we could send them to. An invented one would be
            // worse than none: a receipt that 404s reads as a payment that did
            // not happen.
            receipt_url: None,
            receipt_number: body["id"].as_str().map(|s| s.to_string()),
            paid_at: body["create_time"]
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.timestamp()),
            method: Some("paypal".to_string()),
        }))
    }

    async fn describe_prices(&self, price_ids: &[String]) -> Result<Vec<PriceDescription>> {
        let mut out = Vec::with_capacity(price_ids.len());
        for id in price_ids {
            let plan = self.get(&format!("/v1/billing/plans/{id}")).await?;
            let cycle = plan["billing_cycles"]
                .as_array()
                .and_then(|c| {
                    c.iter()
                        .find(|c| c["tenure_type"].as_str() == Some("REGULAR"))
                })
                .cloned()
                .unwrap_or_else(|| json!({}));
            let price = &cycle["pricing_scheme"]["fixed_price"];
            let currency = price["currency_code"].as_str().unwrap_or("USD").to_string();
            let unit_amount = price["value"]
                .as_str()
                .and_then(|v| hosted::minor_units_for(v, &currency))
                .unwrap_or(0);
            let interval = cycle["frequency"]["interval_unit"]
                .as_str()
                .map(|u| u.to_lowercase());
            out.push(PriceDescription {
                price_id: id.clone(),
                unit_amount,
                currency,
                one_time: interval.is_none(),
                recurring_interval: interval,
            });
        }
        Ok(out)
    }

    async fn cancel_subscription(&self, subscription_id: &str) -> Result<SubscriptionData> {
        let cancelled = self
            .post(
                &format!("/v1/billing/subscriptions/{subscription_id}/cancel"),
                &json!({"reason": "cancelled through Sawabona"}),
            )
            .await;
        // PayPal answers a cancellation with an empty body, so the state is
        // read back rather than assumed.
        let resource = self
            .get(&format!("/v1/billing/subscriptions/{subscription_id}"))
            .await;
        match (cancelled, resource) {
            (Ok(_), resource) => subscription_from(&resource?),
            // PayPal refuses to cancel what is already cancelled or expired.
            // The state asked for holds, so that is success.
            (Err(refusal), Ok(resource)) => {
                if matches!(
                    resource["status"].as_str(),
                    Some("CANCELLED") | Some("EXPIRED")
                ) {
                    subscription_from(&resource)
                } else {
                    Err(refusal)
                }
            }
            (Err(refusal), Err(_)) => Err(refusal),
        }
    }

    async fn update_subscription(
        &self,
        subscription_id: &str,
        _params: Option<Value>,
    ) -> Result<SubscriptionData> {
        let resource = self
            .get(&format!("/v1/billing/subscriptions/{subscription_id}"))
            .await?;
        subscription_from(&resource)
    }

    async fn change_subscription_price(
        &self,
        subscription_id: &str,
        new_price_id: &str,
        _proration: sawabona_core::services::payments::Proration,
    ) -> Result<SubscriptionData> {
        // A revision the buyer has to approve when it costs more, and PayPal
        // decides the proration itself — there is no knob for it, which is why
        // the engine's choice is not passed on. The subscription is read back
        // as it stands; an upgrade the buyer has not yet approved reads as the
        // old plan, which is the truth until they do.
        self.post(
            &format!("/v1/billing/subscriptions/{subscription_id}/revise"),
            &json!({"plan_id": new_price_id}),
        )
        .await?;
        let resource = self
            .get(&format!("/v1/billing/subscriptions/{subscription_id}"))
            .await?;
        subscription_from(&resource)
    }

    async fn subscription_state(&self, subscription_id: &str) -> Result<SubscriptionData> {
        let resource = self
            .get(&format!("/v1/billing/subscriptions/{subscription_id}"))
            .await?;
        subscription_from(&resource)
    }

    async fn outstanding_balance(
        &self,
        subscription_id: &str,
    ) -> Result<Option<OutstandingBalance>> {
        let resource = self
            .get(&format!("/v1/billing/subscriptions/{subscription_id}"))
            .await?;
        Ok(outstanding_from(&resource))
    }

    /// Reactivate a subscription PayPal suspended, at its owner's request.
    ///
    /// **What PayPal does, as its Subscriptions API documents it** (read
    /// 2026-12-17):
    ///
    /// * A failed payment is retried every 5 days, at most twice per billing
    ///   cycle; what still fails is "added to the outstanding balance for the
    ///   next billing cycle". Once the failures exceed the plan's
    ///   `payment_failure_threshold` ("the maximum number of payment failures
    ///   before a subscription is suspended") the subscription is SUSPENDED —
    ///   <https://developer.paypal.com/docs/subscriptions/customize/payment-failure-retry/>.
    /// * While SUSPENDED nothing is billed: no billing cycle runs, and the debt
    ///   sits in `billing_info.outstanding_balance`.
    /// * `POST /v1/billing/subscriptions/{id}/activate` (204, body `reason`,
    ///   "required to reactivate the subscription") resumes billing. It does
    ///   NOT collect the debt: `auto_bill_outstanding` only "automatically
    ///   bill[s] the outstanding amount in the NEXT billing cycle" —
    ///   <https://developer.paypal.com/docs/api/subscriptions/v1/>.
    /// * `POST /v1/billing/subscriptions/{id}/capture` with `capture_type:
    ///   OUTSTANDING_BALANCE` collects it now, and is documented for exactly
    ///   this state: "You can do this if the failure threshold is met and the
    ///   subscription is suspended". The amount "cannot be greater than the
    ///   current outstanding balance"; a zero balance is refused
    ///   (`ZERO_OUTSTANDING_BALANCE`).
    /// * A payment on a subscription is announced as `PAYMENT.SALE.COMPLETED`;
    ///   `BILLING.SUBSCRIPTION.ACTIVATED` announces the activation alone, with
    ///   no money behind it.
    ///
    /// **So the design differs from "activate and let PayPal charge":**
    /// activation alone would charge nothing now and the debt only at the next
    /// cycle — weeks away, under a page that had promised a charge now. The
    /// customer is shown the outstanding balance, confirms THAT amount, and it
    /// is captured first; only a capture PayPal does not decline is followed
    /// by the activation. A declined capture reactivates nothing. Nothing is
    /// owed: activation only, charging nothing now.
    async fn reactivate_suspended_subscription(
        &self,
        subscription_id: &str,
        expected: Option<&OutstandingBalance>,
    ) -> Result<Reactivation> {
        let path = format!("/v1/billing/subscriptions/{subscription_id}");
        let resource = self.get(&path).await?;
        if resource["status"].as_str() != Some("SUSPENDED") {
            return Err(Error::Conflict(format!(
                "PayPal subscription {subscription_id} is {}, not SUSPENDED: there is nothing to \
                 reactivate",
                resource["status"].as_str().unwrap_or("in an unknown state")
            )));
        }
        let owed = outstanding_from(&resource);
        if owed.as_ref() != expected {
            return Err(Error::Conflict(format!(
                "the outstanding balance of PayPal subscription {subscription_id} is now {}, not \
                 the {} the customer confirmed",
                describe(owed.as_ref()),
                describe(expected)
            )));
        }

        if let Some(owed) = &owed {
            let (status, body) = self
                .post_raw(
                    &format!("{path}/capture"),
                    &json!({
                        "note": "Outstanding balance, collected at the subscriber's request",
                        "capture_type": "OUTSTANDING_BALANCE",
                        "amount": {
                            "currency_code": owed.currency,
                            "value": hosted::major_units_for(owed.amount_minor, &owed.currency),
                        },
                    }),
                    Some(&capture_request_id(subscription_id, owed, &resource)),
                )
                .await?;
            let declined = matches!(body["status"].as_str(), Some("DECLINED") | Some("FAILED"));
            if status.is_server_error() {
                return Err(Error::PaymentProviderError(format!(
                    "PayPal could not collect the outstanding balance (HTTP {status}); nothing \
                     was reactivated"
                )));
            }
            if !status.is_success() || declined {
                return Err(Error::Unprocessable(format!(
                    "PayPal declined the outstanding balance of {}: {}. Nothing was \
                     reactivated.",
                    describe(Some(owed)),
                    body["message"]
                        .as_str()
                        .or_else(|| body["status"].as_str())
                        .unwrap_or("no reason given")
                )));
            }
        }

        let (status, body) = self
            .post_raw(
                &format!("{path}/activate"),
                &json!({"reason": "Reactivated by the subscriber, who confirmed the charge"}),
                None,
            )
            .await?;
        if !status.is_success() {
            return Err(Error::PaymentProviderError(format!(
                "PayPal refused to activate subscription {subscription_id} (HTTP {status}): {}.{}",
                body["message"].as_str().unwrap_or("no message"),
                if owed.is_some() {
                    " The outstanding balance WAS collected; asking again activates it without \
                     charging again."
                } else {
                    ""
                }
            )));
        }
        let after = self.get(&path).await?;
        Ok(Reactivation {
            charged: owed,
            subscription: subscription_from(&after)?,
        })
    }

    async fn verify_webhook(&self, payload: &[u8], signature: &str) -> Result<bool> {
        // **PayPal verifies for you.** There is no signing secret to compare
        // against: the transmission headers and the webhook id go back to
        // PayPal, which answers SUCCESS or FAILURE. So the headers are packed
        // into one envelope by the route — the same arrangement pawaPay needed
        // — and unpacked here.
        let webhook_id = self.config.webhook_secret.as_deref().unwrap_or_default();
        if webhook_id.is_empty() {
            return Err(Error::ValidationError(
                "PayPal cannot verify a notification without the WEBHOOK ID (stored as the \
                 webhook secret): it is what tells PayPal which subscription of its own to \
                 check the signature against"
                    .to_string(),
            ));
        }
        let headers: Value = serde_json::from_str(signature).map_err(|_| {
            Error::WebhookVerificationFailed(
                "PayPal's transmission headers did not arrive in the expected envelope".to_string(),
            )
        })?;
        let event: Value = serde_json::from_slice(payload).map_err(|e| {
            Error::WebhookVerificationFailed(format!("notification is not JSON: {e}"))
        })?;

        let request = json!({
            "auth_algo": headers["auth_algo"],
            "cert_url": headers["cert_url"],
            "transmission_id": headers["transmission_id"],
            "transmission_sig": headers["transmission_sig"],
            "transmission_time": headers["transmission_time"],
            "webhook_id": webhook_id,
            "webhook_event": event,
        });
        let answer = self
            .post("/v1/notifications/verify-webhook-signature", &request)
            .await?;
        Ok(answer["verification_status"].as_str() == Some("SUCCESS"))
    }

    async fn decode_webhook(&self, body: &[u8]) -> Result<Value> {
        serde_json::from_slice(body)
            .map_err(|e| Error::ValidationError(format!("PayPal notification is not JSON: {e}")))
    }

    async fn process_webhook(&self, payload: Value) -> Result<WebhookEvent> {
        let event_type = payload["event_type"]
            .as_str()
            .ok_or_else(|| {
                Error::ValidationError("PayPal notification names no event_type".to_string())
            })?
            .to_string();
        let resource = &payload["resource"];

        // A subscription event names the subscription in `id`; a payment event
        // names it in `billing_agreement_id`, which is the same subscription
        // under the name PayPal used before subscriptions had one.
        let subscription_id = resource["id"]
            .as_str()
            .filter(|_| event_type.starts_with("BILLING.SUBSCRIPTION."))
            .or_else(|| resource["billing_agreement_id"].as_str())
            .map(|s| s.to_string());

        Ok(WebhookEvent {
            event_id: payload["id"].as_str().unwrap_or_default().to_string(),
            event_type,
            provider: PaymentProvider::PayPal,
            subscription_id,
            customer_id: resource["subscriber"]["payer_id"]
                .as_str()
                .or_else(|| resource["payer"]["payer_id"].as_str())
                .map(|s| s.to_string()),
            timestamp: payload["create_time"]
                .as_str()
                .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or_else(Utc::now),
            data: payload,
        })
    }

    async fn get_health(&self) -> Result<HealthStatus> {
        let healthy = self.token().await.is_ok();
        Ok(HealthStatus {
            provider: PaymentProvider::PayPal,
            healthy,
            message: if healthy {
                format!("PayPal reachable at {}", self.base_url)
            } else {
                format!("PayPal did not issue a token at {}", self.base_url)
            },
            checked_at: Utc::now(),
        })
    }

    async fn sync_webhook(&self, event_id: &str) -> Result<WebhookEvent> {
        let event = self
            .get(&format!("/v1/notifications/webhooks-events/{event_id}"))
            .await?;
        self.process_webhook(event).await
    }

    async fn verify_payment(&self, subscription_id: &str) -> Result<SubscriptionData> {
        let resource = self
            .get(&format!("/v1/billing/subscriptions/{subscription_id}"))
            .await?;
        subscription_from(&resource)
    }
}

/// An amount as a sentence: `12.50 EUR`, or `nothing`.
fn describe(balance: Option<&OutstandingBalance>) -> String {
    match balance {
        Some(b) => format!(
            "{} {}",
            hosted::major_units_for(b.amount_minor, &b.currency),
            b.currency
        ),
        None => "nothing".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn provider(base_url: &str) -> PayPalProvider {
        PayPalProvider::new(ProviderConfig {
            enabled: true,
            api_key: "client-id:client-secret".to_string(),
            webhook_secret: Some("WH-1234".to_string()),
            test_mode: true,
            merchant_account: None,
            base_url: Some(base_url.to_string()),
            notification_url: None,
        })
    }

    #[test]
    fn the_credentials_are_one_pair_and_say_so_when_they_are_not() {
        let p = provider(DEFAULT_BASE_URL);
        assert_eq!(p.credentials().unwrap(), ("client-id", "client-secret"));

        let mut config = p.config.clone();
        config.api_key = "just-one-value".to_string();
        let err = PayPalProvider::new(config).credentials().unwrap_err();
        assert!(err.to_string().contains("client_id:client_secret"), "{err}");
    }

    #[test]
    fn the_host_says_which_world_a_payment_happened_in() {
        assert_eq!(
            provider("https://api-m.sandbox.paypal.com").is_test_mode(),
            Some(true)
        );
        assert_eq!(provider(DEFAULT_BASE_URL).is_test_mode(), Some(false));
    }

    #[test]
    fn a_subscription_maps_onto_the_engines_shape() {
        let resource = json!({
            "id": "I-BW452GLLEP1G",
            "plan_id": "P-5ML4271244454362WXNWU5NQ",
            "status": "ACTIVE",
            "start_time": "2026-09-18T10:00:00Z",
            "subscriber": {"payer_id": "PAYER123"},
            "billing_info": {
                "last_payment": {"time": "2026-09-18T10:00:05Z"},
                "next_billing_time": "2026-10-18T10:00:00Z"
            },
            "custom_id": "{\"i\":\"intent-1\",\"t\":\"tenant-1\"}"
        });
        let s = subscription_from(&resource).expect("map");
        assert_eq!(s.provider_subscription_id, "I-BW452GLLEP1G");
        assert_eq!(s.customer_id, "PAYER123");
        assert!(matches!(s.status, SubscriptionStatus::Active));
        assert_eq!(
            s.current_period_end.to_rfc3339(),
            "2026-10-18T10:00:00+00:00"
        );
    }

    #[test]
    fn a_subscription_nothing_will_renew_does_not_claim_a_future_period() {
        // No next billing time: cancelled or expired. Inventing one would give
        // a customer a month nobody paid for.
        let resource = json!({
            "id": "I-1", "status": "CANCELLED",
            "start_time": "2026-09-18T10:00:00Z",
            "billing_info": {}
        });
        let s = subscription_from(&resource).expect("map");
        assert_eq!(s.current_period_end, s.current_period_start);
        assert!(matches!(s.status, SubscriptionStatus::Canceled));
    }

    #[test]
    fn what_paypal_carries_back_survives_the_round_trip() {
        use sawabona_core::services::payments::{INTENT_METADATA_KEY, TENANT_METADATA_KEY};
        let mut params = CheckoutParams {
            price_id: "P-1".into(),
            success_url: "https://app.example/ok".into(),
            cancel_url: "https://app.example/ko".into(),
            metadata: Default::default(),
            checkout_page_url: None,
            one_off: false,
            seats: 1,
            amount_minor: None,
            currency: None,
        };
        params.metadata.insert(
            INTENT_METADATA_KEY.to_string(),
            "11111111-1111-1111-1111-111111111111".into(),
        );
        params.metadata.insert(
            TENANT_METADATA_KEY.to_string(),
            "22222222-2222-2222-2222-222222222222".into(),
        );

        let packed = PayPalProvider::custom_id(&params);
        assert!(
            packed.len() <= 127,
            "custom_id is capped at 127 bytes: {}",
            packed.len()
        );
        let back = unpack_custom_id(&packed);
        assert_eq!(
            back[INTENT_METADATA_KEY],
            "11111111-1111-1111-1111-111111111111"
        );
        assert_eq!(
            back[TENANT_METADATA_KEY],
            "22222222-2222-2222-2222-222222222222"
        );
    }

    #[tokio::test]
    async fn a_notification_cannot_be_verified_without_the_webhook_id() {
        let mut config = provider(DEFAULT_BASE_URL).config.clone();
        config.webhook_secret = None;
        let p = PayPalProvider::new(config);
        let err = p.verify_webhook(b"{}", "{}").await.unwrap_err();
        assert!(err.to_string().contains("WEBHOOK ID"), "{err}");
    }

    #[tokio::test]
    async fn a_subscription_cannot_be_started_without_its_owner() {
        let err = provider(DEFAULT_BASE_URL)
            .create_subscription("P-1", "cus", None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("approves it on PayPal"), "{err}");
    }

    #[tokio::test]
    async fn a_payment_event_finds_the_subscription_under_its_older_name() {
        let event = json!({
            "id": "WH-1", "event_type": "PAYMENT.SALE.COMPLETED",
            "create_time": "2026-09-18T10:00:00Z",
            "resource": {"id": "SALE-1", "billing_agreement_id": "I-BW452GLLEP1G"}
        });
        let e = provider(DEFAULT_BASE_URL)
            .process_webhook(event)
            .await
            .expect("process");
        assert_eq!(e.subscription_id.as_deref(), Some("I-BW452GLLEP1G"));
    }

    /// A provider holding a named credential pair against a mock server.
    fn provider_with(base_url: &str, pair: &str) -> PayPalProvider {
        PayPalProvider::new(ProviderConfig {
            enabled: true,
            api_key: pair.to_string(),
            webhook_secret: Some("WH-1234".to_string()),
            test_mode: true,
            merchant_account: None,
            base_url: Some(base_url.to_string()),
            notification_url: None,
        })
    }

    /// A PayPal that knows ONE pair: it issues a token to `client-id:client-secret`
    /// and refuses every other `Authorization` header, as the real one does.
    async fn paypal_that_checks_credentials() -> wiremock::MockServer {
        use wiremock::{
            matchers::{header, method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        let good = base64::engine::general_purpose::STANDARD.encode("client-id:client-secret");
        Mock::given(method("POST"))
            .and(path("/v1/oauth2/token"))
            .and(header("Authorization", format!("Basic {good}").as_str()))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"access_token": "A21", "expires_in": 32400})),
            )
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/oauth2/token"))
            .respond_with(ResponseTemplate::new(401).set_body_json(json!({
                "error": "invalid_client",
                "error_description": "Client Authentication failed"
            })))
            .mount(&server)
            .await;
        server
    }

    /// The defect: the cache was keyed on the client id alone, so a wrong
    /// secret beside a known id was proven by the known pair's token — at the
    /// setup probe and at every call after it.
    #[tokio::test]
    async fn a_wrong_secret_beside_a_cached_client_id_is_refused() {
        use wiremock::{
            matchers::{header, method, path},
            Mock, ResponseTemplate,
        };
        let server = paypal_that_checks_credentials().await;
        // A capture that only the earned token may read, and only once.
        Mock::given(method("GET"))
            .and(path("/v2/payments/captures/CAP9"))
            .and(header("Authorization", "Bearer A21"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "CAP9", "status": "COMPLETED",
                "amount": {"value": "10.00", "currency_code": "USD"},
                "create_time": "2026-10-01T10:00:00Z"
            })))
            .expect(1)
            .mount(&server)
            .await;

        // The right pair proves itself and primes the cache.
        let right = provider_with(&server.uri(), "client-id:client-secret");
        right
            .verify_credentials()
            .await
            .expect("the right pair is accepted");
        right
            .payment_receipt("CAP9")
            .await
            .expect("PayPal answered")
            .expect("the capture exists");

        // Another instance, the same id, a wrong secret: the probe is refused
        // by PayPal, and a call does not borrow the first instance's token.
        let wrong = provider_with(&server.uri(), "client-id:not-the-secret");
        let err = wrong
            .verify_credentials()
            .await
            .expect_err("a wrong secret must not be proven by a cached token");
        assert!(
            err.to_string().contains("refused these credentials"),
            "{err}"
        );
        let err = wrong
            .payment_receipt("CAP9")
            .await
            .expect_err("a wrong secret earns no token, cached or otherwise");
        assert!(
            err.to_string().contains("refused these credentials"),
            "{err}"
        );

        // The capture was read exactly once — by the pair that earned A21.
        server.verify().await;
    }

    /// The probe asks PayPal every time: a cached token from the same pair is
    /// not evidence that the pair is still accepted.
    #[tokio::test]
    async fn verifying_credentials_always_asks_paypal() {
        let server = paypal_that_checks_credentials().await;
        let p = provider_with(&server.uri(), "client-id:client-secret");
        p.verify_credentials().await.expect("accepted");
        p.verify_credentials().await.expect("accepted again");
        let exchanges = server
            .received_requests()
            .await
            .expect("recording")
            .iter()
            .filter(|r| r.url.path() == "/v1/oauth2/token")
            .count();
        assert_eq!(exchanges, 2, "each probe is its own OAuth exchange");
    }

    /// A PayPal account behind a mock server, with a token it will hand out.
    async fn paypal_mock() -> wiremock::MockServer {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/oauth2/token"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"access_token": "A21", "expires_in": 32400})),
            )
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn a_known_capture_is_a_receipt_in_minor_units() {
        use wiremock::{
            matchers::{method, path},
            Mock, ResponseTemplate,
        };
        let server = paypal_mock().await;
        Mock::given(method("GET"))
            .and(path("/v2/payments/captures/CAP1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "CAP1", "status": "COMPLETED",
                "amount": {"value": "49.99", "currency_code": "USD"},
                "create_time": "2026-10-01T10:00:00Z"
            })))
            .mount(&server)
            .await;

        let receipt = provider(&server.uri())
            .payment_receipt("CAP1")
            .await
            .expect("PayPal answered")
            .expect("the capture exists");
        assert_eq!(receipt.amount, 4999);
        assert_eq!(receipt.currency, "USD");
        assert_eq!(receipt.receipt_number.as_deref(), Some("CAP1"));
    }

    #[tokio::test]
    async fn an_outage_is_an_error_not_a_missing_payment() {
        // `None` is read by the refund path as "no amount", which it treats as
        // partial. An outage must not reach that branch.
        use wiremock::{
            matchers::{method, path},
            Mock, ResponseTemplate,
        };
        for status in [500u16, 503, 429] {
            let server = paypal_mock().await;
            Mock::given(method("GET"))
                .and(path("/v2/payments/captures/CAP1"))
                .respond_with(ResponseTemplate::new(status))
                .mount(&server)
                .await;
            let err = provider(&server.uri())
                .payment_receipt("CAP1")
                .await
                .expect_err("an unanswered question is not an answer");
            assert!(err.to_string().contains(&status.to_string()), "{err}");
        }
    }

    #[tokio::test]
    async fn an_unreachable_paypal_is_an_error() {
        // Nothing listens here once the listener is dropped.
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut config = provider("http://unused").config.clone();
        config.base_url = Some(format!("http://{addr}"));
        config.api_key = "unreachable-id:secret".to_string();
        assert!(PayPalProvider::new(config)
            .payment_receipt("CAP1")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn a_subscription_sale_is_read_when_no_capture_has_that_id() {
        // A renewal is a v1 sale, which the v2 captures endpoint answers 404.
        use wiremock::{
            matchers::{method, path},
            Mock, ResponseTemplate,
        };
        let server = paypal_mock().await;
        Mock::given(method("GET"))
            .and(path("/v2/payments/captures/SALE1"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/payments/sale/SALE1"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "SALE1", "state": "completed",
                "amount": {"total": "5000", "currency": "JPY"},
                "create_time": "2026-10-01T10:00:00Z"
            })))
            .mount(&server)
            .await;

        let receipt = provider(&server.uri())
            .payment_receipt("SALE1")
            .await
            .unwrap()
            .expect("the sale exists");
        assert_eq!(receipt.amount, 5000, "JPY has no minor unit");
        assert_eq!(receipt.currency, "JPY");
    }

    #[tokio::test]
    async fn a_payment_paypal_does_not_know_is_none() {
        use wiremock::{
            matchers::{method, path},
            Mock, ResponseTemplate,
        };
        let server = paypal_mock().await;
        for p in ["/v2/payments/captures/NOPE", "/v1/payments/sale/NOPE"] {
            Mock::given(method("GET"))
                .and(path(p))
                .respond_with(ResponseTemplate::new(404))
                .mount(&server)
                .await;
        }
        assert!(provider(&server.uri())
            .payment_receipt("NOPE")
            .await
            .unwrap()
            .is_none());
    }

    // ── A suspended subscription, brought back by its owner ─────────────────

    fn suspended(id: &str, balance: Option<(&str, &str)>) -> Value {
        let mut billing = json!({
            "failed_payments_count": 3,
            "last_failed_payment": {"time": "2026-12-01T10:00:00Z",
                                    "amount": {"value": "12.50", "currency_code": "EUR"}},
        });
        if let Some((value, currency)) = balance {
            billing["outstanding_balance"] = json!({"value": value, "currency_code": currency});
        }
        json!({
            "id": id, "plan_id": "P-1", "status": "SUSPENDED",
            "start_time": "2026-09-18T10:00:00Z",
            "subscriber": {"payer_id": "PAYER123"},
            "billing_info": billing,
        })
    }

    fn eur(minor: i64) -> OutstandingBalance {
        OutstandingBalance {
            amount_minor: minor,
            currency: "EUR".to_string(),
        }
    }

    #[test]
    fn a_suspended_subscription_is_not_a_pause() {
        let s = subscription_from(&suspended("I-1", None)).unwrap();
        assert!(matches!(s.status, SubscriptionStatus::Suspended));
    }

    #[test]
    fn the_outstanding_balance_is_read_in_minor_units() {
        assert_eq!(
            outstanding_from(&suspended("I-1", Some(("25.00", "EUR")))),
            Some(eur(2500))
        );
        assert_eq!(
            outstanding_from(&suspended("I-1", Some(("5000", "JPY")))),
            Some(OutstandingBalance {
                amount_minor: 5000,
                currency: "JPY".into()
            }),
            "JPY has no minor unit"
        );
        // Nothing owed is not a balance a page should promise to charge.
        assert_eq!(
            outstanding_from(&suspended("I-1", Some(("0.00", "EUR")))),
            None
        );
        assert_eq!(outstanding_from(&suspended("I-1", None)), None);
    }

    #[test]
    fn the_capture_key_is_the_debt_not_the_attempt() {
        let r = suspended("I-1", Some(("25.00", "EUR")));
        let a = capture_request_id("I-1", &eur(2500), &r);
        assert_eq!(a, capture_request_id("I-1", &eur(2500), &r), "a retry");
        assert!(a.len() <= 38, "PayPal-Request-Id is short: {a}");
        let mut later = r.clone();
        later["billing_info"]["last_failed_payment"]["time"] = json!("2027-01-01T10:00:00Z");
        assert_ne!(a, capture_request_id("I-1", &eur(2500), &later));
    }

    /// A subscription read: `first` for the first read, `then` afterwards.
    async fn mount_reads(server: &wiremock::MockServer, id: &str, first: Value, then: Value) {
        use wiremock::{
            matchers::{method, path},
            Mock, ResponseTemplate,
        };
        Mock::given(method("GET"))
            .and(path(format!("/v1/billing/subscriptions/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(first))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/v1/billing/subscriptions/{id}")))
            .respond_with(ResponseTemplate::new(200).set_body_json(then))
            .with_priority(2)
            .mount(server)
            .await;
    }

    fn active(id: &str) -> Value {
        json!({
            "id": id, "plan_id": "P-1", "status": "ACTIVE",
            "start_time": "2026-09-18T10:00:00Z",
            "billing_info": {"next_billing_time": "2027-01-17T10:00:00Z",
                             "outstanding_balance": {"value": "0.00", "currency_code": "EUR"}},
        })
    }

    #[tokio::test]
    async fn the_state_and_the_debt_are_read_from_paypal() {
        let server = paypal_mock().await;
        mount_reads(
            &server,
            "I-READ",
            suspended("I-READ", Some(("25.00", "EUR"))),
            suspended("I-READ", Some(("25.00", "EUR"))),
        )
        .await;
        let p = provider(&server.uri());
        let s = p.subscription_state("I-READ").await.unwrap();
        assert!(matches!(s.status, SubscriptionStatus::Suspended));
        assert_eq!(
            p.outstanding_balance("I-READ").await.unwrap(),
            Some(eur(2500))
        );
    }

    #[tokio::test]
    async fn reactivating_collects_the_confirmed_balance_then_activates() {
        use wiremock::{
            matchers::{body_partial_json, header_exists, method, path},
            Mock, ResponseTemplate,
        };
        let server = paypal_mock().await;
        mount_reads(
            &server,
            "I-RE",
            suspended("I-RE", Some(("25.00", "EUR"))),
            active("I-RE"),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/v1/billing/subscriptions/I-RE/capture"))
            .and(header_exists("PayPal-Request-Id"))
            .and(body_partial_json(json!({
                "capture_type": "OUTSTANDING_BALANCE",
                "amount": {"currency_code": "EUR", "value": "25.00"}
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "SALE-RE", "status": "COMPLETED",
                "amount_with_breakdown": {"gross_amount": {"value": "25.00", "currency_code": "EUR"}},
                "time": "2026-12-17T10:00:00Z"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/billing/subscriptions/I-RE/activate"))
            .and(body_partial_json(
                json!({"reason": "Reactivated by the subscriber, who confirmed the charge"}),
            ))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;

        let done = provider(&server.uri())
            .reactivate_suspended_subscription("I-RE", Some(&eur(2500)))
            .await
            .expect("reactivated");
        assert_eq!(done.charged, Some(eur(2500)));
        assert!(matches!(
            done.subscription.status,
            SubscriptionStatus::Active
        ));

        // The capture went first: money is never taken for a subscription
        // that then stays suspended because the activation was refused first.
        let order: Vec<String> = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|r| r.method.as_str() == "POST" && r.url.path() != "/v1/oauth2/token")
            .map(|r| r.url.path().to_string())
            .collect();
        assert_eq!(
            order,
            [
                "/v1/billing/subscriptions/I-RE/capture",
                "/v1/billing/subscriptions/I-RE/activate"
            ]
        );
        server.verify().await;
    }

    #[tokio::test]
    async fn a_balance_that_moved_since_the_customer_saw_it_charges_nothing() {
        use wiremock::{
            matchers::{method, path_regex},
            Mock, ResponseTemplate,
        };
        let server = paypal_mock().await;
        mount_reads(
            &server,
            "I-MOVED",
            suspended("I-MOVED", Some(("37.50", "EUR"))),
            suspended("I-MOVED", Some(("37.50", "EUR"))),
        )
        .await;
        Mock::given(method("POST"))
            .and(path_regex("^/v1/billing/subscriptions/.*"))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&server)
            .await;
        let err = provider(&server.uri())
            .reactivate_suspended_subscription("I-MOVED", Some(&eur(2500)))
            .await
            .expect_err("the customer agreed to 25.00, not 37.50");
        assert!(matches!(err, Error::Conflict(_)), "{err}");
        server.verify().await;
    }

    #[tokio::test]
    async fn a_subscription_that_is_not_suspended_is_left_alone() {
        use wiremock::{
            matchers::{method, path_regex},
            Mock, ResponseTemplate,
        };
        let server = paypal_mock().await;
        mount_reads(&server, "I-ACT", active("I-ACT"), active("I-ACT")).await;
        Mock::given(method("POST"))
            .and(path_regex("^/v1/billing/subscriptions/.*"))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&server)
            .await;
        let err = provider(&server.uri())
            .reactivate_suspended_subscription("I-ACT", None)
            .await
            .expect_err("an active subscription is not reactivated");
        assert!(matches!(err, Error::Conflict(_)), "{err}");
        server.verify().await;
    }

    #[tokio::test]
    async fn a_declined_balance_reactivates_nothing() {
        use wiremock::{
            matchers::{method, path},
            Mock, ResponseTemplate,
        };
        let server = paypal_mock().await;
        mount_reads(
            &server,
            "I-DECL",
            suspended("I-DECL", Some(("25.00", "EUR"))),
            suspended("I-DECL", Some(("25.00", "EUR"))),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/v1/billing/subscriptions/I-DECL/capture"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "id": "SALE-X", "status": "DECLINED", "time": "2026-12-17T10:00:00Z"
            })))
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/billing/subscriptions/I-DECL/activate"))
            .respond_with(ResponseTemplate::new(204))
            .expect(0)
            .mount(&server)
            .await;
        let err = provider(&server.uri())
            .reactivate_suspended_subscription("I-DECL", Some(&eur(2500)))
            .await
            .expect_err("declined");
        assert!(matches!(err, Error::Unprocessable(_)), "{err}");
        server.verify().await;
    }

    #[tokio::test]
    async fn nothing_owed_activates_without_a_charge() {
        use wiremock::{
            matchers::{method, path},
            Mock, ResponseTemplate,
        };
        let server = paypal_mock().await;
        mount_reads(
            &server,
            "I-ZERO",
            suspended("I-ZERO", Some(("0.00", "EUR"))),
            active("I-ZERO"),
        )
        .await;
        Mock::given(method("POST"))
            .and(path("/v1/billing/subscriptions/I-ZERO/capture"))
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/billing/subscriptions/I-ZERO/activate"))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
        let done = provider(&server.uri())
            .reactivate_suspended_subscription("I-ZERO", None)
            .await
            .expect("activated");
        assert_eq!(done.charged, None);
        server.verify().await;
    }
}
