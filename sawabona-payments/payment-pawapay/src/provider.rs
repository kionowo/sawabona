//! pawaPay provider.
//!
//! What it sells and what it refuses, in one place:
//!
//! * **sells** a hosted payment page in any currency it collects, as a period
//!   paid once up front;
//! * **refuses** subscriptions, plan changes and a billing portal, because it
//!   has none of them — a wallet cannot be charged again without its owner
//!   approving on their phone.
//!
//! Refusing is the point. Half-selling a subscription would take a customer's
//! money and leave them holding nothing that renews.

use async_trait::async_trait;
use sawabona_core::error::{Error, Result};
use sawabona_core::services::payments::{
    hosted, CheckoutParams, CheckoutSession, HealthStatus, Market, PaymentProvider,
    PaymentProviderTrait, PaymentReceipt, ProviderCapabilities, ProviderConfig, SubscriptionData,
    WebhookEvent,
};
use serde_json::json;
use std::collections::HashMap;
use std::sync::{OnceLock, RwLock};
use tracing::debug;

use crate::signature::{self, CallbackRequest};

/// Production. The sandbox is a DIFFERENT HOST with a different token, which is
/// what makes `is_test_mode` answerable here at all: a sandbox token is refused
/// in production and vice versa, so the address and the credential cannot
/// disagree about which world a payment happened in.
const DEFAULT_BASE_URL: &str = "https://api.pawapay.io";

/// pawaPay payment provider
pub struct PawaPayProvider {
    config: ProviderConfig,
    client: reqwest::Client,
    base_url: String,
}

/// pawaPay's published signing keys, by `{base_url}|{keyid}`.
///
/// Process-wide because a provider instance is built per request: a cache on
/// the struct would be discarded before it was read twice. Keys change rarely
/// and are public, so holding them costs nothing and saves an HTTP round trip
/// on the path where a customer is waiting.
fn key_cache() -> &'static RwLock<HashMap<String, String>> {
    static CACHE: OnceLock<RwLock<HashMap<String, String>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

impl PawaPayProvider {
    /// Create a new pawaPay provider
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

    /// pawaPay's public key for `keyid`, from its API or from the cache.
    async fn public_key(&self, keyid: &str) -> Result<String> {
        let cache_key = format!("{}|{}", self.base_url, keyid);
        if let Some(pem) = key_cache()
            .read()
            .ok()
            .and_then(|c| c.get(&cache_key).cloned())
        {
            return Ok(pem);
        }

        let resp = self
            .client
            .get(format!("{}/v2/public-key/http", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("pawaPay", e))?;

        let status = resp.status();
        let payload: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {e}")))?;
        if !status.is_success() {
            return Err(hosted::refuse(
                "pawaPay",
                status,
                &payload,
                &[&["failureReason", "failureMessage"], &["message"]],
            ));
        }

        let pem = payload
            .as_array()
            .into_iter()
            .flatten()
            .find(|k| k["id"].as_str() == Some(keyid))
            .and_then(|k| k["key"].as_str())
            .ok_or_else(|| {
                // Not a verification failure: pawaPay signed with a key it does
                // not publish, or the account cannot read them. Saying which is
                // what stops an operator hunting a forged callback that is not
                // one.
                Error::InternalError(format!(
                    "pawaPay signed with key {keyid}, which its API does not publish for this account"
                ))
            })?
            .to_string();

        if let Ok(mut cache) = key_cache().write() {
            cache.insert(cache_key, pem.clone());
        }
        Ok(pem)
    }

    /// The event name the engine matches on, from the status pawaPay states.
    ///
    /// pawaPay names no event type on a callback — it sends the object and its
    /// status — so the name is synthesised here, on both sides of the same
    /// vocabulary. `SUBMITTED` deliberately becomes an event nothing acts on:
    /// the customer has been asked to approve on their phone and has not yet,
    /// which is neither a sale nor a failure.
    fn event_type(object: &serde_json::Value) -> String {
        let kind = if object.get("refundId").is_some() {
            "refund"
        } else if object.get("payoutId").is_some() {
            "payout"
        } else {
            "deposit"
        };
        let status = object["status"]
            .as_str()
            .unwrap_or("unknown")
            .to_lowercase();
        format!("{kind}.{status}")
    }

    /// The identifier this callback is about.
    fn object_id(object: &serde_json::Value) -> String {
        for key in ["refundId", "payoutId", "depositId"] {
            if let Some(id) = object[key].as_str() {
                return id.to_string();
            }
        }
        String::new()
    }

    /// Read a deposit back from pawaPay — the authenticated fact behind a
    /// callback, and the fallback when no callback ever arrives.
    async fn fetch_deposit(&self, deposit_id: &str) -> Result<serde_json::Value> {
        let resp = self
            .client
            .get(format!("{}/v2/deposits/{}", self.base_url, deposit_id))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("pawaPay", e))?;

        let status = resp.status();
        let payload: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {e}")))?;
        if !status.is_success() {
            return Err(hosted::refuse(
                "pawaPay",
                status,
                &payload,
                &[&["failureReason", "failureMessage"], &["message"]],
            ));
        }
        // A found deposit arrives as `{"status":"FOUND","data":{…}}`.
        Ok(payload.get("data").cloned().unwrap_or(payload))
    }

    /// Metadata in pawaPay's shape: a LIST of single-key objects, not a map.
    fn metadata_list(params: &CheckoutParams) -> serde_json::Value {
        let stamped = hosted::stamped_metadata(params);
        let mut items = Vec::new();
        if let Some(map) = stamped.as_object() {
            for (key, value) in map {
                // Ten is pawaPay's limit, and a rejected payment is worse than
                // a dropped debugging field.
                if items.len() >= 10 {
                    break;
                }
                items.push(json!({ key: value }));
            }
        }
        json!(items)
    }
}

#[async_trait]
impl PaymentProviderTrait for PawaPayProvider {
    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            hosted_checkout: true,
            one_off_checkout: true,
            // No portal: there is no stored payment method to manage and no
            // subscription to show. A button promising one would open nothing.
            billing_portal: false,
            // A deposit states when it happened, never what period it covers.
            // The length of what was bought comes from the price mapping.
            states_period_end: false,
            mobile_money: true,
            // The whole reason `amount_minor` and `currency` exist on
            // `CheckoutParams`: there is no price object to point at, so the
            // figure has nowhere else to live.
            owns_prices: false,
            // pawaPay sends the customer nothing. Ours is the only receipt.
            emails_receipt: false,
            // Nothing to paste: an example would invent an identifier shape
            // that does not exist.
            price_id_example: "",
            changes_plan_in_place: false,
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

    fn is_test_mode(&self) -> Option<bool> {
        // The address answers, and it cannot disagree with the credential: a
        // sandbox token is refused in production, and a production token in the
        // sandbox.
        Some(self.is_sandbox())
    }

    /// pawaPay's callback URLs and its signed-callback switch are set in its
    /// dashboard, with no API to set or read them. The sandbox has its own.
    fn webhook_setup_url(&self) -> Option<&'static str> {
        Some(if self.is_sandbox() {
            "https://dashboard.sandbox.pawapay.io"
        } else {
            "https://dashboard.pawapay.io"
        })
    }

    fn can_verify_credentials(&self) -> bool {
        true
    }

    async fn verify_credentials(&self) -> Result<()> {
        let resp = self
            .client
            .get(format!("{}/v2/active-conf", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("pawaPay", e))?;
        if resp.status().is_success() {
            return Ok(());
        }
        Err(Error::ValidationError(format!(
            "pawaPay refused these credentials at {} (HTTP {}). A sandbox token \
             is refused in production and a production token in the sandbox — \
             check which host this configuration points at.",
            self.base_url,
            resp.status()
        )))
    }

    async fn create_subscription(
        &self,
        _plan_id: &str,
        _customer_id: &str,
        _metadata: Option<serde_json::Value>,
    ) -> Result<SubscriptionData> {
        Err(Error::ValidationError(
            "pawaPay has no subscriptions. A mobile-money wallet cannot be \
             charged again without its owner approving on their phone, so there \
             is nothing to renew — map this price as a prepaid period (one-off \
             with a duration) and the customer buys again when it expires."
                .to_string(),
        ))
    }

    async fn create_checkout_session(&self, params: &CheckoutParams) -> Result<CheckoutSession> {
        if !params.one_off {
            return Err(Error::ValidationError(
                "pawaPay sells prepaid periods, not subscriptions. Map this \
                 price as one-off with a duration, or sell it through a \
                 provider that can charge a stored payment method again."
                    .to_string(),
            ));
        }

        let total_minor = hosted::total_minor(params)?;
        let currency = params
            .currency
            .as_deref()
            .map(str::trim)
            .filter(|c| !c.is_empty())
            .ok_or_else(|| {
                // No default. Guessing a currency here would charge somebody in
                // the wrong money, and there is no price object to correct it
                // against.
                Error::ValidationError(
                    "pawaPay is told an amount AND a currency, and this price \
                     mapping carries no currency."
                        .to_string(),
                )
            })?
            .to_uppercase();

        // Ours, and the only identifier this payment will ever have: pawaPay
        // echoes it on the callback, on a status read and in its dashboard.
        let deposit_id = uuid::Uuid::new_v4().to_string();

        let mut body = json!({
            "depositId": deposit_id,
            "returnUrl": params.success_url,
            "amountDetails": {
                "amount": hosted::major_units_for(total_minor, &currency),
                "currency": currency,
            },
            "metadata": Self::metadata_list(params),
        });

        // What the customer reads on the payment page and in the approval
        // prompt on their phone. It names the product, not our reference.
        if let Some(name) = params.metadata.get("product_name") {
            body["reason"] = json!(name);
        }
        // **Required as soon as an amount is fixed.** pawaPay refuses a payment
        // page carrying `amountDetails` with neither a country nor a phone
        // number: "When 'amountDetails' is provided, 'country' or
        // 'phoneNumber' is required". Its reference calls the field optional,
        // and it is — for a page that lets the customer name the amount, which
        // is not how a plan is sold.
        //
        // The buyer's own answer first; failing that, the one the operator
        // configured. It cannot be derived: four countries pay in XOF, so a
        // currency does not name one.
        let country = params
            .metadata
            .get("country")
            .cloned()
            .or_else(|| {
                sawabona_core::secret_env::var("SAWABONA_PAYMENT__PAWAPAY__DEFAULT_COUNTRY").ok()
            })
            .map(|c| c.trim().to_uppercase())
            .filter(|c| !c.is_empty())
            .ok_or_else(|| {
                Error::ValidationError(
                    "pawaPay needs the buyer's country once the amount is fixed, \
                     and none was supplied. Pass `country` (ISO-3166 alpha-3) in \
                     the checkout metadata, or set \
                     SAWABONA_PAYMENT__PAWAPAY__DEFAULT_COUNTRY."
                        .to_string(),
                )
            })?;
        body["country"] = json!(country);
        // The page is in English unless told otherwise, and most of the
        // countries this reaches are francophone.
        if let Some(language) = params.metadata.get("language") {
            body["language"] = json!(language.to_uppercase());
        }

        let resp = self
            .client
            .post(format!("{}/v2/paymentpage", self.base_url))
            .bearer_auth(&self.config.api_key)
            .json(&body)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("pawaPay", e))?;

        let status = resp.status();
        let payload: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| Error::InternalError(format!("Failed to parse response: {e}")))?;

        // pawaPay answers 200 with `status: REJECTED` as well as refusing
        // outright, so the body is checked even on success.
        if !status.is_success() || payload["status"].as_str() == Some("REJECTED") {
            return Err(hosted::refuse(
                "pawaPay",
                status,
                &payload,
                &[
                    &["failureReason", "failureMessage"],
                    &["failureReason", "failureCode"],
                    &["message"],
                ],
            ));
        }

        let url = hosted::hosted_url(&payload, &["redirectUrl"], "pawaPay")?;
        Ok(CheckoutSession {
            id: deposit_id,
            url,
        })
    }

    async fn payment_receipt(&self, payment_ref: &str) -> Result<Option<PaymentReceipt>> {
        // A deposit pawaPay does not know is `None`. Anything else that failed
        // is an error: the refund path reads `None` as "no amount", which it
        // treats as partial, so an outage used to keep a fully refunded licence
        // valid and acknowledge the event for good.
        let resp = self
            .client
            .get(format!("{}/v2/deposits/{}", self.base_url, payment_ref))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("pawaPay", e))?;
        let status = resp.status();
        let payload: serde_json::Value = resp.json().await.unwrap_or(serde_json::Value::Null);
        if !status.is_success() {
            if hosted::payment_is_absent(status) {
                return Ok(None);
            }
            return Err(hosted::payment_unreadable("pawaPay", payment_ref, status));
        }
        // pawaPay answers an unknown deposit with 200 and `"NOT_FOUND"`.
        if payload["status"].as_str() == Some("NOT_FOUND") {
            return Ok(None);
        }
        let deposit = payload.get("data").cloned().unwrap_or(payload);
        let currency = deposit["currency"].as_str().unwrap_or_default().to_string();
        let amount = deposit["amount"]
            .as_str()
            .and_then(|a| hosted::minor_units_for(a, &currency))
            .unwrap_or_default();
        Ok(Some(PaymentReceipt {
            // pawaPay hosts no receipt document and issues no number of its
            // own. The provider transaction id is what a customer can quote to
            // their operator, which is the useful reference here.
            receipt_url: None,
            receipt_number: deposit["providerTransactionId"]
                .as_str()
                .map(str::to_string),
            amount,
            currency,
            paid_at: deposit["created"]
                .as_str()
                .and_then(|c| chrono::DateTime::parse_from_rfc3339(c).ok())
                .map(|d| d.timestamp()),
            method: deposit["payer"]["accountDetails"]["provider"]
                .as_str()
                .map(str::to_string),
        }))
    }

    async fn cancel_subscription(&self, _subscription_id: &str) -> Result<SubscriptionData> {
        Err(Error::ValidationError(
            "pawaPay has no subscriptions to cancel. What it sells expires on \
             its own."
                .to_string(),
        ))
    }

    async fn update_subscription(
        &self,
        _subscription_id: &str,
        _updates: Option<serde_json::Value>,
    ) -> Result<SubscriptionData> {
        Err(Error::ValidationError(
            "pawaPay has no subscriptions to update.".to_string(),
        ))
    }

    async fn verify_webhook(&self, payload: &[u8], signature: &str) -> Result<bool> {
        let request = CallbackRequest::parse(signature)?;
        if request.signature.is_empty() || request.signature_input.is_empty() {
            // Signed callbacks are a switch in pawaPay's dashboard. Unsigned is
            // refused rather than trusted: anyone who learns the address could
            // otherwise announce a payment and be issued a licence.
            return Err(Error::ValidationError(
                "pawaPay callback carries no signature. Signed callbacks are \
                 switched on in the pawaPay dashboard, and an unsigned one \
                 cannot be told from a forgery."
                    .to_string(),
            ));
        }
        let input = signature::parse_signature_input(&request.signature_input)?;
        let key = self.public_key(&input.keyid).await?;
        signature::verify(&request, payload, &key)
    }

    async fn decode_webhook(&self, body: &[u8]) -> Result<serde_json::Value> {
        let object: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| Error::ValidationError(format!("pawaPay callback is not JSON: {e}")))?;
        // Shaped like the other providers' payloads so the engine's extractors
        // have somewhere to look: an id and an event type at the top, the
        // resource under `data`.
        Ok(json!({
            "id": Self::object_id(&object),
            "event_type": Self::event_type(&object),
            "data": object,
        }))
    }

    async fn process_webhook(&self, payload: serde_json::Value) -> Result<WebhookEvent> {
        debug!("Processing pawaPay callback");
        let data = payload
            .get("data")
            .cloned()
            .unwrap_or_else(|| payload.clone());

        Ok(WebhookEvent {
            event_id: payload["id"].as_str().unwrap_or("").to_string(),
            event_type: payload["event_type"].as_str().unwrap_or("").to_string(),
            provider: PaymentProvider::PawaPay,
            // Nothing recurring exists here, so there is no subscription to
            // name. The payer is a phone number, which is personal data and is
            // deliberately not carried as a customer id.
            subscription_id: None,
            customer_id: None,
            timestamp: chrono::Utc::now(),
            data,
        })
    }

    /// Where pawaPay can take money for this account, read from the provider.
    ///
    /// `/v2/active-conf` is the call `verify_credentials` and `get_health`
    /// already make, and both read only its status code. The body they throw
    /// away is the only authoritative statement of which countries, operators
    /// and currencies this account can charge — the thing a page needs in order
    /// to offer mobile money without a hand-typed country list going stale.
    ///
    /// **The provider's own documentation contradicts itself here**, so this
    /// reads what it needs and nothing more. `operationTypes` is an object
    /// keyed by operation in the schema and an ARRAY of such objects in the
    /// sample, so both are accepted; the transaction limits are named
    /// `minAmount`/`maxAmount` in one and `minTransactionLimit`/
    /// `maxTransactionLimit` in the other, and are not read at all, because a
    /// page does not need them and guessing which spelling arrives would be
    /// inventing an answer.
    ///
    /// A field this cannot find is absent, never defaulted to something
    /// convenient: a market with no operator parsed is dropped rather than
    /// offered as a place to pay with nothing to pay through.
    async fn supported_markets(&self) -> Result<Vec<Market>> {
        let resp = self
            .client
            .get(format!("{}/v2/active-conf", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("pawaPay", e))?;
        if !resp.status().is_success() {
            return Err(Error::ValidationError(format!(
                "pawaPay would not state its configuration (HTTP {}). Its \
                 markets are unknown rather than empty, so nothing is offered.",
                resp.status()
            )));
        }
        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| sawabona_core::services::payments::http::request_error("pawaPay", e))?;

        let mut markets = Vec::new();
        for c in body["countries"].as_array().unwrap_or(&Vec::new()) {
            let Some(country) = c["country"].as_str() else {
                continue;
            };
            // `displayName` is a map of translations in the sample. English
            // where there is one, otherwise the first that exists, otherwise
            // the code — a page showing "BEN" is poor; a page showing nothing
            // is broken.
            let display_name = c["displayName"]["en"]
                .as_str()
                .or_else(|| {
                    c["displayName"]
                        .as_object()
                        .and_then(|m| m.values().find_map(|v| v.as_str()))
                })
                .or_else(|| c["displayName"].as_str())
                .unwrap_or(country)
                .to_string();

            let mut currencies: Vec<String> = Vec::new();
            let mut operators: Vec<String> = Vec::new();
            let mut accepting = false;
            let mut saw_status = false;

            for prov in c["providers"].as_array().unwrap_or(&Vec::new()) {
                if let Some(name) = prov["displayName"].as_str().or(prov["provider"].as_str()) {
                    if !operators.iter().any(|o| o == name) {
                        operators.push(name.to_string());
                    }
                }
                for cur in prov["currencies"].as_array().unwrap_or(&Vec::new()) {
                    if let Some(code) = cur["currency"].as_str() {
                        if !currencies.iter().any(|x| x == code) {
                            currencies.push(code.to_string());
                        }
                    }
                    // Either shape: an object keyed by operation, or an array
                    // of such objects.
                    let entries = match cur["operationTypes"].as_array() {
                        Some(list) => list.iter().collect::<Vec<_>>(),
                        None => vec![&cur["operationTypes"]],
                    };
                    for e in entries {
                        if let Some(status) = e["DEPOSIT"]["status"].as_str() {
                            saw_status = true;
                            if status.eq_ignore_ascii_case("OPERATIONAL") {
                                accepting = true;
                            }
                        }
                    }
                }
            }

            if operators.is_empty() || currencies.is_empty() {
                continue;
            }
            markets.push(Market {
                country: country.to_string(),
                display_name,
                prefix: c["prefix"].as_str().map(|s| s.to_string()),
                currencies,
                operators,
                // Said nothing about status: taken as open. Absent is not
                // "broken", and refusing a market the provider never called
                // down would turn silence into a closed door.
                accepting_payments: if saw_status { accepting } else { true },
            });
        }
        Ok(markets)
    }

    async fn get_health(&self) -> Result<HealthStatus> {
        let outcome = self
            .client
            .get(format!("{}/v2/active-conf", self.base_url))
            .bearer_auth(&self.config.api_key)
            .send()
            .await;

        let (healthy, message) = match outcome {
            Ok(resp) if resp.status().is_success() => (true, "pawaPay reachable".to_string()),
            Ok(resp) => (false, format!("pawaPay returned HTTP {}", resp.status())),
            Err(e) => (false, format!("pawaPay unreachable: {e}")),
        };

        Ok(HealthStatus {
            provider: PaymentProvider::PawaPay,
            healthy,
            message,
            checked_at: chrono::Utc::now(),
        })
    }

    async fn sync_webhook(&self, event_id: &str) -> Result<WebhookEvent> {
        // The callback that never arrived. `event_id` is the deposit id,
        // because that is what this provider's events are named after.
        let deposit = self.fetch_deposit(event_id).await?;
        let event = json!({
            "id": Self::object_id(&deposit),
            "event_type": Self::event_type(&deposit),
            "data": deposit,
        });
        self.process_webhook(event).await
    }

    async fn verify_payment(&self, _subscription_id: &str) -> Result<SubscriptionData> {
        Err(Error::ValidationError(
            "pawaPay has no subscriptions to verify. A payment's state is read \
             from the deposit it created."
                .to_string(),
        ))
    }
}

#[cfg(test)]
mod setup_url_tests {
    use super::*;

    fn provider(base_url: &str) -> PawaPayProvider {
        PawaPayProvider::new(ProviderConfig {
            api_key: "token".to_string(),
            base_url: Some(base_url.to_string()),
            ..Default::default()
        })
    }

    #[test]
    fn the_dashboard_where_callbacks_are_set_matches_the_host() {
        assert_eq!(
            provider("https://api.sandbox.pawapay.io").webhook_setup_url(),
            Some("https://dashboard.sandbox.pawapay.io")
        );
        assert_eq!(
            provider("https://api.pawapay.io").webhook_setup_url(),
            Some("https://dashboard.pawapay.io")
        );
    }
}

#[cfg(test)]
mod receipt_tests {
    use super::*;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    async fn answer(status: u16, body: serde_json::Value) -> Result<Option<PaymentReceipt>> {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v2/deposits/dep-1"))
            .respond_with(ResponseTemplate::new(status).set_body_json(body))
            .mount(&server)
            .await;
        PawaPayProvider::new(ProviderConfig {
            api_key: "token".to_string(),
            base_url: Some(server.uri()),
            ..Default::default()
        })
        .payment_receipt("dep-1")
        .await
    }

    #[tokio::test]
    async fn a_found_deposit_is_a_receipt_in_its_own_exponent() {
        let r = answer(
            200,
            serde_json::json!({"status": "FOUND", "data": {
                "depositId": "dep-1", "status": "COMPLETED",
                "amount": "5000", "currency": "XOF"
            }}),
        )
        .await
        .unwrap()
        .expect("found");
        assert_eq!(r.amount, 5000);
        assert_eq!(r.currency, "XOF");
    }

    #[tokio::test]
    async fn an_unknown_deposit_is_none_and_an_outage_is_an_error() {
        assert!(matches!(
            answer(200, serde_json::json!({"status": "NOT_FOUND"})).await,
            Ok(None)
        ));
        assert!(matches!(answer(404, serde_json::json!({})).await, Ok(None)));
        for status in [500u16, 503, 429] {
            assert!(
                answer(status, serde_json::json!({})).await.is_err(),
                "HTTP {status} must be an error"
            );
        }
    }
}
