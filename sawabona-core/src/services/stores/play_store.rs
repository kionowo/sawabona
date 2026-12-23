//! Google Play.
//!
//! **What the app presents.** A *purchase token*: an opaque string that says
//! nothing by itself. Everything about the purchase — the product, the expiry,
//! whether it is still paid — comes from `purchases.subscriptionsv2.get` on
//! the Play Developer API, called with a service account. So unlike Apple,
//! there is nothing here to decode: the token is not evidence, the API's
//! answer is.
//!
//! **What the store sends.** Real-time developer notifications arrive through
//! Pub/Sub: a push whose `message.data` is base64 JSON. Decoding that envelope
//! is deterministic and testable; authenticating the push — the OIDC token
//! Google signs it with — is not in this build, so notifications are refused
//! rather than believed. A forged one could cancel a paying customer's right
//! or extend a lapsed subscription.

use async_trait::async_trait;
use base64::Engine;
use chrono::{DateTime, TimeZone, Utc};

use crate::error::{Error, Result};

use super::{
    not_configured, NotificationKind, PurchaseClaim, Store, StoreIntake, StoreNotification,
    VerifiedPurchase,
};

/// The service account that may read purchases, and the package it may read.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct PlayStoreConfig {
    /// The service-account JSON, verbatim. Never logged.
    pub service_account_json: Option<String>,
    pub package_name: Option<String>,
    /// The audience Google stamps on the push token — the URL this engine
    /// receives notifications at, as configured on the Pub/Sub subscription.
    ///
    /// Checking it is what stops one engine replaying another's
    /// notifications: a token addressed elsewhere is genuinely Google's and
    /// still not ours.
    #[serde(default)]
    pub push_audience: Option<String>,
    /// The service account configured on the authenticated Pub/Sub push.
    pub push_service_account: Option<String>,
    /// Google's published key set, verbatim.
    ///
    /// A parameter rather than a fetch so a notification does not depend on
    /// Google being reachable at the moment somebody's subscription renews,
    /// and so an air-gapped deployment can hold its own copy. The keys rotate;
    /// a stale copy refuses with the key id it could not find, which is what
    /// tells an operator to refresh it.
    #[serde(default)]
    pub jwks_json: Option<String>,
}

impl PlayStoreConfig {
    fn missing(&self) -> Option<&'static str> {
        match (
            self.service_account_json.as_deref(),
            self.package_name.as_deref(),
        ) {
            (Some(_), Some(_)) => None,
            _ => Some(
                "set SAWABONA_STORES__PLAY_STORE__{SERVICE_ACCOUNT_JSON,PACKAGE_NAME} — the \
                 service account needs the Play Developer API enabled and the app granted to it",
            ),
        }
    }
}

pub struct PlayStoreIntake {
    config: PlayStoreConfig,
}

impl PlayStoreIntake {
    pub fn new(config: PlayStoreConfig) -> Self {
        Self { config }
    }
}

/// Read a real-time developer notification out of its Pub/Sub envelope.
///
/// **Not authentication.** The push carries an OIDC token that says it is
/// Google; this only reads what is inside once that has been established.
///
/// Google's notification does not state an expiry — it says what happened and
/// names the token, and the new period is read back from the API. So the
/// expiry here is `None` by design rather than by omission.
pub fn decode_rtdn(body: &[u8]) -> Result<StoreNotification> {
    let envelope: serde_json::Value = serde_json::from_slice(body)
        .map_err(|e| Error::ValidationError(format!("notification is not JSON: {e}")))?;
    let data = envelope["message"]["data"]
        .as_str()
        .ok_or_else(|| Error::ValidationError("notification carries no message.data".into()))?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|e| Error::ValidationError(format!("message.data is not base64: {e}")))?;
    let v: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| Error::ValidationError(format!("message.data is not JSON: {e}")))?;

    let sub = &v["subscriptionNotification"];
    let subscription_ref = sub["purchaseToken"]
        .as_str()
        .ok_or_else(|| Error::ValidationError("notification names no purchaseToken".into()))?
        .to_string();

    // https://developer.android.com/google/play/billing/rtdn-reference
    let kind = match sub["notificationType"].as_i64() {
        Some(2) | Some(4) | Some(7) => NotificationKind::Renewed, // renewed, purchased, restarted
        Some(3) => NotificationKind::Cancelled,                   // canceled
        Some(12) => NotificationKind::Refunded,                   // revoked
        Some(13) => NotificationKind::Expired,                    // expired
        _ => NotificationKind::Noop,
    };

    Ok(StoreNotification {
        evidence: super::evidence_from_payload(&v),
        store: Store::PlayStore,
        subscription_ref,
        kind,
        // Google states the period on the API, not in the notification.
        expires_at: None,
        live: !v["testNotification"].is_object(),
    })
}

/// Read the API's answer for a subscription into what the engine needs.
///
/// Kept beside the decoder for the same reason as Apple's: the mapping is
/// where a silent mistake lives — `expiryTime` is RFC 3339 here and
/// milliseconds there — and it can be tested without credentials.
pub fn map_subscription_response(
    purchase_token: &str,
    v: &serde_json::Value,
) -> Result<VerifiedPurchase> {
    let line = v["lineItems"]
        .as_array()
        .and_then(|a| a.first())
        .ok_or_else(|| Error::ValidationError("subscription states no lineItems".into()))?;
    let store_product_id = line["productId"]
        .as_str()
        .ok_or_else(|| Error::ValidationError("line item states no productId".into()))?
        .to_string();
    let expires_at: DateTime<Utc> = line["expiryTime"]
        .as_str()
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|d| d.with_timezone(&Utc))
        .or_else(|| {
            v["expiryTimeMillis"]
                .as_str()
                .and_then(|s| s.parse::<i64>().ok())
                .and_then(|ms| Utc.timestamp_millis_opt(ms).single())
        })
        .ok_or_else(|| Error::ValidationError("subscription states no usable expiry".into()))?;

    Ok(VerifiedPurchase {
        evidence: super::evidence_from_payload(v),
        store: Store::PlayStore,
        store_product_id,
        subscription_ref: purchase_token.to_string(),
        expires_at,
        // A licence tester's purchase is not money. Same asymmetry as Apple's
        // sandbox: read as live it is free access for anyone on the list.
        live: v["testPurchase"].is_null(),
    })
}

#[async_trait]
impl StoreIntake for PlayStoreIntake {
    fn store(&self) -> Store {
        Store::PlayStore
    }

    async fn verify_purchase(&self, _claim: &PurchaseClaim) -> Result<VerifiedPurchase> {
        if let Some(needs) = self.config.missing() {
            return Err(not_configured(Store::PlayStore, needs));
        }
        Err(not_configured(
            Store::PlayStore,
            "the purchases.subscriptionsv2.get call is not in this build yet — a purchase token \
             says nothing by itself, so it is refused rather than trusted",
        ))
    }

    async fn parse_notification(
        &self,
        body: &[u8],
        authorization: Option<&str>,
    ) -> Result<StoreNotification> {
        // What authenticates a Play notification is the token on the PUSH, not
        // anything in the body: Google signs the delivery, and the purchase is
        // read back from its API. So both halves are required before a word of
        // the body is believed.
        let (Some(audience), Some(jwks), Some(identity)) = (
            self.config.push_audience.as_deref(),
            self.config.jwks_json.as_deref(),
            self.config
                .push_service_account
                .as_deref()
                .filter(|s| !s.trim().is_empty()),
        ) else {
            return Err(not_configured(
                Store::PlayStore,
                "set SAWABONA_STORES__PLAY_STORE__{PUSH_AUDIENCE,JWKS_JSON,PUSH_SERVICE_ACCOUNT} — notifications require a configured audience, key set and verified sender identity",
            ));
        };

        // Pub/Sub carries the token as a bearer on the push's own
        // Authorization header — not in the body, which is exactly why it can
        // prove anything about the body.
        let token = authorization
            .and_then(|h| {
                h.strip_prefix("Bearer ")
                    .or_else(|| h.strip_prefix("bearer "))
            })
            .ok_or_else(|| {
                Error::ValidationError(
                    "the push carried no OIDC token — Google signs the delivery, and without \
                     it nothing in the body is evidence"
                        .into(),
                )
            })?;
        let keys: serde_json::Value = serde_json::from_str(jwks)
            .map_err(|e| Error::ValidationError(format!("the key set is not JSON: {e}")))?;
        let claims =
            crate::services::stores::signatures::verify_google_push_token(token, &keys, audience)?;
        crate::services::stores::signatures::require_google_push_identity(&claims, identity)?;

        decode_rtdn(body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push(inner: serde_json::Value) -> Vec<u8> {
        let data =
            base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&inner).unwrap());
        serde_json::to_vec(&serde_json::json!({"message": {"data": data}})).unwrap()
    }

    #[test]
    fn the_envelope_is_opened_and_the_token_found() {
        let body = push(serde_json::json!({
            "version": "1.0",
            "packageName": "com.acme.app",
            "subscriptionNotification": {
                "version": "1.0", "notificationType": 2, "purchaseToken": "tok-123",
                "subscriptionId": "premium.monthly"
            }
        }));
        let n = decode_rtdn(&body).expect("decode");
        assert_eq!(n.subscription_ref, "tok-123");
        assert_eq!(n.kind, NotificationKind::Renewed);
        // Google says what happened, not when the new period ends: that is read
        // back from the API, so an absent expiry here is the contract, not a gap.
        assert!(n.expires_at.is_none());
    }

    #[test]
    fn the_notification_types_that_change_a_right_are_told_apart() {
        for (t, expected) in [
            (2, NotificationKind::Renewed),
            (4, NotificationKind::Renewed),
            (3, NotificationKind::Cancelled),
            (12, NotificationKind::Refunded),
            (13, NotificationKind::Expired),
            (11, NotificationKind::Noop), // deferred
        ] {
            let body = push(serde_json::json!({
                "subscriptionNotification": {"notificationType": t, "purchaseToken": "tok"}
            }));
            assert_eq!(
                decode_rtdn(&body).expect("decode").kind,
                expected,
                "type {t}"
            );
        }
    }

    #[test]
    fn a_test_notification_is_not_live() {
        let body = push(serde_json::json!({
            "testNotification": {"version": "1.0"},
            "subscriptionNotification": {"notificationType": 2, "purchaseToken": "tok"}
        }));
        assert!(!decode_rtdn(&body).expect("decode").live);
    }

    #[test]
    fn the_api_answer_maps_to_the_product_and_the_expiry() {
        let v = serde_json::json!({
            "lineItems": [{
                "productId": "premium.monthly",
                "expiryTime": "2026-10-22T13:02:45Z"
            }]
        });
        let p = map_subscription_response("tok-123", &v).expect("map");
        assert_eq!(p.store_product_id, "premium.monthly");
        assert_eq!(p.subscription_ref, "tok-123");
        assert_eq!(p.expires_at.to_rfc3339(), "2026-10-22T13:02:45+00:00");
        assert!(p.live);
    }

    #[test]
    fn a_licence_testers_purchase_is_not_money() {
        let v = serde_json::json!({
            "testPurchase": {},
            "lineItems": [{"productId": "p", "expiryTime": "2026-10-22T13:02:45Z"}]
        });
        assert!(!map_subscription_response("tok", &v).expect("map").live);
    }
}
