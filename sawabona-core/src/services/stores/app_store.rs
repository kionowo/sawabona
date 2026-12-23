//! Apple's App Store.
//!
//! **What the app presents.** StoreKit 2 hands the app a *signed transaction*:
//! a JWS whose payload states the product, the original transaction id, the
//! expiry and whether the purchase was made in the sandbox. The payload is
//! readable by anyone — it is base64url, not encryption — so reading it is
//! decoding, and only the signature makes it evidence.
//!
//! **What still has to be built before a claim is believed.** Either the
//! signature is verified against Apple's certificate chain (`x5c`, rooted in
//! Apple's own CA), or the transaction is looked up through the App Store
//! Server API with a key from App Store Connect. Until one of the two is here,
//! [`AppStoreIntake::verify_purchase`] refuses: a claim is a string an app
//! sends, and an intake that trusted it would be a free-subscription endpoint.
//!
//! The decoding below is separate from that on purpose. It is deterministic,
//! it is where a silent mistake would live — a date read in seconds rather
//! than milliseconds grants a subscription that ends in 1970 — and it is
//! testable today.

use async_trait::async_trait;
use base64::Engine;
use chrono::{DateTime, TimeZone, Utc};

use crate::error::{Error, Result};

use super::{
    not_configured, NotificationKind, PurchaseClaim, Store, StoreIntake, StoreNotification,
    VerifiedPurchase,
};

/// What App Store Connect issues, and what the bundle is called.
///
/// Empty by default: an engine nobody configured for Apple refuses Apple
/// claims, which is the correct answer.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AppStoreConfig {
    pub issuer_id: Option<String>,
    pub key_id: Option<String>,
    /// The `.p8` signing key, PEM. Never logged.
    pub private_key: Option<String>,
    pub bundle_id: Option<String>,
    /// Apple's root certificate(s), base64 DER.
    ///
    /// A chain is only evidence because it ends somewhere known, so an intake
    /// with no root verifies nothing and says so. The certificate is published
    /// by Apple and carries no secret — it is configuration, not a credential,
    /// which is also why a test can hand a root of its own and exercise the
    /// identical path.
    #[serde(default)]
    pub trusted_roots: Vec<String>,
}

pub struct AppStoreIntake {
    config: AppStoreConfig,
}

impl AppStoreIntake {
    pub fn new(config: AppStoreConfig) -> Self {
        Self { config }
    }

    /// The roots this engine trusts, or the refusal that says there are none.
    fn roots(&self) -> Result<crate::services::stores::signatures::TrustedRoots> {
        if self.config.trusted_roots.is_empty() {
            return Err(not_configured(
                Store::AppStore,
                "no Apple root certificate is configured \
                 (SAWABONA_STORES__APP_STORE__TRUSTED_ROOTS, base64 DER) — a chain is only \
                 evidence because it ends somewhere known",
            ));
        }
        crate::services::stores::signatures::TrustedRoots::from_base64(&self.config.trusted_roots)
    }

    /// Refuse a transaction that is signed by Apple but belongs to another app.
    ///
    /// The chain proves Apple signed it. It does not prove Apple signed it for
    /// US — every developer's receipts carry the same root, so without this a
    /// receipt bought in somebody else's app buys a right in ours. `bundleId`
    /// is what says whose app it is.
    ///
    /// An unset `bundle_id` refuses rather than skips: "we do not know which
    /// app is ours" is not a reason to accept every app.
    fn check_bundle(&self, payload: &serde_json::Value) -> Result<()> {
        let ours = self.config.bundle_id.as_deref().ok_or_else(|| {
            not_configured(
                Store::AppStore,
                "no bundle id is configured (SAWABONA_STORES__APP_STORE__BUNDLE_ID) — a chain \
                 proves Apple signed the receipt, not that it was bought in our app",
            )
        })?;
        // A purchase carries it at the top level, a notification under `data`.
        let theirs = payload["bundleId"]
            .as_str()
            .or_else(|| payload["data"]["bundleId"].as_str())
            .ok_or_else(|| Error::ValidationError("transaction states no bundleId".into()))?;
        if theirs != ours {
            return Err(Error::ValidationError(format!(
                "transaction belongs to {theirs}, not to this app"
            )));
        }
        Ok(())
    }
}

/// Read the payload of a signed transaction, without checking its signature.
///
/// **Not verification.** The three segments of a JWS are base64url and the
/// middle one is the payload; anybody can write one. This exists so that the
/// mapping from Apple's fields to ours — which is where a silent error lives —
/// can be tested without a signing key, and so the verified path has one place
/// to call once it can check the signature.
///
/// `expiresDate` is milliseconds since the epoch, and `environment` is
/// `Sandbox` or `Production`. Both have cost somebody a production incident
/// somewhere: a date read in seconds lands in 1970, and a sandbox purchase
/// read as live unlocks the paid app for anyone with Xcode.
pub fn decode_signed_transaction(jws: &str) -> Result<VerifiedPurchase> {
    let payload = jws
        .split('.')
        .nth(1)
        .ok_or_else(|| Error::ValidationError("not a JWS: expected three segments".into()))?;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .map_err(|e| Error::ValidationError(format!("JWS payload is not base64url: {e}")))?;
    let v: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|e| Error::ValidationError(format!("JWS payload is not JSON: {e}")))?;
    transaction_fields(&v)
}

/// Apple's transaction fields, mapped once.
///
/// Called from the decoder above and from the verified path, so a transaction
/// that was checked and one that was merely read produce the same shape and
/// the mapping cannot drift between them.
pub fn transaction_fields(v: &serde_json::Value) -> Result<VerifiedPurchase> {
    let store_product_id = v["productId"]
        .as_str()
        .ok_or_else(|| Error::ValidationError("transaction states no productId".into()))?
        .to_string();
    // The ORIGINAL transaction id, not this renewal's: it is the only field
    // that stays the same for the life of a subscription, and every later
    // notification carries it.
    let subscription_ref = v["originalTransactionId"]
        .as_str()
        .ok_or_else(|| {
            Error::ValidationError("transaction states no originalTransactionId".into())
        })?
        .to_string();
    let expires_at = v["expiresDate"]
        .as_i64()
        .and_then(millis_to_datetime)
        .ok_or_else(|| {
            Error::ValidationError(
                "transaction states no usable expiresDate (milliseconds since the epoch)".into(),
            )
        })?;
    let live = match v["environment"].as_str() {
        Some("Production") => true,
        Some("Sandbox") => false,
        // Absent or unknown reads as sandbox. The two mistakes are not
        // symmetrical: a live purchase treated as sandbox is a support ticket,
        // a sandbox purchase treated as live is free access for anyone.
        _ => false,
    };

    Ok(VerifiedPurchase {
        evidence: super::evidence_from_payload(v),
        store: Store::AppStore,
        store_product_id,
        subscription_ref,
        expires_at,
        live,
    })
}

/// Read a notification payload, without checking its signature.
///
/// Apple sends `notificationType` with a `subtype`; the four that change a
/// right are mapped and everything else is a no-op rather than a state the
/// engine would have to unmake.
pub fn decode_notification_payload(payload: &serde_json::Value) -> Result<StoreNotification> {
    let kind = match payload["notificationType"].as_str() {
        Some("DID_RENEW") | Some("SUBSCRIBED") | Some("OFFER_REDEEMED") => {
            NotificationKind::Renewed
        }
        Some("DID_CHANGE_RENEWAL_STATUS") => match payload["subtype"].as_str() {
            Some("AUTO_RENEW_DISABLED") => NotificationKind::Cancelled,
            _ => NotificationKind::Noop,
        },
        Some("REFUND") | Some("REVOKE") => NotificationKind::Refunded,
        Some("EXPIRED") | Some("GRACE_PERIOD_EXPIRED") => NotificationKind::Expired,
        _ => NotificationKind::Noop,
    };
    let subscription_ref = payload["data"]["originalTransactionId"]
        .as_str()
        .or_else(|| payload["originalTransactionId"].as_str())
        .ok_or_else(|| {
            Error::ValidationError("notification names no originalTransactionId".into())
        })?
        .to_string();
    let expires_at = payload["data"]["expiresDate"]
        .as_i64()
        .and_then(millis_to_datetime);
    let live = payload["data"]["environment"].as_str() == Some("Production");
    let mut evidence = super::evidence_from_payload(payload);
    let transaction = super::evidence_from_payload(&payload["data"]);
    evidence.transaction_id = transaction.transaction_id;
    evidence.store_product_id = transaction.store_product_id;
    evidence.purchased_at = transaction.purchased_at;
    evidence.effective_at = evidence.effective_at.or(transaction.effective_at);

    Ok(StoreNotification {
        evidence,
        store: Store::AppStore,
        subscription_ref,
        kind,
        expires_at,
        live,
    })
}

fn millis_to_datetime(ms: i64) -> Option<DateTime<Utc>> {
    Utc.timestamp_millis_opt(ms).single()
}

#[async_trait]
impl StoreIntake for AppStoreIntake {
    fn store(&self) -> Store {
        Store::AppStore
    }

    async fn verify_purchase(&self, claim: &PurchaseClaim) -> Result<VerifiedPurchase> {
        let roots = self.roots()?;
        let payload = crate::services::stores::signatures::verify_jws_with_chain(
            &claim.token,
            &roots,
            Utc::now(),
        )?;
        self.check_bundle(&payload)?;
        transaction_fields(&payload)
    }

    async fn parse_notification(
        &self,
        body: &[u8],
        _authorization: Option<&str>,
    ) -> Result<StoreNotification> {
        let roots = self.roots()?;
        let envelope: serde_json::Value = serde_json::from_slice(body)
            .map_err(|e| Error::ValidationError(format!("notification is not JSON: {e}")))?;
        let signed = envelope["signedPayload"].as_str().ok_or_else(|| {
            Error::ValidationError("notification carries no signedPayload".into())
        })?;
        let payload =
            crate::services::stores::signatures::verify_jws_with_chain(signed, &roots, Utc::now())?;
        // Before the inner transaction replaces it: `data.bundleId` is on the
        // OUTER envelope, and it is what says the notification is about our app.
        self.check_bundle(&payload)?;

        // Version 2 nests the transaction in its own JWS, signed by the same
        // chain. The fields this engine needs live THERE, not beside it, and
        // reading the outer envelope alone would find an originalTransactionId
        // on some payloads and not others.
        let mut payload = payload;
        if let Some(inner) = payload["data"]["signedTransactionInfo"].as_str() {
            let transaction = crate::services::stores::signatures::verify_jws_with_chain(
                inner,
                &roots,
                Utc::now(),
            )?;
            self.check_bundle(&transaction)?;
            payload["data"] = transaction;
        }
        decode_notification_payload(&payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jws(payload: serde_json::Value) -> String {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(serde_json::to_vec(&payload).unwrap());
        format!("header.{b64}.signature")
    }

    #[test]
    fn a_transaction_maps_to_what_the_engine_needs() {
        let t = jws(serde_json::json!({
            "productId": "com.acme.premium.monthly",
            "originalTransactionId": "2000000900000001",
            "transactionId": "2000000999999999",
            "expiresDate": 1_800_000_000_000i64,
            "environment": "Production",
        }));
        let p = decode_signed_transaction(&t).expect("decode");
        assert_eq!(p.store_product_id, "com.acme.premium.monthly");
        // The ORIGINAL id, not this renewal's — the renewal's changes every
        // month and no notification would find the right again.
        assert_eq!(p.subscription_ref, "2000000900000001");
        assert_eq!(p.expires_at.timestamp(), 1_800_000_000);
        assert!(p.live);
    }

    #[test]
    fn a_sandbox_purchase_is_not_live_and_neither_is_an_unstated_one() {
        for env in [Some("Sandbox"), None] {
            let mut payload = serde_json::json!({
                "productId": "p", "originalTransactionId": "1",
                "expiresDate": 1_800_000_000_000i64,
            });
            if let Some(e) = env {
                payload["environment"] = serde_json::json!(e);
            }
            let p = decode_signed_transaction(&jws(payload)).expect("decode");
            assert!(!p.live, "environment {env:?} read as live");
        }
    }

    #[test]
    fn a_date_in_seconds_is_refused_rather_than_read_as_1970() {
        // 1 800 000 000 SECONDS is a plausible-looking number that lands in
        // 1970 when read as milliseconds. It is not refused by arithmetic —
        // it is simply far in the past, which the caller sees as an expired
        // right rather than a year of free access.
        let p = decode_signed_transaction(&jws(serde_json::json!({
            "productId": "p", "originalTransactionId": "1",
            "expiresDate": 1_800_000_000i64, "environment": "Production",
        })))
        .expect("decode");
        assert!(
            p.expires_at < Utc::now(),
            "seconds read as milliseconds must not land in the future"
        );
    }

    #[test]
    fn the_four_notifications_that_change_a_right_are_told_apart() {
        let cases = [
            (
                serde_json::json!({"notificationType": "DID_RENEW"}),
                NotificationKind::Renewed,
            ),
            (
                serde_json::json!({"notificationType": "DID_CHANGE_RENEWAL_STATUS", "subtype": "AUTO_RENEW_DISABLED"}),
                NotificationKind::Cancelled,
            ),
            (
                serde_json::json!({"notificationType": "REFUND"}),
                NotificationKind::Refunded,
            ),
            (
                serde_json::json!({"notificationType": "EXPIRED"}),
                NotificationKind::Expired,
            ),
            // News about the customer's relationship with Apple, not about
            // what they may use.
            (
                serde_json::json!({"notificationType": "PRICE_INCREASE"}),
                NotificationKind::Noop,
            ),
        ];
        for (mut payload, expected) in cases {
            payload["data"] = serde_json::json!({"originalTransactionId": "2000000900000001"});
            let n = decode_notification_payload(&payload).expect("decode");
            assert_eq!(n.kind, expected, "{payload}");
            assert_eq!(n.subscription_ref, "2000000900000001");
        }
    }

    #[tokio::test]
    async fn a_configured_intake_verifies_a_real_chain_and_returns_the_purchase() {
        // The whole Apple path, offline: a transaction signed by a chain, a
        // root this engine trusts, and the fields the engine needs. The
        // production difference is one root certificate.
        let intake = AppStoreIntake::new(AppStoreConfig {
            trusted_roots: vec![include_str!("testdata/test_root.der.b64")
                .trim()
                .to_string()],
            bundle_id: Some("com.acme.app".into()),
            ..AppStoreConfig::default()
        });
        let purchase = intake
            .verify_purchase(&PurchaseClaim {
                tenant: "player-1".into(),
                token: include_str!("testdata/signed_transaction.jws")
                    .trim()
                    .to_string(),
                store_product_id: None,
                signature: None,
            })
            .await
            .expect("verify");
        assert_eq!(purchase.store_product_id, "com.acme.premium.monthly");
        assert_eq!(purchase.subscription_ref, "2000000900000001");
        assert!(purchase.live);
    }

    #[tokio::test]
    async fn a_transaction_signed_by_somebody_else_is_refused_by_the_intake() {
        let intake = AppStoreIntake::new(AppStoreConfig {
            trusted_roots: vec![include_str!("testdata/other_root.der.b64")
                .trim()
                .to_string()],
            ..AppStoreConfig::default()
        });
        assert!(intake
            .verify_purchase(&PurchaseClaim {
                tenant: "player-1".into(),
                token: include_str!("testdata/signed_transaction.jws")
                    .trim()
                    .to_string(),
                store_product_id: None,
                signature: None,
            })
            .await
            .is_err());
    }

    #[tokio::test]
    async fn an_unconfigured_intake_refuses_and_says_what_is_missing() {
        let intake = AppStoreIntake::new(AppStoreConfig::default());
        let err = intake
            .verify_purchase(&PurchaseClaim {
                tenant: "player-1".into(),
                token: "anything".into(),
                store_product_id: None,
                signature: None,
            })
            .await
            .expect_err("an unconfigured store must refuse");
        let msg = err.to_string();
        assert!(msg.contains("root certificate"), "{msg}");
    }

    /// A receipt bought in ANOTHER developer's app carries the same Apple root.
    ///
    /// Without the bundle check the chain verifies, the fields map, and the
    /// engine grants a right somebody bought somewhere else — for free, as far
    /// as we are concerned.
    #[tokio::test]
    async fn a_receipt_from_another_app_is_refused_even_though_its_chain_is_good() {
        let intake = AppStoreIntake::new(AppStoreConfig {
            trusted_roots: vec![include_str!("testdata/test_root.der.b64")
                .trim()
                .to_string()],
            bundle_id: Some("com.acme.somethingelse".into()),
            ..AppStoreConfig::default()
        });
        let err = intake
            .verify_purchase(&PurchaseClaim {
                tenant: "player-1".into(),
                token: include_str!("testdata/signed_transaction.jws")
                    .trim()
                    .to_string(),
                store_product_id: None,
                signature: None,
            })
            .await
            .expect_err("another app's receipt must be refused");
        let msg = err.to_string();
        assert!(msg.contains("belongs to com.acme.app"), "{msg}");
    }

    /// Not knowing which app is ours refuses, rather than accepting every app.
    #[tokio::test]
    async fn an_intake_with_roots_but_no_bundle_id_refuses_and_names_the_setting() {
        let intake = AppStoreIntake::new(AppStoreConfig {
            trusted_roots: vec![include_str!("testdata/test_root.der.b64")
                .trim()
                .to_string()],
            ..AppStoreConfig::default()
        });
        let err = intake
            .verify_purchase(&PurchaseClaim {
                tenant: "player-1".into(),
                token: include_str!("testdata/signed_transaction.jws")
                    .trim()
                    .to_string(),
                store_product_id: None,
                signature: None,
            })
            .await
            .expect_err("an intake that does not know its own app must refuse");
        let msg = err.to_string();
        assert!(msg.contains("BUNDLE_ID"), "{msg}");
    }
}
