//! Huawei AppGallery.
//!
//! **Why it is here at all.** No hosted subscription vendor covers AppGallery —
//! RevenueCat says it is not planned — so an app of ours on HarmonyOS has no
//! third party to lean on. Whoever ships there writes this intake, and writing
//! it once for every product is the reason the engine is the place to put it.
//!
//! **What the app presents.** Huawei's IAP returns `purchaseData` (a JSON
//! string) with a `dataSignature`. The signature is checked against the
//! application's public key from AppGallery Connect, and the purchase is then
//! confirmed through the IAP server API with an OAuth token minted from the
//! client id and secret. Until that check exists here, a claim is refused.
//!
//! The decoding is separate and testable, as with the other two: Huawei states
//! times in milliseconds and its subscription identity is `subscriptionId`,
//! which is what a later notification carries.

use async_trait::async_trait;
use chrono::{DateTime, TimeZone, Utc};

use crate::error::{Error, Result};

use super::{
    not_configured, NotificationKind, PurchaseClaim, Store, StoreIntake, StoreNotification,
    VerifiedPurchase,
};

/// What AppGallery Connect issues.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct AppGalleryConfig {
    pub client_id: Option<String>,
    /// Never logged.
    pub client_secret: Option<String>,
    /// The application's public key, for the purchase signature.
    pub public_key: Option<String>,
}

impl AppGalleryConfig {
    fn missing(&self) -> Option<&'static str> {
        match (
            self.client_id.as_deref(),
            self.client_secret.as_deref(),
            self.public_key.as_deref(),
        ) {
            (Some(_), Some(_), Some(_)) => None,
            _ => Some(
                "set SAWABONA_STORES__APP_GALLERY__{CLIENT_ID,CLIENT_SECRET,PUBLIC_KEY} from \
                 AppGallery Connect",
            ),
        }
    }
}

pub struct AppGalleryIntake {
    config: AppGalleryConfig,
}

impl AppGalleryIntake {
    pub fn new(config: AppGalleryConfig) -> Self {
        Self { config }
    }
}

/// Read Huawei's `purchaseData`, without checking its signature.
///
/// `expirationDate` is milliseconds. `subscriptionId` is the identity that
/// survives renewals — `orderId` does not, and using it would leave every
/// renewal looking like a new subscription.
pub fn decode_purchase_data(purchase_data: &str) -> Result<VerifiedPurchase> {
    let v: serde_json::Value = serde_json::from_str(purchase_data)
        .map_err(|e| Error::ValidationError(format!("purchaseData is not JSON: {e}")))?;

    let store_product_id = v["productId"]
        .as_str()
        .ok_or_else(|| Error::ValidationError("purchaseData states no productId".into()))?
        .to_string();
    let subscription_ref = v["subscriptionId"]
        .as_str()
        .ok_or_else(|| Error::ValidationError("purchaseData states no subscriptionId".into()))?
        .to_string();
    let expires_at = v["expirationDate"]
        .as_i64()
        .and_then(|ms| Utc.timestamp_millis_opt(ms).single())
        .ok_or_else(|| {
            Error::ValidationError(
                "purchaseData states no usable expirationDate (milliseconds)".into(),
            )
        })?;
    // Huawei marks a sandbox purchase with `purchaseType` 0. Absent means a
    // real purchase; present and 0 means a tester's.
    let live = v["purchaseType"].as_i64() != Some(0);

    Ok(VerifiedPurchase {
        evidence: super::evidence_from_payload(&v),
        store: Store::AppGallery,
        store_product_id,
        subscription_ref,
        expires_at,
        live,
    })
}

/// Read a server notification's body, without checking its signature.
pub fn decode_notification(body: &serde_json::Value) -> Result<StoreNotification> {
    // Huawei's notificationType: 1 initial buy, 2 cancel, 3 renew,
    // 4 renewal-failed, 5 renewal-recovered, 6 refunded, 9 expired.
    let kind = match body["notificationType"].as_i64() {
        Some(1) | Some(3) | Some(5) => NotificationKind::Renewed,
        Some(2) => NotificationKind::Cancelled,
        Some(6) => NotificationKind::Refunded,
        Some(9) => NotificationKind::Expired,
        _ => NotificationKind::Noop,
    };
    let subscription_ref = body["subscriptionId"]
        .as_str()
        .ok_or_else(|| Error::ValidationError("notification names no subscriptionId".into()))?
        .to_string();
    let expires_at: Option<DateTime<Utc>> = body["expirationDate"]
        .as_i64()
        .and_then(|ms| Utc.timestamp_millis_opt(ms).single());
    let live = body["purchaseType"].as_i64() != Some(0);

    Ok(StoreNotification {
        evidence: super::evidence_from_payload(body),
        store: Store::AppGallery,
        subscription_ref,
        kind,
        expires_at,
        live,
    })
}

#[async_trait]
impl StoreIntake for AppGalleryIntake {
    fn store(&self) -> Store {
        Store::AppGallery
    }

    /// **Refused, and the signature check is still run first.**
    ///
    /// A valid `dataSignature` proves Huawei signed that `purchaseData` at some
    /// moment. It proves nothing about now: not that the purchase was paid for,
    /// not that it has not been refunded, not that it has not been cancelled —
    /// and the same bytes verify for ever, so one purchase is one permanent
    /// entitlement to anybody who has a copy of it.
    ///
    /// The module has always said so. The state a claim is in has to come from
    /// the IAP server API, with an OAuth token minted from the client id and
    /// secret, and that call is not in this build. The code granted a right on
    /// the signature alone anyway.
    ///
    /// The other half is why this cannot be made safe by adding only the
    /// lookup: `parse_notification` is also unimplemented, so a refund or a
    /// cancellation arriving later has no way to reach the right it should end.
    /// A grant that can never be revoked is worse than a refusal, so AppGallery
    /// purchase claims are refused until both exist — which is exactly what the
    /// Play Store intake beside it does for the same reason.
    ///
    /// The signature is still checked before the refusal: a malformed or
    /// wrongly-signed claim should be told what is wrong with it, and the
    /// distinction is what will make the lookup testable when it lands.
    async fn verify_purchase(&self, claim: &PurchaseClaim) -> Result<VerifiedPurchase> {
        if let Some(needs) = self.config.missing() {
            return Err(not_configured(Store::AppGallery, needs));
        }
        let public_key = self
            .config
            .public_key
            .as_deref()
            .expect("checked by missing()");
        let signature = claim.signature.as_deref().ok_or_else(|| {
            crate::error::Error::ValidationError(
                "AppGallery sends purchaseData and dataSignature apart: send the signature in \
                 `signature` — without it there is nothing to verify"
                    .into(),
            )
        })?;

        // The bytes AS SENT. Re-serialising the JSON first — even to pretty-print
        // it — produces a signature that will never verify again, and the
        // failure reads as a wrong key rather than a reordered field.
        crate::services::stores::signatures::verify_rsa_sha256(
            claim.token.as_bytes(),
            signature,
            public_key,
        )?;
        // Decoded, so a claim that is signed but unreadable is still reported as
        // unreadable rather than as unimplemented.
        let _ = decode_purchase_data(&claim.token)?;

        Err(not_configured(
            Store::AppGallery,
            "the IAP server-side purchase lookup is not in this build yet — a signature says \
             the purchase was made, never that it is still paid for, so it is refused rather \
             than trusted. Huawei's lifecycle notifications are not verified here either, so \
             a refund would have no way to take the right back",
        ))
    }

    async fn parse_notification(
        &self,
        _body: &[u8],
        _authorization: Option<&str>,
    ) -> Result<StoreNotification> {
        Err(not_configured(
            Store::AppGallery,
            "the signature check on Huawei's notification is not in this build yet",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purchase_data_maps_to_what_the_engine_needs() {
        let data = serde_json::json!({
            "productId": "premium.monthly",
            "subscriptionId": "sub-abc",
            "orderId": "order-this-renewal-only",
            "expirationDate": 1_800_000_000_000i64,
        })
        .to_string();
        let p = decode_purchase_data(&data).expect("decode");
        assert_eq!(p.store_product_id, "premium.monthly");
        // Not the order id: that changes at every renewal, and a right found
        // by it would be a new right every month.
        assert_eq!(p.subscription_ref, "sub-abc");
        assert_eq!(p.expires_at.timestamp(), 1_800_000_000);
        assert!(p.live);
    }

    #[test]
    fn a_testers_purchase_is_not_live() {
        let data = serde_json::json!({
            "productId": "p", "subscriptionId": "s",
            "expirationDate": 1_800_000_000_000i64, "purchaseType": 0,
        })
        .to_string();
        assert!(!decode_purchase_data(&data).expect("decode").live);
    }

    #[test]
    fn the_notifications_that_change_a_right_are_told_apart() {
        for (t, expected) in [
            (1, NotificationKind::Renewed),
            (3, NotificationKind::Renewed),
            (2, NotificationKind::Cancelled),
            (6, NotificationKind::Refunded),
            (9, NotificationKind::Expired),
            (4, NotificationKind::Noop),
        ] {
            let body = serde_json::json!({"notificationType": t, "subscriptionId": "s"});
            assert_eq!(
                decode_notification(&body).expect("decode").kind,
                expected,
                "type {t}"
            );
        }
    }

    /// The signature check still runs and still passes — and the claim is
    /// STILL refused.
    ///
    /// This used to assert that a correctly signed claim produced a
    /// `VerifiedPurchase`, which is the behaviour the module's own
    /// documentation said did not exist. A `dataSignature` proves Huawei signed
    /// those bytes once. It proves nothing about now: not paid, not unrefunded,
    /// not uncancelled — and the same bytes verify for ever, so one purchase
    /// was a permanent entitlement to anyone holding a copy of it. With the
    /// lifecycle notifications unimplemented as well, nothing could take the
    /// right back afterwards.
    ///
    /// The refusal naming the lookup, rather than the signature, is what says
    /// the verification passed on its way there.
    #[tokio::test]
    async fn a_correctly_signed_claim_passes_the_signature_and_is_still_refused() {
        let intake = AppGalleryIntake::new(AppGalleryConfig {
            client_id: Some("id".into()),
            client_secret: Some("secret".into()),
            public_key: Some(
                include_str!("testdata/huawei_public_key.b64")
                    .trim()
                    .to_string(),
            ),
        });
        let err = intake
            .verify_purchase(&PurchaseClaim {
                tenant: "player-1".into(),
                token: include_str!("testdata/huawei_purchase.json")
                    .trim()
                    .to_string(),
                store_product_id: None,
                signature: Some(
                    include_str!("testdata/huawei_signature.b64")
                        .trim()
                        .to_string(),
                ),
            })
            .await
            .expect_err("a signature is not a purchase state, so this must not grant");
        let message = err.to_string();
        assert!(
            message.contains("server-side purchase lookup"),
            "the refusal must name what is missing, not something else: {message}"
        );
        // The decoding still happens, so the day the lookup lands it has
        // something to ask about.
        let decoded = decode_purchase_data(include_str!("testdata/huawei_purchase.json").trim())
            .expect("decode");
        assert_eq!(decoded.subscription_ref, "sub-huawei-0001");
    }

    #[tokio::test]
    async fn a_purchase_without_its_signature_is_refused_rather_than_read() {
        let intake = AppGalleryIntake::new(AppGalleryConfig {
            client_id: Some("id".into()),
            client_secret: Some("secret".into()),
            public_key: Some(
                include_str!("testdata/huawei_public_key.b64")
                    .trim()
                    .to_string(),
            ),
        });
        let err = intake
            .verify_purchase(&PurchaseClaim {
                tenant: "player-1".into(),
                token: include_str!("testdata/huawei_purchase.json")
                    .trim()
                    .to_string(),
                store_product_id: None,
                signature: None,
            })
            .await
            .expect_err("no signature, no purchase");
        assert!(err.to_string().contains("dataSignature"), "{err}");
    }

    #[tokio::test]
    async fn an_unconfigured_intake_refuses_and_names_appgallery_connect() {
        let intake = AppGalleryIntake::new(AppGalleryConfig::default());
        let err = intake
            .verify_purchase(&PurchaseClaim {
                tenant: "player-1".into(),
                token: "{}".into(),
                store_product_id: None,
                signature: None,
            })
            .await
            .expect_err("an unconfigured store must refuse");
        assert!(err.to_string().contains("AppGallery Connect"), "{err}");
    }

    /// And the refusal is not a way of hiding a bad claim: a malformed or
    /// wrongly-signed one is still reported as what it is.
    #[tokio::test]
    async fn a_bad_signature_is_still_reported_as_a_bad_signature() {
        let intake = AppGalleryIntake::new(AppGalleryConfig {
            client_id: Some("cid".into()),
            client_secret: Some("secret".into()),
            public_key: Some("not-a-key".into()),
        });
        let err = intake
            .verify_purchase(&PurchaseClaim {
                tenant: "player-1".into(),
                token: include_str!("testdata/huawei_purchase.json")
                    .trim()
                    .to_string(),
                signature: Some("not-base64!!".into()),
                store_product_id: None,
            })
            .await
            .expect_err("a bad signature must be refused");
        assert!(
            !err.to_string().contains("not in this build yet"),
            "a bad signature was reported as an unimplemented lookup: {err}"
        );
    }
}
