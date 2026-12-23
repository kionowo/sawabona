//! App-store intake — the second door into a usage right.
//!
//! The six payment providers answer one shape: the engine opens a checkout,
//! the customer pays, a webhook says so, and the engine delivers. **A store
//! inverts every step of that.** Apple, Google and Huawei will not let anyone
//! else take the money for digital content consumed in an app, so the purchase
//! is made by the APP, on the platform, and the server's job is to verify a
//! claim it did not initiate and to record what it bought.
//!
//! That is why this is not a seventh `PaymentProvider`. The trait next door is
//! built around creating a session, opening a portal, reading a price by id —
//! none of which exists here. What a store needs is two verbs:
//!
//! * **verify a purchase** the app presents, and say what it is for;
//! * **authenticate a notification** the store sends when that purchase
//!   renews, lapses, is cancelled or is refunded.
//!
//! What they have in common with the payment path is the other end: both grant
//! a [`crate::models::UsageRight`] through the same repository, and **neither
//! can mint a licence**. A store purchase has no key to deliver and no machine
//! to bind one to.
//!
//! **Every adapter fails closed until it is configured.** A verification that
//! cannot reach its store must refuse, never assume: a purchase claim is a
//! string an app sends, and an intake that accepted it on trust would be a
//! free-subscription endpoint. The refusal names what is missing.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

pub mod app_gallery;
pub mod app_store;
pub mod apply;
mod lifecycle;
pub mod play_store;
pub mod signatures;

/// Identity and time authenticated by the store adapter, never supplied by the client.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StoreEvidence {
    pub event_id: Option<String>,
    pub transaction_id: Option<String>,
    pub store_product_id: Option<String>,
    pub effective_at: Option<DateTime<Utc>>,
    pub purchased_at: Option<DateTime<Utc>>,
    pub current_state_verified: bool,
}

pub fn evidence_from_payload(value: &serde_json::Value) -> StoreEvidence {
    let time = |name: &str| {
        value[name]
            .as_i64()
            .and_then(DateTime::from_timestamp_millis)
    };
    StoreEvidence {
        event_id: Some(
            value["notificationUUID"]
                .as_str()
                .or(value["eventId"].as_str())
                .map(str::to_string)
                .unwrap_or_else(|| crate::crypto::sha256_hex(value.to_string().as_bytes())),
        ),
        transaction_id: value["transactionId"]
            .as_str()
            .or(value["orderId"].as_str())
            .map(str::to_string),
        store_product_id: value["productId"].as_str().map(str::to_string),
        effective_at: time("signedDate")
            .or(time("eventTimeMillis"))
            .or(time("purchaseDate")),
        purchased_at: time("purchaseDate").or(time("purchaseTimeMillis")),
        current_state_verified: false,
    }
}

pub use app_gallery::AppGalleryIntake;
pub use app_store::AppStoreIntake;
pub use apply::{
    apply_notification, apply_purchase, apply_purchase_for, reconcile_verified_purchase, Applied,
};
pub use play_store::PlayStoreIntake;
pub use signatures::{verify_jws_with_chain, verify_rsa_sha256, TrustedRoots};

/// The three stores an app of ours can be sold in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Store {
    /// Apple's App Store, on iOS, iPadOS and macOS.
    AppStore,
    /// Google Play, on Android.
    PlayStore,
    /// Huawei AppGallery, on HarmonyOS and Huawei's Android devices — the one
    /// no hosted subscription vendor covers, which is why it is here.
    AppGallery,
}

impl Store {
    pub fn as_str(&self) -> &'static str {
        match self {
            Store::AppStore => "app-store",
            Store::PlayStore => "play-store",
            Store::AppGallery => "app-gallery",
        }
    }

    pub fn parse(s: &str) -> Option<Store> {
        match s {
            "app-store" | "apple" | "ios" => Some(Store::AppStore),
            "play-store" | "google" | "android" => Some(Store::PlayStore),
            "app-gallery" | "huawei" | "harmony" => Some(Store::AppGallery),
            _ => None,
        }
    }
}

impl std::fmt::Display for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What an app presents to claim it bought something.
///
/// One field per store, because the three do not agree on what a purchase is
/// called: Apple signs a transaction, Google issues a purchase token, Huawei
/// returns a purchase-data blob with its signature.
#[derive(Debug, Clone, Deserialize)]
pub struct PurchaseClaim {
    /// The account making the claim — ours, not the store's. The app is signed
    /// in; this is who the right will belong to.
    pub tenant: String,
    /// The store's own token, receipt or signed transaction, verbatim.
    pub token: String,
    /// The product identifier as the store knows it, when the store does not
    /// carry it inside the token.
    pub store_product_id: Option<String>,
    /// The signature over `token`, for a store that sends the two apart.
    ///
    /// Huawei does: `purchaseData` is a JSON string and `dataSignature` is
    /// beside it. Apple and Google carry the signature inside the token, and
    /// leave this empty.
    #[serde(default)]
    pub signature: Option<String>,
}

/// What a store said about a purchase, once verified.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedPurchase {
    pub evidence: StoreEvidence,
    pub store: Store,
    /// The identifier we mapped to a plan: `com.acme.premium.monthly`.
    pub store_product_id: String,
    /// The store's STABLE identity for this subscription, which every later
    /// notification carries: Apple's original transaction id, Google's
    /// purchase token, Huawei's subscription id. Not the id of one renewal.
    pub subscription_ref: String,
    /// When the paid period ends, as the store states it.
    pub expires_at: DateTime<Utc>,
    /// Whether the store says the purchase is live money. A sandbox purchase
    /// grants a right in the `test` environment and cannot unlock a live app —
    /// the same rule the payment path already follows.
    pub live: bool,
}

/// What a store's server notification says happened.
#[derive(Debug, Clone, PartialEq)]
pub struct StoreNotification {
    pub evidence: StoreEvidence,
    pub store: Store,
    pub subscription_ref: String,
    pub kind: NotificationKind,
    /// The new period end, when the notification states one.
    pub expires_at: Option<DateTime<Utc>>,
    pub live: bool,
}

/// The four outcomes that change what an account may do.
///
/// A store emits many more — a price-increase consent, a renewal preference
/// changed, a subscription entering a billing-retry grace period. Those are
/// news about the customer's relationship with the store and change nothing
/// about the right, so they map to `Noop` rather than being invented into a
/// state the engine would then have to unmake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationKind {
    /// Paid again: the period moves.
    Renewed,
    /// Cancelled: the customer keeps what they paid for until the period ends.
    Cancelled,
    /// Refunded or charged back: the sale did not happen.
    Refunded,
    /// The period ended and nothing renewed it.
    Expired,
    /// Nothing that changes the right.
    Noop,
}

/// One store's intake.
#[async_trait]
pub trait StoreIntake: Send + Sync {
    fn store(&self) -> Store;

    /// Verify a claim an app presented, and say what it bought.
    ///
    /// Fails closed: an adapter that cannot reach its store, or that has no
    /// credentials, returns an error naming what is missing. It must never
    /// return a purchase it did not verify.
    async fn verify_purchase(&self, claim: &PurchaseClaim) -> Result<VerifiedPurchase>;

    /// Authenticate and read a notification the store sent.
    ///
    /// Same posture: a signature that cannot be checked is a notification that
    /// did not arrive.
    ///
    /// `authorization` is the request's own header, because not every store
    /// puts its proof in the body — Google signs the DELIVERY with an OIDC
    /// token carried there, while Apple and Huawei sign the payload itself.
    async fn parse_notification(
        &self,
        body: &[u8],
        authorization: Option<&str>,
    ) -> Result<StoreNotification>;
}

/// The refusal an adapter returns until its credentials and its verification
/// call are in place.
///
/// Written once so the three read identically, and so the sentence says what
/// to do rather than that something went wrong.
pub(crate) fn not_configured(store: Store, needs: &str) -> Error {
    Error::ProviderNotConfigured(format!(
        "{} purchases cannot be verified here: {needs}. A purchase claim is a \
         string an app sends, so an unverified one is refused rather than \
         trusted.",
        store.as_str()
    ))
}
