//! The store doors: an app presenting a purchase, and a store telling us what
//! became of it.
//!
//! Neither door can mint a licence — both end at the usage-right repository —
//! and neither believes anything it cannot verify. An unconfigured store
//! refuses with a sentence naming what is missing, because a purchase claim is
//! a string an app sends and an intake that trusted it would be a
//! free-subscription endpoint.

use actix_web::{web, HttpMessage, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use utoipa::ToSchema;
use uuid::Uuid;

use sawabona_core::db::repositories::{PlanRepository, ProductRepository, StoreRepository};
use sawabona_core::services::stores::{
    apply_notification, apply_purchase_for, AppGalleryIntake, AppStoreIntake, Applied,
    PlayStoreIntake, PurchaseClaim, Store, StoreIntake,
};

use crate::error::ApiError;
use crate::middleware::auth::require_operator;
use crate::middleware::tenant::RequestTenantScope;
use crate::state::AppState;

/// A store that cannot verify is unavailable, not broken.
///
/// `ProviderNotConfigured` maps to 500 everywhere else, and 500 says "this
/// engine has a bug". Nothing is wrong here: nobody has given this engine the
/// credentials for that store, and the caller should retry once somebody has.
fn store_error(e: sawabona_core::error::Error) -> ApiError {
    match e {
        sawabona_core::error::Error::ProviderNotConfigured(msg) => {
            ApiError::ServiceUnavailable(msg)
        }
        other => ApiError::from(other),
    }
}

/// The intake for a store, built from this engine's configuration.
fn intake_for(state: &AppState, store: Store) -> Box<dyn StoreIntake> {
    let stores = &state.config().stores;
    match store {
        Store::AppStore => Box::new(AppStoreIntake::new(stores.app_store.clone())),
        Store::PlayStore => Box::new(PlayStoreIntake::new(stores.play_store.clone())),
        Store::AppGallery => Box::new(AppGalleryIntake::new(stores.app_gallery.clone())),
    }
}

fn store_from_path(raw: &str) -> Result<Store, ApiError> {
    Store::parse(raw).ok_or_else(|| {
        ApiError::BadRequest(format!(
            "unknown store '{raw}' — this engine knows app-store, play-store and app-gallery"
        ))
    })
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct StorePurchaseRequest {
    /// `app-store`, `play-store` or `app-gallery`.
    pub store: String,
    /// The account the right belongs to. The app is signed in; this is who it
    /// is signed in as.
    pub tenant: String,
    /// The store's own token, receipt or signed transaction, verbatim.
    pub token: String,
    /// The store product, when the store does not carry it inside the token.
    #[serde(default)]
    pub store_product_id: Option<String>,
    /// The signature over `token`, for a store that sends the two apart —
    /// Huawei's `dataSignature`.
    #[serde(default)]
    pub signature: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct StorePurchaseResponse {
    pub usage_right_id: Uuid,
    pub store: String,
    pub environment: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

/// An app says it bought something; the engine verifies it and grants the right.
#[utoipa::path(
    post,
    path = "/api/v1/store-purchases",
    tag = "usage-rights",
    request_body = StorePurchaseRequest,
    responses(
        (status = 200, description = "The right the purchase bought", body = StorePurchaseResponse),
        (status = 403, description = "A tenant-bound key claimed for another account"),
        (status = 404, description = "The store product maps to no plan"),
        (status = 503, description = "This store is not configured, so nothing can be verified"),
    ),
)]
pub async fn record_store_purchase(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    req: web::Json<StorePurchaseRequest>,
) -> Result<HttpResponse, ApiError> {
    let store = store_from_path(&req.store)?;

    // A tenant-bound key claims for itself and nobody else. Without this, one
    // app's key could grant rights on another account.
    if let Some(scope) = http_req
        .extensions()
        .get::<RequestTenantScope>()
        .and_then(|s| s.0.clone())
    {
        if scope != req.tenant {
            return Err(ApiError::Forbidden(
                "This key may only record a purchase for its own account".to_string(),
            ));
        }
    }

    let claim = PurchaseClaim {
        tenant: req.tenant.clone(),
        token: req.token.clone(),
        store_product_id: req.store_product_id.clone(),
        signature: req.signature.clone(),
    };
    let verified = intake_for(&state, store)
        .verify_purchase(&claim)
        .await
        .map_err(store_error)?;

    // What the key may do, checked against what the receipt IS — after the
    // store has vouched for it and before anything is written. Every other
    // route holds a key to its environment and its products; this one took a
    // genuine receipt for any product, in any environment, from any key.
    //
    // The environment is the store's word: a sandbox receipt is a test
    // purchase, whatever the key's environment says, and a test key granting
    // a live right is the mismatch refused here.
    crate::middleware::auth::enforce_license_environment(
        &http_req,
        if verified.live { "live" } else { "test" },
    )?;
    // The product scope is enforced where the product is resolved — inside
    // the transaction, on the same resolution it then writes, so a mapping
    // repointed between a check out here and the write cannot slip past it.
    let allowed = crate::middleware::product_scope::scoped_product_ids(&http_req, &state).await?;

    let right_id = apply_purchase_for(state.db(), &req.tenant, &verified, allowed.as_deref())
        .await
        .map_err(ApiError::from)?;

    info!(
        "Usage right {} granted from a {} purchase ({} until {})",
        right_id, store, verified.store_product_id, verified.expires_at
    );
    Ok(HttpResponse::Ok().json(StorePurchaseResponse {
        usage_right_id: right_id,
        store: store.as_str().to_string(),
        environment: if verified.live { "live" } else { "test" }.to_string(),
        expires_at: verified.expires_at,
    }))
}

/// A store's server notification: renewed, cancelled, refunded, expired.
#[utoipa::path(
    post,
    path = "/api/v1/store-notifications/{store}",
    tag = "usage-rights",
    params(("store" = String, Path, description = "app-store | play-store | app-gallery")),
    request_body(
        content = String,
        content_type = "application/json",
        description = "The store's notification, byte for byte as the store sent it: its signature covers these bytes",
    ),
    responses(
        (status = 200, description = "Read and applied"),
        (status = 503, description = "This store is not configured, so nothing can be authenticated"),
    ),
)]
pub async fn handle_store_notification(
    http_req: HttpRequest,
    path: web::Path<String>,
    state: web::Data<AppState>,
    body: web::Bytes,
) -> Result<HttpResponse, ApiError> {
    let store = store_from_path(&path.into_inner())?;

    // Google signs the DELIVERY, with a token on this header; Apple and Huawei
    // sign the body. The adapter takes both and uses whichever its store
    // actually proves anything with.
    let authorization = http_req
        .headers()
        .get("Authorization")
        .and_then(|v| v.to_str().ok());

    let note = intake_for(&state, store)
        .parse_notification(&body, authorization)
        .await
        .map_err(store_error)?;

    let outcome = apply_notification(state.db(), &note)
        .await
        .map_err(ApiError::from)?;

    match &outcome {
        Applied::Changed(id, kind) => info!("{store} notification: usage right {id} — {kind:?}"),
        Applied::NoRight => info!(
            "{store} notification for {}: no usage right is linked to it",
            note.subscription_ref
        ),
        Applied::Nothing => {}
        // Said out loud rather than reported as a renewal that moved nothing.
        Applied::RenewalWithoutPeriod(id) => warn!(
            "{store} renewed {} but states no new period — usage right {} keeps its current \
             expiry until the store's API is read",
            note.subscription_ref, id
        ),
    }

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "received": true,
        "store": store.as_str(),
        "outcome": match outcome {
            Applied::Changed(_, kind) => format!("{kind:?}").to_lowercase(),
            Applied::NoRight => "no_right_linked".to_string(),
            Applied::Nothing => "nothing_to_do".to_string(),
            Applied::RenewalWithoutPeriod(_) => "renewal_without_period".to_string(),
        },
    })))
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct MapStoreProductRequest {
    /// The identifier as the store knows it: `com.acme.premium.monthly`.
    pub store_product_id: String,
    /// The product slug in this engine.
    pub product: String,
    /// The plan slug within that product.
    pub plan: String,
    /// `month` / `year`, for the record. The period a right gets comes from
    /// the store, which restates it at every renewal.
    #[serde(default)]
    pub billing_interval: Option<String>,
    #[serde(default)]
    pub duration_days: Option<i32>,
}

/// Map a store product to a plan — the one thing about a store purchase that
/// only this engine knows.
///
/// **Admin-tier only, and the check is the first thing that happens.** This
/// route decides which plan every future purchase of `store_product_id` grants.
/// Repointing `com.acme.premium.monthly` at a richer plan is a price change
/// nobody paid for, and repointing it at another tenant's product hands that
/// tenant's plan to the mapper's customers — all without touching a licence,
/// a payment or an audit trail anybody watches.
///
/// It carried no check at all: the `/api/v1/admin/` prefix and the OpenAPI tag
/// are not a guard, as [`require_operator`]'s documentation says, so every
/// write-tier key in the deployment could remap any product.
///
/// A **product-scoped** key is refused too, deliberately. Its confinement is to
/// products, and this route's danger is pointing a store identifier AT a
/// product — the key would be checked against the product it just chose, which
/// is no check.
#[utoipa::path(
    put,
    path = "/api/v1/admin/stores/{store}/products",
    tag = "usage-rights",
    params(("store" = String, Path, description = "app-store | play-store | app-gallery")),
    request_body = MapStoreProductRequest,
    responses(
        (status = 200, description = "Mapped"),
        (status = 403, description = "Not an admin-tier API key"),
        (status = 404, description = "No such product or plan"),
    ),
)]
pub async fn map_store_product(
    http_req: HttpRequest,
    path: web::Path<String>,
    state: web::Data<AppState>,
    req: web::Json<MapStoreProductRequest>,
) -> Result<HttpResponse, ApiError> {
    // Before the path is parsed and before anything is loaded: a caller that
    // may not map learns nothing about which stores, products or plans exist.
    require_operator(&http_req)?;

    let store = store_from_path(&path.into_inner())?;

    let product = ProductRepository::get_by_slug(state.db(), &req.product)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("No product with slug '{}'", req.product)))?;

    // A store purchase delivers no key, so mapping one to a product that mints
    // keys is a contradiction worth refusing at the door rather than at the
    // first sale.
    if product.delivers_a_key() {
        return Err(ApiError::BadRequest(format!(
            "product '{}' mints licence keys; a store purchase delivers a usage right and no \
             key. Create the product with issues_key=false, or map a store product to one that \
             already is.",
            product.slug
        )));
    }

    let plans = PlanRepository::get_by_product(state.db(), product.id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
    let plan = plans
        .into_iter()
        .find(|p| p.slug == req.plan || p.tier == req.plan)
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "Product '{}' has no plan '{}'",
                product.slug, req.plan
            ))
        })?;

    let mapping = StoreRepository::map(
        state.db(),
        store.as_str(),
        &req.store_product_id,
        product.id,
        plan.id,
        req.billing_interval.as_deref(),
        req.duration_days,
    )
    .await
    .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    info!(
        "Mapped {} on {} to {}/{}",
        mapping.store_product_id, mapping.store, product.slug, plan.slug
    );
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "status": "mapped",
        "store": mapping.store,
        "store_product_id": mapping.store_product_id,
        "product": product.slug,
        "plan": plan.slug,
    })))
}
