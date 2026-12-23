//! The one question an app asks: may this account use this product?
//!
//! A licence answers a different one — "is this key valid on this machine,
//! proven by this HMAC?" — and an app somebody signs into has no key and no
//! machine to speak of. So this endpoint takes an account and a product and
//! answers yes or no, with a reason when the answer is no.
//!
//! The reason is a stable code beside the sentence (`right_expired`,
//! `right_suspended`, `right_revoked`), because "you may not use this" tells a
//! customer nothing about what to do next, and a gateway branching on English
//! prose breaks the day the prose improves.

use actix_web::{web, HttpMessage, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use sawabona_core::db::repositories::{ProductRepository, UsageRightRepository};
use sawabona_core::models::usage_right::refusal;

use crate::error::ApiError;
use crate::middleware::auth::RequestEnvironment;
use crate::middleware::product_scope::enforce_product_scope_slug;
use crate::middleware::tenant::RequestTenantScope;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct UsageRightQuery {
    /// The account asking — as the gateway names it, the same string the
    /// checkout stamped on the payment.
    pub tenant: String,
    /// The product, by slug. A slug and not an id: this is called by a
    /// gateway that knows what it sells, not by something holding our
    /// primary keys.
    pub product: String,
}

/// What the account may do, and until when.
#[derive(Debug, Serialize, ToSchema)]
pub struct UsageRightResponse {
    pub tenant_id: String,
    pub product: String,
    /// Which environment the question was asked in — `live` or `test`, taken
    /// from the caller's credential. Returned because the answer depends on
    /// it, and a reader who cannot see it cannot tell a real "no" from a
    /// credential pointed at the wrong world.
    pub environment: String,
    /// Whether the product may be used right now. The only field a caller
    /// needs to gate on.
    pub active: bool,
    /// `active`, `suspended`, `expired`, `revoked` — the licence vocabulary,
    /// because an operator reading two reports should not learn two sets of
    /// words.
    pub status: String,
    pub plan_id: Option<uuid::Uuid>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// Why not, as a code to branch on. Absent when `active` is true.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Whether an account holds an active usage right on a product.
#[utoipa::path(
    get,
    path = "/api/v1/usage-rights",
    tag = "usage-rights",
    params(
        ("tenant" = String, Query, description = "The account"),
        ("product" = String, Query, description = "Product slug"),
    ),
    responses(
        (status = 200, description = "The right, active or not", body = UsageRightResponse),
        (status = 403, description = "A tenant-bound key asked about another account"),
        (status = 404, description = "No such product"),
    ),
)]
pub async fn get_usage_right(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<UsageRightQuery>,
) -> Result<HttpResponse, ApiError> {
    // A tenant-bound key may ask about itself and nothing else. An unscoped
    // gateway key keeps the cross-account view it already has for licences.
    if let Some(scope) = http_req
        .extensions()
        .get::<RequestTenantScope>()
        .and_then(|s| s.0.clone())
    {
        if scope != query.tenant {
            return Err(ApiError::Forbidden(
                "This key may only ask about its own account".to_string(),
            ));
        }
    }

    // A key confined to one product may not ask about another. BEFORE the
    // product is resolved, so a confined key learns nothing about a slug it
    // has no business naming — not whether it exists, and not whether the
    // account holds a right on it. A key sold for one product could otherwise
    // read every other product's customer list one slug at a time.
    enforce_product_scope_slug(&http_req, &query.product)?;

    // Same environment rule as the licence listing: a right bought in test
    // mode is invisible to a live caller, and the other way round. The
    // alternative is a test purchase that unlocks a live app.
    let environment = http_req
        .extensions()
        .get::<RequestEnvironment>()
        .map(|e| e.0.clone())
        .unwrap_or_else(|| "live".to_string());

    let product = ProductRepository::get_by_slug(state.db(), &query.product)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("No product with slug '{}'", query.product)))?;

    let right = UsageRightRepository::find(state.db(), &query.tenant, product.id, &environment)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    // KILL-SWITCH, the same one `LicenseService::validate_simple` applies: a
    // deactivated product authorises nothing, whatever the right says. It is
    // how a whole product is withdrawn in one write when its publisher stops
    // paying, and this endpoint used to ignore it — so an app that asks here
    // instead of validating a licence went on working after the withdrawal. The
    // right's own status is still reported, because it is still true and the
    // customer has done nothing wrong; what changes is the answer and the
    // reason.
    if !product.is_active {
        return Ok(HttpResponse::Ok().json(UsageRightResponse {
            tenant_id: query.tenant.clone(),
            product: product.slug.clone(),
            environment,
            active: false,
            status: right
                .as_ref()
                .map(|r| r.status.to_string())
                .unwrap_or_else(|| "none".to_string()),
            plan_id: right.as_ref().map(|r| r.plan_id),
            expires_at: right.as_ref().map(|r| r.expires_at),
            reason: Some(refusal::PRODUCT_DEACTIVATED.to_string()),
        }));
    }

    let body = match right {
        Some(right) => UsageRightResponse {
            tenant_id: right.tenant_id.clone(),
            product: product.slug.clone(),
            environment,
            active: right.is_active(),
            status: right.status.to_string(),
            plan_id: Some(right.plan_id),
            expires_at: Some(right.expires_at),
            reason: right.refusal_reason().map(|r| r.to_string()),
        },
        None => {
            // Nothing here — but a right bought in the OTHER environment is
            // the likeliest reason, and "no right held" sends the reader
            // looking for a payment that was made. A test purchase must not
            // unlock a live app, so the answer stays no; what changes is that
            // it says which no it is.
            let elsewhere = if environment == "live" {
                "test"
            } else {
                "live"
            };
            let other =
                UsageRightRepository::find(state.db(), &query.tenant, product.id, elsewhere)
                    .await
                    .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
            UsageRightResponse {
                tenant_id: query.tenant.clone(),
                product: product.slug.clone(),
                environment,
                active: false,
                status: "none".to_string(),
                plan_id: None,
                expires_at: None,
                // Never bought is not the same as bought in the other world,
                // and neither is the same as expired. Three answers, three
                // codes: "choose a plan", "you are asking with the wrong
                // credential", "renew your subscription".
                reason: Some(
                    if other.is_some() {
                        refusal::IN_OTHER_ENVIRONMENT
                    } else {
                        refusal::NO_RIGHT_HELD
                    }
                    .to_string(),
                ),
            }
        }
    };
    Ok(HttpResponse::Ok().json(body))
}
