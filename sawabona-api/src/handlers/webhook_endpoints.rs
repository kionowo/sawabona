//! Management API for outgoing-webhook endpoints (admin-tier).
//!
//! Endpoints are owned by a product and optionally narrowed to one tenant.
//! The signing secret is generated server-side, returned **once** at creation
//! (FU2 posture), and stored encrypted at rest — the dispatcher decrypts it to
//! sign each delivery.

use actix_web::{web, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::tenant::enforce_tenant_ownership;
use crate::state::AppState;
use sawabona_core::crypto::{random_bytes, Keyring};
use sawabona_core::db::repositories::{ProductRepository, WebhookEndpointRepository};
use sawabona_core::models::WebhookEndpoint;
use sawabona_core::webhooks::encrypt_secret;

/// Create-endpoint request.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateWebhookEndpointRequest {
    /// Product whose license events this endpoint receives.
    pub product_id: Uuid,
    /// Optional tenant filter (`null`/omitted = all tenants of the product).
    #[serde(default)]
    pub tenant_id: Option<String>,
    /// Destination URL (must be http(s)).
    pub url: String,
    /// Subscribed event types (dotted, e.g. `["license.revoked"]`). Empty /
    /// omitted = all events.
    #[serde(default)]
    pub event_types: Option<Vec<String>>,
    /// A signing secret the caller ALREADY shares with the destination.
    ///
    /// Omitted — the normal case — one is generated and shown once. Supplied,
    /// it is used as given, which is for a destination that verifies several
    /// endpoints with one secret: a platform gateway is the target of one
    /// endpoint per product it hosts, and cannot hold a different secret for
    /// each without storing them. It authenticates the same thing either way,
    /// and it is the caller's own destination.
    ///
    /// Refused below a length that could be guessed: a short shared secret is
    /// an endpoint anyone can forge events to.
    #[serde(default)]
    pub secret: Option<String>,
}

/// Endpoint view returned to API callers. Never includes the secret, except
/// `secret` is populated **once** in the create response.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebhookEndpointResponse {
    pub id: Uuid,
    pub product_id: Uuid,
    pub tenant_id: Option<String>,
    pub url: String,
    pub event_types: Vec<String>,
    pub is_active: bool,
    /// Plaintext signing secret — present ONLY in the create response. Store
    /// it now; it is never retrievable again.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
}

impl WebhookEndpointResponse {
    fn from_endpoint(e: &WebhookEndpoint, secret: Option<String>) -> Self {
        Self {
            id: e.id,
            product_id: e.product_id,
            tenant_id: e.tenant_id.clone(),
            url: e.url.clone(),
            event_types: e.event_types.clone(),
            is_active: e.is_active,
            secret,
        }
    }
}

/// Create a webhook endpoint. Returns the endpoint plus its signing secret —
/// shown exactly once.
#[utoipa::path(
    post,
    path = "/api/v1/webhook-endpoints",
    request_body = CreateWebhookEndpointRequest,
    responses(
        (status = 201, description = "Endpoint created", body = WebhookEndpointResponse),
        (status = 403, description = "Admin-tier API key required"),
        (status = 404, description = "Product not found"),
    )
)]
pub async fn create_webhook_endpoint(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<CreateWebhookEndpointRequest>,
) -> Result<HttpResponse, ApiError> {
    crate::middleware::require_admin_or_confined(&http_req)?;

    // C10: SSRF guard — reject loopback/private/link-local/metadata destinations,
    // bad schemes, and non-80/443 ports. Re-validated at delivery too.
    //
    // **Unconditional.** A deployment setting `allow_private_destinations`
    // skipped this entirely, so a registration was accepted for any address at
    // all and the delivery path skipped its own check for the same reason. A
    // destination that really is private is named exactly, in
    // `SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS`, and passes this call the same
    // way every other destination does.
    sawabona_core::webhooks::ssrf::validate_destination_url(&body.url, false)
        .await
        .map_err(|e| ApiError::BadRequest(e.to_string()))?;

    // Referential integrity: the product must exist.
    let product = ProductRepository::get_by_id(state.db(), body.product_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product {} not found", body.product_id)))?;

    // **Whose product.** `require_admin` answers "is this admin-tier", not
    // "whose", and the gateway's key is deliberately unbound so it can act for
    // every tenant. Without this a vendor could ask to be told about ANOTHER
    // vendor's sales — every price, every customer, every licence — by naming
    // their product id. A no-op for the engine owner's own console.
    enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    crate::middleware::require_admin_or_product_slug(&http_req, &product.slug)?;

    let now = chrono::Utc::now();
    let id = Uuid::new_v4();

    // The caller's own shared secret where they have one, otherwise a fresh
    // one. Either way it is encrypted at rest (AAD = endpoint id) and shown
    // exactly once.
    let secret = match body
        .secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(supplied) => {
            if supplied.len() < 32 {
                return Err(ApiError::BadRequest(
                    "a supplied signing secret must be at least 32 characters: a \
                     short one is an endpoint anyone can forge events to"
                        .to_string(),
                ));
            }
            supplied.to_string()
        }
        None => format!("whsec_{}", hex::encode(random_bytes(32))),
    };
    let keyring = Keyring::from_env()
        .map_err(|e| ApiError::InternalServerError(format!("encryption key: {e}")))?;
    let secret_encrypted = encrypt_secret(&keyring, id, &secret)
        .map_err(|e| ApiError::InternalServerError(format!("encrypt secret: {e}")))?;

    let endpoint = WebhookEndpoint {
        id,
        product_id: body.product_id,
        tenant_id: body.tenant_id.clone(),
        url: body.url.clone(),
        secret_encrypted,
        event_types: body.event_types.clone().unwrap_or_default(),
        is_active: true,
        created_at: now,
        updated_at: now,
    };
    WebhookEndpointRepository::create(state.db(), &endpoint).await?;

    Ok(
        HttpResponse::Created().json(WebhookEndpointResponse::from_endpoint(
            &endpoint,
            Some(secret),
        )),
    )
}

/// Default page size when the caller omits `?limit=`.
const LIST_ENDPOINTS_DEFAULT_LIMIT: i64 = 50;
/// Hard ceiling on `?limit=` — clamped, not rejected, so a typo doesn't 400 a
/// legitimate caller and a listing can never return the whole table at once.
const LIST_ENDPOINTS_MAX_LIMIT: i64 = 200;

#[derive(Debug, Deserialize)]
pub struct ListWebhookEndpointsQuery {
    pub product_id: Uuid,
    /// Page size. Defaults to 50, clamped to [1, 200].
    #[serde(default)]
    pub limit: Option<i64>,
    /// Opaque cursor from the previous response's `next_cursor`.
    #[serde(default)]
    pub cursor: Option<String>,
}

/// Cursor-paginated page of webhook endpoints.
#[derive(Debug, Serialize, ToSchema)]
pub struct WebhookEndpointListResponse {
    pub items: Vec<WebhookEndpointResponse>,
    pub limit: i64,
    pub next_cursor: Option<String>,
}

/// List webhook endpoints for a product (secrets never included), newest first
/// with cursor pagination — `(created_at DESC, id DESC)` so concurrent inserts
/// at the head never shift rows already paged through.
#[utoipa::path(
    get,
    path = "/api/v1/webhook-endpoints",
    params(
        ("product_id" = Uuid, Query, description = "Product to list endpoints for"),
        ("limit" = Option<i64>, Query, description = "Page size (default 50, max 200)"),
        ("cursor" = Option<String>, Query, description = "Opaque cursor from the previous response's next_cursor"),
    ),
    responses(
        (status = 200, description = "Endpoints", body = WebhookEndpointListResponse),
        (status = 400, description = "Malformed cursor"),
        (status = 403, description = "Admin-tier API key required"),
    )
)]
pub async fn list_webhook_endpoints(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<ListWebhookEndpointsQuery>,
) -> Result<HttpResponse, ApiError> {
    use crate::handlers::pagination::{decode_cursor, encode_cursor, ListCursorPayload};
    crate::middleware::require_admin_or_confined(&http_req)?;

    // Same reason as creation: a listing keyed on a product id the caller
    // supplies is a listing of somebody else's endpoints unless ownership is
    // checked here.
    let product = ProductRepository::get_by_id(state.db(), query.product_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product {} not found", query.product_id)))?;
    enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    crate::middleware::require_admin_or_product_slug(&http_req, &product.slug)?;

    let limit = query
        .limit
        .unwrap_or(LIST_ENDPOINTS_DEFAULT_LIMIT)
        .clamp(1, LIST_ENDPOINTS_MAX_LIMIT);
    let cursor = match query.cursor.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => {
            let c = decode_cursor(raw)?;
            Some((c.created_at, c.id))
        }
        None => None,
    };

    let endpoints = WebhookEndpointRepository::list_by_product_paginated(
        state.db(),
        query.product_id,
        limit,
        cursor,
    )
    .await?;

    let next_cursor = if (endpoints.len() as i64) == limit {
        endpoints.last().map(|e| {
            encode_cursor(&ListCursorPayload {
                created_at: e.created_at,
                id: e.id,
            })
        })
    } else {
        None
    };

    let items: Vec<WebhookEndpointResponse> = endpoints
        .iter()
        .map(|e| WebhookEndpointResponse::from_endpoint(e, None))
        .collect();
    Ok(HttpResponse::Ok().json(WebhookEndpointListResponse {
        items,
        limit,
        next_cursor,
    }))
}

/// Delete a webhook endpoint (cascades its pending deliveries).
#[utoipa::path(
    delete,
    path = "/api/v1/webhook-endpoints/{id}",
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "Admin-tier API key required"),
        (status = 404, description = "Endpoint not found"),
    )
)]
pub async fn delete_webhook_endpoint(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    crate::middleware::require_admin_or_confined(&http_req)?;
    let id = path.into_inner();
    // Read before deleting, so the owner can be checked. An id is global; the
    // permission is not.
    if let Some(endpoint) = WebhookEndpointRepository::get_by_id(state.db(), id).await? {
        if let Some(product) = ProductRepository::get_by_id(state.db(), endpoint.product_id).await?
        {
            enforce_tenant_ownership(&http_req, &product.tenant_id)?;
            crate::middleware::require_admin_or_product_slug(&http_req, &product.slug)?;
        }
    }
    if WebhookEndpointRepository::delete(state.db(), id).await? {
        Ok(HttpResponse::NoContent().finish())
    } else {
        Err(ApiError::NotFound(format!(
            "Webhook endpoint {id} not found"
        )))
    }
}

/// `DELETE /api/v1/webhook-endpoints?product_id=…&url=…`
///
/// The same removal as by id, keyed on what the caller actually holds.
///
/// A gateway knows its own intake URL and not the id of the endpoint pointing
/// at it, so rotating the signing secret — which the engine cannot change in
/// place, by design — meant listing a product's endpoints and matching the url
/// by hand before the delete. One call now.
#[utoipa::path(
    delete,
    path = "/api/v1/webhook-endpoints",
    params(
        ("product_id" = Uuid, Query, description = "The product the endpoint belongs to"),
        ("url" = String, Query, description = "The destination to remove"),
    ),
    responses(
        (status = 204, description = "Removed"),
        (status = 400, description = "A parameter is missing or malformed"),
        (status = 404, description = "No endpoint points there"),
    ),
    tag = "webhooks",
)]
pub async fn delete_webhook_endpoint_by_url(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<std::collections::HashMap<String, String>>,
) -> Result<HttpResponse, ApiError> {
    crate::middleware::require_admin_or_confined(&http_req)?;
    let product_id: Uuid = query
        .get("product_id")
        .ok_or_else(|| ApiError::BadRequest("product_id is required".to_string()))?
        .parse()
        .map_err(|_| ApiError::BadRequest("product_id must be a UUID".to_string()))?;
    let url = query
        .get("url")
        .ok_or_else(|| ApiError::BadRequest("url is required".to_string()))?;

    // The permission belongs to the product, not to the url: checked before
    // anything is removed, exactly as the by-id route does.
    let product = ProductRepository::get_by_id(state.db(), product_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product {product_id} not found")))?;
    enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    crate::middleware::require_admin_or_product_slug(&http_req, &product.slug)?;

    let removed = WebhookEndpointRepository::delete_by_url(state.db(), product_id, url).await?;
    if removed == 0 {
        return Err(ApiError::NotFound(format!(
            "No webhook endpoint on {} points at {url}",
            product.slug
        )));
    }
    tracing::warn!(
        "{} webhook endpoint(s) on {} pointing at {} deleted",
        removed,
        product.slug,
        url
    );
    Ok(HttpResponse::NoContent().finish())
}

/// Change an endpoint's subscription without rotating its secret.
#[derive(Debug, Deserialize, ToSchema)]
pub struct PatchWebhookEndpointRequest {
    /// Replacement event list. Empty = all events, matching creation.
    #[serde(default)]
    pub event_types: Option<Vec<String>>,
    #[serde(default)]
    pub is_active: Option<bool>,
    /// A new destination, checked exactly as at creation. A gateway that moves
    /// from its platform hostname to its public one (2026-09-07: the platform
    /// hostname stopped answering without the edge secret) keeps its secret —
    /// delete-and-recreate would mint a new one nobody holds.
    #[serde(default)]
    pub url: Option<String>,
}

/// Update a webhook endpoint's subscription.
///
/// Without this, adding one event type to an existing endpoint meant deleting
/// and recreating it — and the signing secret is generated server-side and
/// returned exactly once, so the only way to widen a subscription was to
/// rotate a production secret and update every consumer holding it. That is a
/// disproportionate price for an ordinary change, and it is the kind of
/// friction that ends with someone editing the database by hand.
#[utoipa::path(
    patch,
    path = "/api/v1/webhook-endpoints/{id}",
    request_body = PatchWebhookEndpointRequest,
    responses(
        (status = 200, description = "Subscription updated"),
        (status = 404, description = "Endpoint not found"),
    ),
    tag = "webhooks",
)]
pub async fn patch_webhook_endpoint(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    body: web::Json<PatchWebhookEndpointRequest>,
) -> Result<HttpResponse, ApiError> {
    // Same two gates as create, list and delete on this resource. Widening an
    // endpoint's subscription decides where signed events are delivered, so it
    // is an admin operation on a tenant's own endpoint, never on an id alone.
    crate::middleware::require_admin_or_confined(&http_req)?;
    let id = path.into_inner();

    // Read the owner BEFORE mutating: an id is global, the permission is not.
    // A tenant-bound key that names another tenant's endpoint is refused here,
    // before update_subscription is reached.
    if let Some(endpoint) = WebhookEndpointRepository::get_by_id(state.db(), id).await? {
        if let Some(product) = ProductRepository::get_by_id(state.db(), endpoint.product_id).await?
        {
            enforce_tenant_ownership(&http_req, &product.tenant_id)?;
            crate::middleware::require_admin_or_product_slug(&http_req, &product.slug)?;
        }
    }

    if let Some(types) = body.event_types.as_ref() {
        // Reject an unknown event rather than store it: a typo would sit in the
        // array matching nothing, and the endpoint would look subscribed while
        // silently receiving nothing.
        for t in types {
            let known = known_event_types();
            if !known.contains(&t.as_str()) {
                return Err(ApiError::BadRequest(format!(
                    "Unknown event type {t:?}; known: {known:?}"
                )));
            }
        }
    }

    if let Some(url) = body.url.as_deref() {
        // The same guard as creation, and unconditional for the same reason:
        // a PATCH must not be the way past it.
        sawabona_core::webhooks::ssrf::validate_destination_url(url, false)
            .await
            .map_err(|e| ApiError::BadRequest(e.to_string()))?;
    }

    let updated = WebhookEndpointRepository::update_subscription(
        state.db(),
        id,
        body.event_types.as_deref(),
        body.is_active,
        body.url.as_deref(),
    )
    .await
    .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    if !updated {
        return Err(ApiError::NotFound(format!(
            "Webhook endpoint {id} not found"
        )));
    }

    let endpoint = WebhookEndpointRepository::get_by_id(state.db(), id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "id": id,
        "url": endpoint.as_ref().map(|e| e.url.clone()),
        "event_types": endpoint.as_ref().map(|e| e.event_types.clone()),
        "is_active": endpoint.as_ref().map(|e| e.is_active),
    })))
}

/// The dotted names an endpoint may subscribe to.
///
/// Derived from [`WebhookEventType::ALL`], never copied from it. A hand-kept copy
/// would drift: if two new event types are implemented but this list still holds
/// an older set, the engine refuses to subscribe anyone to them and the gateway
/// code handling them can never run.
fn known_event_types() -> Vec<&'static str> {
    sawabona_core::models::WebhookEventType::ALL
        .iter()
        .map(|e| e.as_str())
        .collect()
}
