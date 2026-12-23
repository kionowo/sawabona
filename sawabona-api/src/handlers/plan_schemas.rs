//! Plan-schema and plan-revision endpoints (ADR-001 step 2c).
//!
//! - `PUT /api/v1/products/{slug}/plan-schema` — gateway publishes its
//!   Pydantic-derived JSON Schema.  Idempotent when the same shape is
//!   re-posted under the same `schema_version`; 409 when a different
//!   shape is posted under an existing version (gateways MUST bump
//!   `schema_version` on breaking changes — invariant 1).
//! - `GET /api/v1/products/{slug}/plans/{plan_slug}` — canonical fetch
//!   used by a gateway's own plans client.
//! - `GET /api/v1/plans/{id}/revisions` — audit history for a plan.

use actix_web::{web, HttpRequest, HttpResponse};
use actix_web_validator::Json;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use utoipa::ToSchema;
use uuid::Uuid;
use validator::Validate;

use crate::error::ApiError;
use crate::state::AppState;
use sawabona_core::db::repositories::{
    PlanRepository, PlanRevisionRepository, ProductPlanSchemaRepository, ProductRepository,
};
use sawabona_core::models::ProductPlanSchema;

// Products are global — plan-schema and plan-by-slug routes look up the
// product by its globally-unique slug, no tenant scoping.

#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct PublishPlanSchemaRequest {
    #[validate(range(min = 1))]
    pub schema_version: i32,
    pub schema_json: JsonValue,
}

/// Publish (or re-publish) a JSON Schema for a product's plan metadata.
///
/// Idempotent on the same `(schema_version, schema_json)`.  Re-publishing
/// a different `schema_json` under the same `schema_version` returns 409
/// — gateways MUST bump `schema_version` on breaking changes.
#[utoipa::path(
    put,
    path = "/api/v1/products/{slug}/plan-schema",
    request_body = PublishPlanSchemaRequest,
    responses(
        (status = 200, description = "Schema unchanged (idempotent re-publish)", body = ProductPlanSchema),
        (status = 201, description = "Schema published", body = ProductPlanSchema),
        (status = 403, description = "Forbidden — product does not belong to tenant"),
        (status = 404, description = "Product not found"),
        (status = 409, description = "Different shape under the same schema_version — bump version"),
    )
)]
pub async fn publish_plan_schema(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
    req: Json<PublishPlanSchemaRequest>,
) -> Result<HttpResponse, ApiError> {
    // Global catalog mutation — admin-tier only (C1).
    crate::middleware::require_admin_or_confined(&http_req)?;
    let product_slug = path.into_inner();

    let product = ProductRepository::get_by_slug(state.db(), &product_slug)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product '{product_slug}' not found")))?;
    // A schema decides what every plan of this product may declare. Publishing
    // one over somebody else's product rewrites the shape of their catalogue.
    crate::middleware::tenant::enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    crate::middleware::require_admin_or_product_slug(&http_req, &product.slug)?;

    // Validate that schema_json is itself a syntactically valid JSON Schema.
    if let Err(err) = jsonschema::JSONSchema::compile(&req.schema_json) {
        return Err(ApiError::BadRequest(format!(
            "schema_json is not a valid JSON Schema: {err}"
        )));
    }

    if let Some(existing) =
        ProductPlanSchemaRepository::get(state.db(), product.id, req.schema_version).await?
    {
        if existing.schema_json == req.schema_json {
            // Idempotent re-publish — no-op success.
            return Ok(HttpResponse::Ok().json(existing));
        }
        return Err(ApiError::Conflict(format!(
            "schema_version {} already published with a different shape — bump schema_version",
            req.schema_version
        )));
    }

    let schema = ProductPlanSchema::new(product.id, req.schema_version, req.schema_json.clone());
    ProductPlanSchemaRepository::insert(state.db(), &schema).await?;

    Ok(HttpResponse::Created().json(schema))
}

/// Canonical fetch of a single plan by product slug + plan slug.
#[utoipa::path(
    get,
    path = "/api/v1/products/{slug}/plans/{plan_slug}",
    responses(
        (status = 200, description = "Plan found", body = sawabona_core::models::Plan),
        (status = 404, description = "Product or plan not found"),
    )
)]
pub async fn get_plan_by_slug(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<(String, String)>,
) -> Result<HttpResponse, ApiError> {
    let (product_slug, plan_slug) = path.into_inner();
    // A product key reads its own products' plans; checked before the lookup
    // so another vendor's product and a missing one answer alike.
    crate::middleware::enforce_product_scope_slug(&http_req, &product_slug)?;

    let product = ProductRepository::get_by_slug(state.db(), &product_slug)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product '{product_slug}' not found")))?;
    crate::middleware::tenant::enforce_tenant_ownership(&http_req, &product.tenant_id)?;

    let plan = PlanRepository::get_by_product_and_slug(state.db(), product.id, &plan_slug)
        .await?
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "Plan '{plan_slug}' not found under product '{product_slug}'"
            ))
        })?;

    Ok(HttpResponse::Ok().json(plan))
}

/// Default page size when the caller omits `?limit=`.
const LIST_REVISIONS_DEFAULT_LIMIT: i64 = 50;
/// Hard ceiling on `?limit=` — clamped, not rejected, so the full audit chain
/// can never load in one call.
const LIST_REVISIONS_MAX_LIMIT: i64 = 200;

#[derive(Debug, Deserialize)]
pub struct ListRevisionsQuery {
    /// Page size. Defaults to 50, clamped to [1, 200].
    #[serde(default)]
    pub limit: Option<i64>,
    /// Opaque cursor from the previous response's `next_cursor`.
    #[serde(default)]
    pub cursor: Option<String>,
}

/// Cursor-paginated page of plan revisions (oldest first — audit order).
#[derive(Debug, Serialize, ToSchema)]
pub struct PlanRevisionListResponse {
    pub items: Vec<sawabona_core::models::PlanRevision>,
    pub limit: i64,
    pub next_cursor: Option<String>,
}

/// Audit history for a plan.  Append-only, oldest first, cursor-paginated —
/// `(created_at ASC, id ASC)` preserves the chain order while bounding each page.
#[utoipa::path(
    get,
    path = "/api/v1/plans/{id}/revisions",
    params(
        ("limit" = Option<i64>, Query, description = "Page size (default 50, max 200)"),
        ("cursor" = Option<String>, Query, description = "Opaque cursor from the previous response's next_cursor"),
    ),
    responses(
        (status = 200, description = "Revision list", body = PlanRevisionListResponse),
        (status = 400, description = "Malformed cursor"),
        (status = 404, description = "Plan not found"),
    )
)]
pub async fn list_plan_revisions(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    query: web::Query<ListRevisionsQuery>,
) -> Result<HttpResponse, ApiError> {
    use crate::handlers::pagination::{decode_cursor, encode_cursor, ListCursorPayload};
    let plan_id = path.into_inner();

    let plan = PlanRepository::get_by_id(state.db(), plan_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Plan {plan_id} not found")))?;
    // Revisions are the history of what a plan cost and permitted — a
    // competitor's pricing timeline, if it is not theirs — and name the key
    // that made each change. Checked before the history is read. A product key
    // is bound to no tenant, so the tenant check alone let it read any plan's.
    // enforce_product_scope refuses a confined key when the product is gone.
    crate::middleware::enforce_product_scope(&http_req, state.get_ref(), plan.product_id).await?;
    if let Some(product) = ProductRepository::get_by_id(state.db(), plan.product_id).await? {
        crate::middleware::tenant::enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    }

    let limit = query
        .limit
        .unwrap_or(LIST_REVISIONS_DEFAULT_LIMIT)
        .clamp(1, LIST_REVISIONS_MAX_LIMIT);
    let cursor = match query.cursor.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => {
            let c = decode_cursor(raw)?;
            Some((c.created_at, c.id))
        }
        None => None,
    };

    let revisions =
        PlanRevisionRepository::list_by_plan_paginated(state.db(), plan_id, limit, cursor).await?;

    let next_cursor = if (revisions.len() as i64) == limit {
        revisions.last().map(|r| {
            encode_cursor(&ListCursorPayload {
                created_at: r.created_at,
                id: r.id,
            })
        })
    } else {
        None
    };

    Ok(HttpResponse::Ok().json(PlanRevisionListResponse {
        items: revisions,
        limit,
        next_cursor,
    }))
}
