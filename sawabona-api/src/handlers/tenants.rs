//! Tenant handlers - Single-tenant support
//!
//! Simplified handlers for single-tenant operation.
//! Multi-tenant CRUD operations have been removed.

use actix_web::{HttpMessage, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::error::ApiError;

/// Tenant info response
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TenantInfoResponse {
    pub tenant_id: String,
    pub tenant_name: String,
}

/// Get current tenant information
#[utoipa::path(
    get,
    path = "/api/v1/tenant",
    responses(
        (status = 200, description = "Current tenant information", body = TenantInfoResponse),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn get_tenant_info(http_req: HttpRequest) -> Result<HttpResponse, ApiError> {
    // Read tenant_id from request extensions (set by TenantMiddleware)
    let tenant_id = http_req
        .extensions()
        .get::<String>()
        .cloned()
        .unwrap_or_else(sawabona_core::config::default_tenant_id);

    Ok(HttpResponse::Ok().json(TenantInfoResponse {
        tenant_id: tenant_id.clone(),
        tenant_name: format!("Tenant {}", tenant_id),
    }))
}
