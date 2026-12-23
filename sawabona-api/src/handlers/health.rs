//! Health check handler with deep service verification

use actix_web::{web, HttpResponse};
use serde_json::json;
use std::time::Duration;

use crate::state::AppState;

/// Health check endpoint — verifies database connectivity
#[utoipa::path(
    get,
    path = "/health",
    responses(
        (status = 200, description = "Server is healthy"),
        (status = 503, description = "Server is degraded")
    )
)]
pub async fn health_check(state: web::Data<AppState>) -> HttpResponse {
    let mut components = serde_json::Map::new();
    let mut all_healthy = true;

    // Check database connectivity with a 3-second timeout
    let db_status = match tokio::time::timeout(
        Duration::from_secs(3),
        sqlx::query("SELECT 1").execute(state.db.as_ref()),
    )
    .await
    {
        Ok(Ok(_)) => "healthy",
        Ok(Err(_)) => {
            all_healthy = false;
            "unhealthy"
        }
        Err(_) => {
            all_healthy = false;
            "timeout"
        }
    };
    components.insert("database".to_string(), json!(db_status));

    let overall_status = if all_healthy { "healthy" } else { "degraded" };
    let status_code = if all_healthy {
        actix_web::http::StatusCode::OK
    } else {
        actix_web::http::StatusCode::SERVICE_UNAVAILABLE
    };

    HttpResponse::build(status_code).json(json!({
        "status": overall_status,
        "version": env!("CARGO_PKG_VERSION"),
        "service": "sawabona-api",
        "environment": state.config.server.environment,
        "components": components,
    }))
}
