//! ProductPlanSchema — the JSON Schema each consuming gateway publishes
//! to Sawabona at boot.
//!
//! One row per `(product_id, schema_version)`.  Stored verbatim so:
//!
//! - Admin-console UI can render plan-creation forms dynamically.
//! - `POST /api/v1/plans` and `PATCH /api/v1/plans/{id}` validate the
//!   inbound `metadata` blob against the latest version for the product
//!   (rejected with HTTP 422 if invalid).
//!
//! Idempotent upsert via `PUT /api/v1/products/{slug}/plan-schema`:
//! republishing the same shape under the same version is a no-op;
//! a different shape under the same version is a 409 (gateways MUST
//! bump `schema_version` on breaking changes — ADR-001 invariant 1).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct ProductPlanSchema {
    pub product_id: Uuid,
    pub schema_version: i32,
    pub schema_json: JsonValue,
    pub posted_at: DateTime<Utc>,
}

impl ProductPlanSchema {
    pub fn new(product_id: Uuid, schema_version: i32, schema_json: JsonValue) -> Self {
        Self {
            product_id,
            schema_version,
            schema_json,
            posted_at: Utc::now(),
        }
    }
}
