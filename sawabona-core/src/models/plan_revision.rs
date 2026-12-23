//! PlanRevision — event-sourced history of plan metadata changes.
//!
//! Every write to `plans.metadata` (CreatePlan or PatchPlan) inserts a
//! row here; `plans.metadata` is the head of the chain.  Used for:
//!
//! - SOC2 / IEC 62304 / DO-178C audit traceability ("what was the policy
//!   active at time T for plan P?").
//! - Rollback (read a prior revision and PATCH it back as the new head).
//!
//! The `actor_api_key_hash` column stores `sha256_hex(api_key)` so
//! audits can correlate writes to admin keys without leaking the key
//! itself.  Nullable because some writes — seed scripts, system-driven
//! schema migrations — are not tied to a human admin.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct PlanRevision {
    pub id: Uuid,
    pub plan_id: Uuid,
    pub schema_version: i32,
    pub metadata: JsonValue,
    /// `sha256_hex(api_key)` of the admin who authored the change, or
    /// `None` for system / seed-script writes.
    pub actor_api_key_hash: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl PlanRevision {
    pub fn new(
        plan_id: Uuid,
        schema_version: i32,
        metadata: JsonValue,
        actor_api_key_hash: Option<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            plan_id,
            schema_version,
            metadata,
            actor_api_key_hash,
            created_at: Utc::now(),
        }
    }
}
