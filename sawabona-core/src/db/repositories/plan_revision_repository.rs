//! `plan_revisions` repository — append-only audit log for plan-metadata
//! writes (ADR-001 invariant 6).
//!
//! Every successful `POST /api/v1/plans` and `PATCH /api/v1/plans/{id}`
//! inserts one row here.  `plans.metadata` is the head; this table is
//! the chain.

use crate::error::Result;
use crate::models::PlanRevision;
use sqlx::Pool;
use sqlx::Postgres;
use uuid::Uuid;

const REVISION_COLUMNS: &str =
    "id, plan_id, schema_version, metadata, actor_api_key_hash, created_at";

pub struct PlanRevisionRepository;

impl PlanRevisionRepository {
    /// Append a new revision row.  Never updates an existing row.
    /// Insert an audit revision. Generic over the executor (C8) so the revision
    /// commits in the SAME transaction as the plan create/update it records —
    /// no catalog change can land without its audit entry.
    pub async fn insert<'e, E>(executor: E, revision: &PlanRevision) -> Result<()>
    where
        E: sqlx::Executor<'e, Database = Postgres>,
    {
        sqlx::query(
            r#"
            INSERT INTO plan_revisions (id, plan_id, schema_version, metadata, actor_api_key_hash, created_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            "#,
        )
        .bind(revision.id)
        .bind(revision.plan_id)
        .bind(revision.schema_version)
        .bind(&revision.metadata)
        .bind(&revision.actor_api_key_hash)
        .bind(revision.created_at)
        .execute(executor)
        .await?;

        Ok(())
    }

    pub async fn get_by_id(pool: &Pool<Postgres>, id: Uuid) -> Result<Option<PlanRevision>> {
        let sql = format!("SELECT {REVISION_COLUMNS} FROM plan_revisions WHERE id = $1");
        let revision = sqlx::query_as::<_, PlanRevision>(&sql)
            .bind(id)
            .fetch_optional(pool)
            .await?;

        Ok(revision)
    }

    /// List revisions for a plan, oldest first (chronological audit order).
    pub async fn list_by_plan(pool: &Pool<Postgres>, plan_id: Uuid) -> Result<Vec<PlanRevision>> {
        let sql = format!(
            "SELECT {REVISION_COLUMNS} FROM plan_revisions WHERE plan_id = $1 ORDER BY created_at ASC, id ASC"
        );
        let revisions = sqlx::query_as::<_, PlanRevision>(&sql)
            .bind(plan_id)
            .fetch_all(pool)
            .await?;

        Ok(revisions)
    }

    /// Cursor-paginated variant of [`list_by_plan`]. Preserves the audit
    /// ordering `(created_at ASC, id ASC)` — id breaks timestamp ties so the
    /// order is total. `cursor` is the boundary `(created_at, id)` of the last
    /// row already returned; rows are fetched strictly *after* it. `limit`
    /// bounds the page so the full audit chain can never load in one call.
    pub async fn list_by_plan_paginated(
        pool: &Pool<Postgres>,
        plan_id: Uuid,
        limit: i64,
        cursor: Option<(chrono::DateTime<chrono::Utc>, Uuid)>,
    ) -> Result<Vec<PlanRevision>> {
        let sql = if cursor.is_some() {
            format!(
                "SELECT {REVISION_COLUMNS} FROM plan_revisions \
                 WHERE plan_id = $1 AND (created_at, id) > ($2, $3) \
                 ORDER BY created_at ASC, id ASC LIMIT $4"
            )
        } else {
            format!(
                "SELECT {REVISION_COLUMNS} FROM plan_revisions \
                 WHERE plan_id = $1 ORDER BY created_at ASC, id ASC LIMIT $2"
            )
        };
        let mut q = sqlx::query_as::<_, PlanRevision>(&sql).bind(plan_id);
        if let Some((ca, id)) = cursor {
            q = q.bind(ca).bind(id);
        }
        Ok(q.bind(limit).fetch_all(pool).await?)
    }
}
