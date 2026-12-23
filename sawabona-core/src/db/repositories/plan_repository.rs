//! Plan repository for database operations

use crate::error::Result;
use crate::models::Plan;
use sqlx::Pool;
use sqlx::Postgres;
use sqlx::Transaction;
use uuid::Uuid;

const PLAN_COLUMNS: &str = "id, name, description, product_id, slug, tier, price_monthly, price_annual, max_devices, max_api_calls, is_active, metadata, features, lease_ttl_secs, device_capped, created_at, updated_at";

/// Plan repository for CRUD operations
pub struct PlanRepository;

impl PlanRepository {
    /// Create a new plan.
    ///
    /// Generic over the executor (C8) so plan creation can share the caller's
    /// transaction with the initial `plan_revisions` audit insert — a catalog
    /// change and its required audit revision commit together or not at all.
    pub async fn create<'e, E>(executor: E, plan: &Plan) -> Result<()>
    where
        E: sqlx::Executor<'e, Database = Postgres>,
    {
        sqlx::query(
            r#"
            INSERT INTO plans (id, name, description, product_id, slug, tier, price_monthly, price_annual, max_devices, max_api_calls, is_active, metadata, features, lease_ttl_secs, device_capped, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
            "#,
        )
        .bind(plan.id)
        .bind(&plan.name)
        .bind(&plan.description)
        .bind(plan.product_id)
        .bind(&plan.slug)
        .bind(&plan.tier)
        .bind(plan.price_monthly)
        .bind(plan.price_annual)
        .bind(plan.max_devices)
        .bind(plan.max_api_calls)
        .bind(plan.is_active)
        .bind(&plan.metadata)
        .bind(&plan.features)
        .bind(plan.lease_ttl_secs)
        .bind(plan.device_capped)
        .bind(plan.created_at)
        .bind(plan.updated_at)
        .execute(executor)
        .await?;

        Ok(())
    }

    /// Get a plan by ID
    pub async fn get_by_id(pool: &Pool<Postgres>, id: Uuid) -> Result<Option<Plan>> {
        Self::get_by_id_on(pool, id).await
    }

    /// The same read on any executor — a pool, a connection, or the caller's
    /// open transaction — and WITHOUT a row lock.
    ///
    /// For a handler that already holds a transaction. Reading from the pool
    /// there takes a second connection while the first is held: under load
    /// every request holds one and waits for another until the acquire
    /// timeout. No lock, unlike [`Self::get_by_id_in_tx`]: a validation only
    /// reads the plan, and locking it would queue every validation of every
    /// licence on that plan behind each other.
    pub async fn get_by_id_on<'e, E>(executor: E, id: Uuid) -> Result<Option<Plan>>
    where
        E: sqlx::Executor<'e, Database = Postgres>,
    {
        let sql = format!("SELECT {PLAN_COLUMNS} FROM plans WHERE id = $1");
        let plan = sqlx::query_as::<_, Plan>(&sql)
            .bind(id)
            .fetch_optional(executor)
            .await?;

        Ok(plan)
    }

    /// The same read, inside a transaction, with the row LOCKED.
    ///
    /// A policy read before the transaction that enforces it is a policy that
    /// can change underneath: a licence moved to another plan between the
    /// lookup and the lock had its transfer allowance enforced from the plan it
    /// no longer belongs to. Read from the licence row locked in the same
    /// transaction, the answer is the one in force.
    ///
    /// `FOR UPDATE` because reading it is not enough: the plan's own metadata
    /// carries the allowance, and an operator raising or lowering it while a
    /// release is being enforced would have the enforcement straddle two
    /// policies. Locked, the two serialise — the release applies one of them,
    /// whole.
    pub async fn get_by_id_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
    ) -> Result<Option<Plan>> {
        let sql = format!("SELECT {PLAN_COLUMNS} FROM plans WHERE id = $1 FOR UPDATE");
        let plan = sqlx::query_as::<_, Plan>(&sql)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?;
        Ok(plan)
    }

    /// Get plans by product ID
    /// List a product's plans with **cursor-based** pagination, ordered by
    /// `(created_at DESC, id DESC)`. `cursor` is `Some((created_at, id))` from
    /// the previous page (excluded, strict `<`); `None` returns the first page.
    /// The caller-clamped `limit` bounds the response.
    pub async fn list_by_product_paginated(
        pool: &Pool<Postgres>,
        product_id: Uuid,
        limit: i64,
        cursor: Option<(chrono::DateTime<chrono::Utc>, Uuid)>,
    ) -> Result<Vec<Plan>> {
        let mut sql = format!("SELECT {PLAN_COLUMNS} FROM plans WHERE product_id = $1");
        if cursor.is_some() {
            sql.push_str(" AND (created_at, id) < ($2, $3)");
        }
        let limit_ph = if cursor.is_some() { "$4" } else { "$2" };
        sql.push_str(&format!(
            " ORDER BY created_at DESC, id DESC LIMIT {limit_ph}"
        ));

        let mut q = sqlx::query_as::<_, Plan>(&sql).bind(product_id);
        if let Some((ts, id)) = cursor {
            q = q.bind(ts).bind(id);
        }
        q = q.bind(limit);
        Ok(q.fetch_all(pool).await?)
    }

    pub async fn get_by_product(pool: &Pool<Postgres>, product_id: Uuid) -> Result<Vec<Plan>> {
        let sql = format!("SELECT {PLAN_COLUMNS} FROM plans WHERE product_id = $1");
        let plans = sqlx::query_as::<_, Plan>(&sql)
            .bind(product_id)
            .fetch_all(pool)
            .await?;

        Ok(plans)
    }

    /// Get a plan by product_id and tier (for duplicate detection)
    pub async fn get_by_product_and_tier(
        pool: &Pool<Postgres>,
        product_id: Uuid,
        tier: &str,
    ) -> Result<Option<Plan>> {
        let sql = format!("SELECT {PLAN_COLUMNS} FROM plans WHERE product_id = $1 AND tier = $2");
        let plan = sqlx::query_as::<_, Plan>(&sql)
            .bind(product_id)
            .bind(tier)
            .fetch_optional(pool)
            .await?;

        Ok(plan)
    }

    /// Get a plan by product_id and slug (canonical lookup used by
    /// `GET /api/v1/products/{slug}/plans/{plan_slug}`).
    pub async fn get_by_product_and_slug(
        pool: &Pool<Postgres>,
        product_id: Uuid,
        slug: &str,
    ) -> Result<Option<Plan>> {
        let sql = format!("SELECT {PLAN_COLUMNS} FROM plans WHERE product_id = $1 AND slug = $2");
        let plan = sqlx::query_as::<_, Plan>(&sql)
            .bind(product_id)
            .bind(slug)
            .fetch_optional(pool)
            .await?;

        Ok(plan)
    }

    /// Get a plan by product_id and name (for duplicate detection)
    pub async fn get_by_product_and_name(
        pool: &Pool<Postgres>,
        product_id: Uuid,
        name: &str,
    ) -> Result<Option<Plan>> {
        let sql = format!("SELECT {PLAN_COLUMNS} FROM plans WHERE product_id = $1 AND name = $2");
        let plan = sqlx::query_as::<_, Plan>(&sql)
            .bind(product_id)
            .bind(name)
            .fetch_optional(pool)
            .await?;

        Ok(plan)
    }

    /// Get all plans
    pub async fn get_all(pool: &Pool<Postgres>) -> Result<Vec<Plan>> {
        let sql = format!("SELECT {PLAN_COLUMNS} FROM plans");
        let plans = sqlx::query_as::<_, Plan>(&sql).fetch_all(pool).await?;

        Ok(plans)
    }

    /// Update a plan
    /// Update a plan. Generic over the executor (C8) so a metadata update shares
    /// the caller's transaction with the new `plan_revisions` insert.
    pub async fn update<'e, E>(executor: E, plan: &Plan) -> Result<()>
    where
        E: sqlx::Executor<'e, Database = Postgres>,
    {
        // NOTE: every *mutable* Plan column must appear here — a column omitted
        // from the SET list is silently dropped on update (a modified value in
        // the in-memory `plan` never reaches the row). `id`, `product_id` and
        // `created_at` are intentionally absent because they are immutable
        // (identity / ownership / birth timestamp); ALL other columns are set.
        sqlx::query(
            r#"
            UPDATE plans
            SET name = $1, description = $2, slug = $3, tier = $4, price_monthly = $5, price_annual = $6, max_devices = $7, max_api_calls = $8, is_active = $9, metadata = $10, features = $11, lease_ttl_secs = $12, device_capped = $13, updated_at = $14
            WHERE id = $15
            "#,
        )
        .bind(&plan.name)
        .bind(&plan.description)
        .bind(&plan.slug)
        .bind(&plan.tier)
        .bind(plan.price_monthly)
        .bind(plan.price_annual)
        .bind(plan.max_devices)
        .bind(plan.max_api_calls)
        .bind(plan.is_active)
        .bind(&plan.metadata)
        .bind(&plan.features)
        .bind(plan.lease_ttl_secs)
        .bind(plan.device_capped)
        .bind(plan.updated_at)
        .bind(plan.id)
        .execute(executor)
        .await?;

        Ok(())
    }

    /// Delete a plan
    ///
    /// **Ask [`PlanRepository::holders`] first.** `licenses.plan_id` is NOT
    /// NULL and references this table, so a plan somebody bought cannot be
    /// deleted — and without the count the caller gets a foreign-key violation
    /// as a 500 instead of a sentence naming what holds it. `plan_revisions`
    /// cascades, which is right: a revision is the history of this row.
    pub async fn delete(pool: &Pool<Postgres>, id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM plans WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await?;

        Ok(())
    }

    /// Everything that would be orphaned by deleting this plan.
    ///
    /// One statement, because six round trips to answer one question is six
    /// chances for the answer to change underneath it.
    pub async fn holders(pool: &Pool<Postgres>, id: Uuid) -> Result<PlanHolders> {
        let row: (i64, i64, i64, i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM licenses WHERE plan_id = $1), \
                    (SELECT COUNT(*) FROM usage_rights WHERE plan_id = $1), \
                    (SELECT COUNT(*) FROM quota_consumption_events WHERE plan_id = $1), \
                    (SELECT COUNT(*) FROM provider_price_mappings WHERE plan_id = $1), \
                    (SELECT COUNT(*) FROM store_product_mappings WHERE plan_id = $1), \
                    (SELECT COUNT(*) FROM store_paid_transactions WHERE plan_id = $1)",
        )
        .bind(id)
        .fetch_one(pool)
        .await?;
        Ok(PlanHolders {
            licenses: row.0,
            usage_rights: row.1,
            quota_events: row.2,
            price_mappings: row.3,
            store_mappings: row.4,
            store_transactions: row.5,
        })
    }

    /// How many plans this product already has, for the creation cap.
    pub async fn count_for_product(pool: &Pool<Postgres>, product_id: Uuid) -> Result<i64> {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM plans WHERE product_id = $1")
            .bind(product_id)
            .fetch_one(pool)
            .await?;
        Ok(n)
    }
}

/// What still points at a plan, counted by the thing that points.
///
/// Returned rather than summed, because "3 references" tells an operator
/// nothing they can act on and "2 licences, 1 price" tells them what to do
/// first. Empty means the plan can go.
#[derive(Debug, Default, serde::Serialize, utoipa::ToSchema)]
pub struct PlanHolders {
    pub licenses: i64,
    pub usage_rights: i64,
    pub quota_events: i64,
    pub price_mappings: i64,
    pub store_mappings: i64,
    pub store_transactions: i64,
}

impl PlanHolders {
    pub fn is_empty(&self) -> bool {
        self.total() == 0
    }

    pub fn total(&self) -> i64 {
        self.licenses
            + self.usage_rights
            + self.quota_events
            + self.price_mappings
            + self.store_mappings
            + self.store_transactions
    }

    /// The counts in words, for the refusal a caller reads.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        for (n, what) in [
            (self.licenses, "licence"),
            (self.usage_rights, "usage right"),
            (self.quota_events, "quota event"),
            (self.price_mappings, "price mapping"),
            (self.store_mappings, "store mapping"),
            (self.store_transactions, "store transaction"),
        ] {
            if n > 0 {
                parts.push(format!("{n} {what}{}", if n == 1 { "" } else { "s" }));
            }
        }
        parts.join(", ")
    }
}
