//! `product_plan_schemas` repository — JSON Schema published by each
//! consuming gateway via `PUT /api/v1/products/{slug}/plan-schema`.
//!
//! Used at plan-create / plan-update time to validate the incoming
//! `metadata` blob (ADR-001 step 2).  PK is `(product_id, schema_version)`;
//! republishing the same shape under the same version is a no-op,
//! republishing a different shape under the same version is a 409 at
//! the API layer (gateways MUST bump `schema_version` on breaking
//! changes — ADR-001 invariant 1).

use crate::error::Result;
use crate::models::ProductPlanSchema;
use sqlx::Pool;
use sqlx::Postgres;
use uuid::Uuid;

const SCHEMA_COLUMNS: &str = "product_id, schema_version, schema_json, posted_at";

pub struct ProductPlanSchemaRepository;

impl ProductPlanSchemaRepository {
    /// Insert a new (product_id, schema_version) row.  Caller is
    /// responsible for the idempotency / 409 logic — this method is a
    /// thin INSERT.
    pub async fn insert(pool: &Pool<Postgres>, schema: &ProductPlanSchema) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO product_plan_schemas (product_id, schema_version, schema_json, posted_at)
            VALUES ($1, $2, $3, $4)
            "#,
        )
        .bind(schema.product_id)
        .bind(schema.schema_version)
        .bind(&schema.schema_json)
        .bind(schema.posted_at)
        .execute(pool)
        .await?;

        Ok(())
    }

    pub async fn get(
        pool: &Pool<Postgres>,
        product_id: Uuid,
        schema_version: i32,
    ) -> Result<Option<ProductPlanSchema>> {
        let sql = format!(
            "SELECT {SCHEMA_COLUMNS} FROM product_plan_schemas WHERE product_id = $1 AND schema_version = $2"
        );
        let schema = sqlx::query_as::<_, ProductPlanSchema>(&sql)
            .bind(product_id)
            .bind(schema_version)
            .fetch_optional(pool)
            .await?;

        Ok(schema)
    }

    /// Latest published schema for a product (highest `schema_version`).
    /// `POST /api/v1/plans` and `PATCH /api/v1/plans/{id}` validate
    /// inbound metadata against this row.
    pub async fn get_latest(
        pool: &Pool<Postgres>,
        product_id: Uuid,
    ) -> Result<Option<ProductPlanSchema>> {
        let sql = format!(
            "SELECT {SCHEMA_COLUMNS} FROM product_plan_schemas WHERE product_id = $1 ORDER BY schema_version DESC LIMIT 1"
        );
        let schema = sqlx::query_as::<_, ProductPlanSchema>(&sql)
            .bind(product_id)
            .fetch_optional(pool)
            .await?;

        Ok(schema)
    }

    pub async fn list_by_product(
        pool: &Pool<Postgres>,
        product_id: Uuid,
    ) -> Result<Vec<ProductPlanSchema>> {
        let sql = format!(
            "SELECT {SCHEMA_COLUMNS} FROM product_plan_schemas WHERE product_id = $1 ORDER BY schema_version ASC"
        );
        let schemas = sqlx::query_as::<_, ProductPlanSchema>(&sql)
            .bind(product_id)
            .fetch_all(pool)
            .await?;

        Ok(schemas)
    }
}
