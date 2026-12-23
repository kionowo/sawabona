//! Product repository for database operations.
//!
//! Products form a *global* catalog: one canonical row per slug.  No
//! tenant scoping — that lives on ``licenses`` (which reference
//! products by id).

use crate::error::Result;
use crate::models::Product;
use sqlx::Pool;
use sqlx::Postgres;
use uuid::Uuid;

const COLUMNS: &str =
    "id, tenant_id, name, description, slug, key_slug, portal_configuration_id, is_active, version, require_gpv, issues_key, packages, created_at, updated_at";

/// Product repository for CRUD operations
pub struct ProductRepository;

impl ProductRepository {
    /// Create a new product
    pub async fn create(pool: &Pool<Postgres>, product: &Product) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO products (id, tenant_id, name, description, slug, key_slug, portal_configuration_id, is_active, version, require_gpv, issues_key, packages, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
            "#,
        )
        .bind(product.id)
        .bind(&product.tenant_id)
        .bind(&product.name)
        .bind(&product.description)
        .bind(&product.slug)
        .bind(&product.key_slug)
        .bind(&product.portal_configuration_id)
        .bind(product.is_active)
        .bind(&product.version)
        .bind(product.require_gpv)
        .bind(product.issues_key)
        .bind(&product.packages)
        .bind(product.created_at)
        .bind(product.updated_at)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Get a product by ID
    ///
    /// Takes any executor, so a caller holding a transaction reads through it
    /// instead of taking a second connection from the pool.
    pub async fn get_by_id<'e, E>(executor: E, id: Uuid) -> Result<Option<Product>>
    where
        E: sqlx::Executor<'e, Database = Postgres>,
    {
        let q = format!("SELECT {} FROM products WHERE id = $1", COLUMNS);
        let product = sqlx::query_as::<_, Product>(&q)
            .bind(id)
            .fetch_optional(executor)
            .await?;
        Ok(product)
    }

    /// The products among `ids`, in one query. A missing id is simply absent
    /// from the result, so a caller that needs every one compares the counts.
    pub async fn get_by_ids(pool: &Pool<Postgres>, ids: &[Uuid]) -> Result<Vec<Product>> {
        let q = format!("SELECT {} FROM products WHERE id = ANY($1)", COLUMNS);
        let products = sqlx::query_as::<_, Product>(&q)
            .bind(ids)
            .fetch_all(pool)
            .await?;
        Ok(products)
    }

    /// Get a product by slug (globally unique).
    pub async fn get_by_slug(pool: &Pool<Postgres>, slug: &str) -> Result<Option<Product>> {
        let q = format!("SELECT {} FROM products WHERE slug = $1", COLUMNS);
        let product = sqlx::query_as::<_, Product>(&q)
            .bind(slug)
            .fetch_optional(pool)
            .await?;
        Ok(product)
    }

    /// Get all products
    pub async fn get_all(pool: &Pool<Postgres>) -> Result<Vec<Product>> {
        let q = format!("SELECT {} FROM products", COLUMNS);
        let products = sqlx::query_as::<_, Product>(&q).fetch_all(pool).await?;
        Ok(products)
    }

    /// List products with **cursor-based** pagination, ordered by
    /// `(created_at DESC, id DESC)` (newest first; `id` breaks timestamp ties
    /// so the order is total). `cursor` is `Some((created_at, id))` from the
    /// previous page — the row at that boundary is excluded (strict `<`).
    /// `None` returns the first page. A caller-clamped `limit` bounds the row
    /// count so the global catalog is never returned in one unbounded response.
    pub async fn list_paginated(
        pool: &Pool<Postgres>,
        limit: i64,
        cursor: Option<(chrono::DateTime<chrono::Utc>, Uuid)>,
    ) -> Result<Vec<Product>> {
        Self::list_paginated_for(pool, limit, cursor, None).await
    }

    /// One tenant's products, or everyone's when `tenant` is `None`.
    ///
    /// **The filter is in the query, not after it.** Fetching a page and
    /// discarding the rows that belong to someone else returns short pages and
    /// eventually an empty one with a cursor still pointing forward — the
    /// caller reads that as "no more products" and stops. The page size and the
    /// ownership rule have to be applied by the same statement.
    pub async fn list_paginated_for(
        pool: &Pool<Postgres>,
        limit: i64,
        cursor: Option<(chrono::DateTime<chrono::Utc>, Uuid)>,
        tenant: Option<&str>,
    ) -> Result<Vec<Product>> {
        Self::list_paginated_scoped(pool, limit, cursor, tenant, None).await
    }

    /// [`Self::list_paginated_for`], narrowed to the products whose slug is in
    /// `slugs` when it is `Some` — what a key confined to products may list.
    /// In the same statement as the page size, for the reason given above.
    pub async fn list_paginated_scoped(
        pool: &Pool<Postgres>,
        limit: i64,
        cursor: Option<(chrono::DateTime<chrono::Utc>, Uuid)>,
        tenant: Option<&str>,
        slugs: Option<&[String]>,
    ) -> Result<Vec<Product>> {
        let mut sql = format!("SELECT {COLUMNS} FROM products");
        let mut clauses: Vec<String> = Vec::new();
        let mut n = 0;
        if cursor.is_some() {
            clauses.push(format!("(created_at, id) < (${}, ${})", n + 1, n + 2));
            n += 2;
        }
        if tenant.is_some() {
            clauses.push(format!("tenant_id = ${}", n + 1));
            n += 1;
        }
        if slugs.is_some() {
            clauses.push(format!("slug = ANY(${})", n + 1));
            n += 1;
        }
        if !clauses.is_empty() {
            sql.push_str(&format!(" WHERE {}", clauses.join(" AND ")));
        }
        sql.push_str(&format!(
            " ORDER BY created_at DESC, id DESC LIMIT ${}",
            n + 1
        ));

        let mut q = sqlx::query_as::<_, Product>(&sql);
        if let Some((ts, id)) = cursor {
            q = q.bind(ts).bind(id);
        }
        if let Some(t) = tenant {
            q = q.bind(t);
        }
        if let Some(s) = slugs {
            q = q.bind(s);
        }
        q = q.bind(limit);
        Ok(q.fetch_all(pool).await?)
    }

    /// Update a product
    /// Persist every field of `product`, `tenant_id` included.
    ///
    /// **It used to omit the owner**, so a caller that changed `tenant_id` and
    /// called this got a successful write that changed nothing — the classic
    /// shape of a partial writer beside a whole struct. Harmless while nothing
    /// could move a product; not harmless once ownership is enforced and a
    /// product created under the wrong tenant would otherwise be stranded
    /// there, invisible to whoever it belongs to, with no delete route either.
    ///
    /// Both callers load the row before writing it back, so the owner is
    /// normally rewritten unchanged.
    pub async fn update(pool: &Pool<Postgres>, product: &Product) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE products
            SET name = $1, description = $2, slug = $3, key_slug = $4, is_active = $5, version = $6, require_gpv = $7, issues_key = $8, tenant_id = $9, updated_at = $10
            WHERE id = $11
            "#,
        )
        .bind(&product.name)
        .bind(&product.description)
        .bind(&product.slug)
        .bind(&product.key_slug)
        .bind(product.is_active)
        .bind(&product.version)
        .bind(product.require_gpv)
        .bind(product.issues_key)
        .bind(&product.tenant_id)
        .bind(product.updated_at)
        .bind(product.id)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Write the fields a product's own key may edit: name, description, key
    /// slug and the GPV requirement. Nothing else.
    ///
    /// **Why not [`Self::update`].** The PATCH route reads the row, changes a
    /// field, and writes it back. `update` writes back EVERY column, so a rename
    /// that read the product a moment before the billing kill-switch turned it
    /// off wrote `is_active = true` over the switch — and left
    /// `deactivated_by_billing` set on a product that was live again. Whether a
    /// product is on, and who owns it, are written by their own statements
    /// ([`Self::set_active`], [`Self::set_tenant`]) and only when asked for.
    pub async fn update_details(pool: &Pool<Postgres>, product: &Product) -> Result<()> {
        sqlx::query(
            "UPDATE products SET name = $1, description = $2, key_slug = $3, require_gpv = $4, \
             updated_at = $5 WHERE id = $6",
        )
        .bind(&product.name)
        .bind(&product.description)
        .bind(&product.key_slug)
        .bind(product.require_gpv)
        .bind(product.updated_at)
        .bind(product.id)
        .execute(pool)
        .await?;
        Ok(())
    }

    /// Switch a product on or off BY HAND.
    ///
    /// Clears `deactivated_by_billing` either way: a person who decides a
    /// product's state has made the decision the billing switch would
    /// otherwise make later. Switched on, the flag would be a lie; switched
    /// off, it would let the next payment bring back a product somebody
    /// retired on purpose.
    pub async fn set_active(pool: &Pool<Postgres>, id: Uuid, active: bool) -> Result<()> {
        sqlx::query(
            "UPDATE products SET is_active = $1, deactivated_by_billing = FALSE, \
             updated_at = NOW() WHERE id = $2",
        )
        .bind(active)
        .bind(id)
        .execute(pool)
        .await?;
        Ok(())
    }

    /// Replace the packages a product's licences may install. By its own
    /// statement, like [`Self::set_active`]: who may write it is narrower than
    /// who may rename the product.
    pub async fn set_packages(pool: &Pool<Postgres>, id: Uuid, packages: &[String]) -> Result<()> {
        sqlx::query("UPDATE products SET packages = $1, updated_at = NOW() WHERE id = $2")
            .bind(packages)
            .bind(id)
            .execute(pool)
            .await?;
        Ok(())
    }

    /// Every package the index serves, with the slugs of the active products
    /// that list it, ordered by package then slug. A switched-off product
    /// opens nothing.
    pub async fn package_owners(pool: &Pool<Postgres>) -> Result<Vec<(String, String)>> {
        let rows = sqlx::query_as(
            "SELECT package, slug FROM products, unnest(packages) AS package \
             WHERE is_active ORDER BY package, slug",
        )
        .fetch_all(pool)
        .await?;
        Ok(rows)
    }

    /// Whether the billing kill-switch is what turned this product off.
    pub async fn is_deactivated_by_billing(pool: &Pool<Postgres>, id: Uuid) -> Result<bool> {
        let row: Option<(bool,)> =
            sqlx::query_as("SELECT deactivated_by_billing FROM products WHERE id = $1")
                .bind(id)
                .fetch_optional(pool)
                .await?;
        Ok(row.map(|r| r.0).unwrap_or(false))
    }

    /// Move a product from one owner to another, only if it is still on
    /// `from_tenant`. Returns whether a row was actually moved.
    ///
    /// Deliberately NOT folded into [`Self::update`], which leaves `tenant_id`
    /// alone: ownership decides who the billing kill-switch deactivates, so an
    /// ordinary "rename this product" edit must not be able to move it. The
    /// `from_tenant` guard makes the call idempotent AND non-destructive — a
    /// product an ISV genuinely owns is never claimed, however often this runs.
    pub async fn reassign_tenant(
        pool: &Pool<Postgres>,
        id: Uuid,
        from_tenant: &str,
        to_tenant: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            r#"
            UPDATE products
            SET tenant_id = $1, updated_at = NOW()
            WHERE id = $2 AND tenant_id = $3
            "#,
        )
        .bind(to_tenant)
        .bind(id)
        .bind(from_tenant)
        .execute(pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// Set a product's owner unconditionally. Returns whether a row changed.
    ///
    /// Unlike [`Self::reassign_tenant`] there is no `from` guard, so this WILL
    /// take a product away from whoever holds it. Reserve it for an operator
    /// acting deliberately on a named product; automated paths should use the
    /// guarded form so a re-run can never claim someone else's catalogue.
    pub async fn set_tenant(pool: &Pool<Postgres>, id: Uuid, to_tenant: &str) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE products SET tenant_id = $1, updated_at = NOW() \
             WHERE id = $2 AND tenant_id <> $1",
        )
        .bind(to_tenant)
        .bind(id)
        .execute(pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// Move EVERY product to `to_tenant`. Returns how many actually moved.
    ///
    /// For the single-tenant deployment where the operator owns the whole
    /// catalogue. `tenant_id <> $1` keeps it idempotent: a second run reports
    /// 0 rather than re-stamping every row and bumping `updated_at`.
    pub async fn reassign_all(pool: &Pool<Postgres>, to_tenant: &str) -> Result<u64> {
        let result = sqlx::query(
            "UPDATE products SET tenant_id = $1, updated_at = NOW() WHERE tenant_id <> $1",
        )
        .bind(to_tenant)
        .execute(pool)
        .await?;

        Ok(result.rows_affected())
    }

    /// Move every product currently owned by `from_tenant`. Returns the count.
    ///
    /// The bulk counterpart of [`Self::reassign_tenant`], for sweeping a whole
    /// catalogue off the default tenant without naming each product.
    pub async fn reassign_all_from(
        pool: &Pool<Postgres>,
        from_tenant: &str,
        to_tenant: &str,
    ) -> Result<u64> {
        let result = sqlx::query(
            "UPDATE products SET tenant_id = $1, updated_at = NOW() WHERE tenant_id = $2",
        )
        .bind(to_tenant)
        .bind(from_tenant)
        .execute(pool)
        .await?;

        Ok(result.rows_affected())
    }

    /// Delete a product, and everything that exists only to describe it.
    ///
    /// **Ask [`ProductRepository::holders`] first.** A licence is evidence of a
    /// sale and is never deleted here, so a product anybody bought cannot go;
    /// the count is what turns that into a sentence the caller can act on
    /// instead of a foreign-key violation.
    ///
    /// What goes with it, in the order the constraints allow: its price
    /// mappings, its store mappings, its published plan schemas, its webhook
    /// endpoints, its plans (whose revisions cascade), then the row. One
    /// transaction — a product half removed is worse than one not removed,
    /// because the halves disagree about whether it is for sale.
    pub async fn delete(pool: &Pool<Postgres>, id: Uuid) -> Result<()> {
        let mut tx = pool.begin().await?;
        // The six retired per-provider mapping tables still carry a NOT NULL
        // foreign key to `products`, so their rows block this delete until the
        // revision that drops the tables runs. They are copied into
        // `provider_price_mappings` and read by nothing; cleared here rather
        // than left, so a rollback to the previous image cannot find a mapping
        // pointing at a product that is gone. This block goes with the tables.
        for retired in [
            "stripe_product_mappings",
            "paddle_product_mappings",
            "flutterwave_product_mappings",
            "paypal_product_mappings",
            "mollie_product_mappings",
            "pawapay_product_mappings",
        ] {
            sqlx::query(&format!(
                "DELETE FROM {retired} WHERE product_id = $1 OR offer_product_id = $1"
            ))
            .bind(id)
            .execute(&mut *tx)
            .await?;
        }
        for statement in [
            "DELETE FROM provider_price_mappings WHERE product_id = $1 OR offer_product_id = $1",
            "DELETE FROM store_product_mappings WHERE product_id = $1",
            "DELETE FROM product_plan_schemas WHERE product_id = $1",
            "DELETE FROM webhook_endpoints WHERE product_id = $1",
            "DELETE FROM plans WHERE product_id = $1",
            "DELETE FROM products WHERE id = $1",
        ] {
            sqlx::query(statement).bind(id).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Everything that would be orphaned, or lost, by deleting this product.
    pub async fn holders(pool: &Pool<Postgres>, id: Uuid) -> Result<ProductHolders> {
        let row: (i64, i64, i64) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM licenses WHERE product_id = $1), \
                    (SELECT COUNT(*) FROM usage_rights WHERE product_id = $1), \
                    (SELECT COUNT(*) FROM checkout_intents \
                       WHERE status IN ('pending', 'open') \
                         AND members @> jsonb_build_array( \
                               jsonb_build_object('product_id', $1::text)))",
        )
        .bind(id)
        .fetch_one(pool)
        .await?;
        Ok(ProductHolders {
            licenses: row.0,
            usage_rights: row.1,
            open_checkouts: row.2,
        })
    }

    /// How many products this tenant already has, for the creation cap.
    pub async fn count_for_tenant(pool: &Pool<Postgres>, tenant_id: &str) -> Result<i64> {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM products WHERE tenant_id = $1")
            .bind(tenant_id)
            .fetch_one(pool)
            .await?;
        Ok(n)
    }
}

/// What still points at a product. Empty means it can go.
///
/// A licence and a usage right are records of something sold; an open checkout
/// is somebody at a payment page right now, and deleting the product under
/// them turns their payment into one the engine cannot resolve — the shape
/// that takes money and delivers nothing.
#[derive(Debug, Default, serde::Serialize, utoipa::ToSchema)]
pub struct ProductHolders {
    pub licenses: i64,
    pub usage_rights: i64,
    pub open_checkouts: i64,
}

impl ProductHolders {
    pub fn is_empty(&self) -> bool {
        self.licenses + self.usage_rights + self.open_checkouts == 0
    }

    /// The counts in words, for the refusal a caller reads.
    pub fn describe(&self) -> String {
        let mut parts = Vec::new();
        for (n, what) in [
            (self.licenses, "licence"),
            (self.usage_rights, "usage right"),
            (self.open_checkouts, "open checkout"),
        ] {
            if n > 0 {
                parts.push(format!("{n} {what}{}", if n == 1 { "" } else { "s" }));
            }
        }
        parts.join(", ")
    }
}
