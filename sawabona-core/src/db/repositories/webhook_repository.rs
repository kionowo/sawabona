//! Repositories for outgoing webhooks: endpoint config + the delivery outbox.

use crate::error::Result;
use crate::models::{WebhookDelivery, WebhookEndpoint};
use chrono::{DateTime, Utc};
use sqlx::{Pool, Postgres};
use uuid::Uuid;

const ENDPOINT_COLUMNS: &str =
    "id, product_id, tenant_id, url, secret_encrypted, event_types, is_active, created_at, updated_at";

const DELIVERY_COLUMNS: &str =
    "id, endpoint_id, event_id, event_type, payload, status, attempts, next_attempt_at, last_error, response_status, created_at, updated_at, delivered_at";

/// CRUD + matching for `webhook_endpoints`.
pub struct WebhookEndpointRepository;

impl WebhookEndpointRepository {
    pub async fn create(pool: &Pool<Postgres>, e: &WebhookEndpoint) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO webhook_endpoints
                (id, product_id, tenant_id, url, secret_encrypted, event_types, is_active, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
            "#,
        )
        .bind(e.id)
        .bind(e.product_id)
        .bind(&e.tenant_id)
        .bind(&e.url)
        .bind(&e.secret_encrypted)
        .bind(&e.event_types)
        .bind(e.is_active)
        .bind(e.created_at)
        .bind(e.updated_at)
        .execute(pool)
        .await?;
        Ok(())
    }

    pub async fn get_by_id(pool: &Pool<Postgres>, id: Uuid) -> Result<Option<WebhookEndpoint>> {
        let sql = format!("SELECT {ENDPOINT_COLUMNS} FROM webhook_endpoints WHERE id = $1");
        Ok(sqlx::query_as::<_, WebhookEndpoint>(&sql)
            .bind(id)
            .fetch_optional(pool)
            .await?)
    }

    /// Batch-load endpoints by id in ONE query (C12), returned as a lookup map.
    /// The dispatcher uses this to resolve every due delivery's endpoint per
    /// sweep instead of a per-row round-trip (which serialized the sweep). A
    /// deleted endpoint is simply absent from the map — the caller parks its
    /// orphaned delivery.
    pub async fn get_by_ids(
        pool: &Pool<Postgres>,
        ids: &[Uuid],
    ) -> Result<std::collections::HashMap<Uuid, WebhookEndpoint>> {
        if ids.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        let sql = format!("SELECT {ENDPOINT_COLUMNS} FROM webhook_endpoints WHERE id = ANY($1)");
        let rows = sqlx::query_as::<_, WebhookEndpoint>(&sql)
            .bind(ids)
            .fetch_all(pool)
            .await?;
        Ok(rows.into_iter().map(|e| (e.id, e)).collect())
    }

    pub async fn list_by_product(
        pool: &Pool<Postgres>,
        product_id: Uuid,
    ) -> Result<Vec<WebhookEndpoint>> {
        let sql = format!(
            "SELECT {ENDPOINT_COLUMNS} FROM webhook_endpoints WHERE product_id = $1 ORDER BY created_at DESC"
        );
        Ok(sqlx::query_as::<_, WebhookEndpoint>(&sql)
            .bind(product_id)
            .fetch_all(pool)
            .await?)
    }

    /// Cursor-paginated variant of [`list_by_product`]. Ordered by
    /// `(created_at DESC, id DESC)` — id breaks timestamp ties so the order is
    /// total and the cursor unambiguous. `cursor` is the boundary `(created_at,
    /// id)` of the last row already returned; rows are fetched strictly *before*
    /// it. `limit` bounds the page so a listing can never return the whole table.
    pub async fn list_by_product_paginated(
        pool: &Pool<Postgres>,
        product_id: Uuid,
        limit: i64,
        cursor: Option<(DateTime<Utc>, Uuid)>,
    ) -> Result<Vec<WebhookEndpoint>> {
        let sql = if cursor.is_some() {
            format!(
                "SELECT {ENDPOINT_COLUMNS} FROM webhook_endpoints \
                 WHERE product_id = $1 AND (created_at, id) < ($2, $3) \
                 ORDER BY created_at DESC, id DESC LIMIT $4"
            )
        } else {
            format!(
                "SELECT {ENDPOINT_COLUMNS} FROM webhook_endpoints \
                 WHERE product_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2"
            )
        };
        let mut q = sqlx::query_as::<_, WebhookEndpoint>(&sql).bind(product_id);
        if let Some((ca, id)) = cursor {
            q = q.bind(ca).bind(id);
        }
        Ok(q.bind(limit).fetch_all(pool).await?)
    }

    /// Change what an endpoint is subscribed to, and whether it is active.
    ///
    /// Exists because the alternative was deleting and recreating, and the
    /// signing secret is generated server-side and shown exactly once — so
    /// adding one event type to an existing subscription meant rotating a
    /// production secret and updating every consumer that holds it. A
    /// subscription changing over its life is ordinary; needing a secret
    /// rotation to do it is not.
    ///
    /// `None` leaves a field untouched. An EMPTY `event_types` means "all
    /// events", matching `find_matching`'s cardinality check — it does not mean
    /// "none", so passing one deliberately widens rather than silences.
    pub async fn update_subscription(
        pool: &Pool<Postgres>,
        id: Uuid,
        event_types: Option<&[String]>,
        is_active: Option<bool>,
        url: Option<&str>,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE webhook_endpoints \
                SET event_types = COALESCE($2, event_types), \
                    is_active    = COALESCE($3, is_active), \
                    url          = COALESCE($4, url), \
                    updated_at   = NOW() \
              WHERE id = $1",
        )
        .bind(id)
        .bind(event_types)
        .bind(is_active)
        .bind(url)
        .execute(pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Replace an endpoint's stored secret ciphertext, only if it is still
    /// `expected`. Returns whether it was replaced.
    pub async fn replace_secret_if_unchanged(
        pool: &Pool<Postgres>,
        id: Uuid,
        expected: &str,
        replacement: &str,
    ) -> Result<bool> {
        let r = sqlx::query(
            "UPDATE webhook_endpoints SET secret_encrypted = $3, updated_at = NOW() \
             WHERE id = $1 AND secret_encrypted = $2",
        )
        .bind(id)
        .bind(expected)
        .bind(replacement)
        .execute(pool)
        .await?;
        Ok(r.rows_affected() == 1)
    }

    pub async fn delete(pool: &Pool<Postgres>, id: Uuid) -> Result<bool> {
        let r = sqlx::query("DELETE FROM webhook_endpoints WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await?;
        Ok(r.rows_affected() > 0)
    }

    /// Remove the endpoint pointing at a destination, by that destination.
    ///
    /// **An id is not what a caller knows.** A gateway holds its own intake
    /// URL and nothing else, so deleting its endpoint — to rotate the signing
    /// secret, which the engine has no way to change in place — meant listing
    /// the product's endpoints first and matching the url by hand. Returns how
    /// many went: one, normally, and zero when there was nothing there.
    pub async fn delete_by_url(pool: &Pool<Postgres>, product_id: Uuid, url: &str) -> Result<u64> {
        let r = sqlx::query("DELETE FROM webhook_endpoints WHERE product_id = $1 AND url = $2")
            .bind(product_id)
            .bind(url)
            .execute(pool)
            .await?;
        Ok(r.rows_affected())
    }

    /// Endpoints that should receive an event for `(product_id, tenant_id,
    /// event_type)`: active, product matches, tenant filter is NULL (all) or
    /// equal, and the event-type filter is empty (all) or contains the type.
    pub async fn find_matching<'e, E: sqlx::Executor<'e, Database = Postgres>>(
        executor: E,
        product_id: Uuid,
        tenant_id: &str,
        event_type: &str,
    ) -> Result<Vec<WebhookEndpoint>> {
        let sql = format!(
            "SELECT {ENDPOINT_COLUMNS} FROM webhook_endpoints \
             WHERE is_active = true AND product_id = $1 \
               AND (tenant_id IS NULL OR tenant_id = $2) \
               AND (cardinality(event_types) = 0 OR $3 = ANY(event_types))"
        );
        Ok(sqlx::query_as::<_, WebhookEndpoint>(&sql)
            .bind(product_id)
            .bind(tenant_id)
            .bind(event_type)
            .fetch_all(executor)
            .await?)
    }
}

/// The durable delivery outbox.
pub struct WebhookDeliveryRepository;

impl WebhookDeliveryRepository {
    /// Insert one outbox row (status `pending`, due immediately).
    pub async fn enqueue(pool: &Pool<Postgres>, d: &WebhookDelivery) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO webhook_deliveries
                (id, endpoint_id, event_id, event_type, payload, status, attempts, next_attempt_at, last_error, response_status, created_at, updated_at, delivered_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            "#,
        )
        .bind(d.id)
        .bind(d.endpoint_id)
        .bind(d.event_id)
        .bind(&d.event_type)
        .bind(&d.payload)
        .bind(&d.status)
        .bind(d.attempts)
        .bind(d.next_attempt_at)
        .bind(&d.last_error)
        .bind(d.response_status)
        .bind(d.created_at)
        .bind(d.updated_at)
        .bind(d.delivered_at)
        .execute(pool)
        .await?;
        Ok(())
    }

    /// Batch-insert a whole event fan-out in ONE transaction (C17).
    ///
    /// All deliveries for one logical event (sharing its `event_id`) are inserted
    /// atomically — a mid-fan-out failure rolls back the entire batch rather than
    /// leaving some subscribers enqueued and the rest dropped. Chunked to stay
    /// under Postgres's bind-parameter ceiling; the surrounding transaction keeps
    /// the whole fan-out all-or-nothing.
    pub async fn enqueue_batch(
        pool: &Pool<Postgres>,
        deliveries: &[WebhookDelivery],
    ) -> Result<()> {
        let mut tx = pool.begin().await?;
        Self::enqueue_batch_in_tx(&mut tx, deliveries).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn enqueue_batch_in_tx(
        tx: &mut sqlx::Transaction<'_, Postgres>,
        deliveries: &[WebhookDelivery],
    ) -> Result<()> {
        if deliveries.is_empty() {
            return Ok(());
        }
        // 13 bind params per row; keep well under the 65535 ceiling.
        const CHUNK: usize = 1000;
        for chunk in deliveries.chunks(CHUNK) {
            let mut qb = sqlx::QueryBuilder::<Postgres>::new(
                "INSERT INTO webhook_deliveries \
                 (id, endpoint_id, event_id, event_type, payload, status, attempts, next_attempt_at, last_error, response_status, created_at, updated_at, delivered_at) ",
            );
            qb.push_values(chunk, |mut b, d| {
                b.push_bind(d.id)
                    .push_bind(d.endpoint_id)
                    .push_bind(d.event_id)
                    .push_bind(&d.event_type)
                    .push_bind(&d.payload)
                    .push_bind(&d.status)
                    .push_bind(d.attempts)
                    .push_bind(d.next_attempt_at)
                    .push_bind(&d.last_error)
                    .push_bind(d.response_status)
                    .push_bind(d.created_at)
                    .push_bind(d.updated_at)
                    .push_bind(d.delivered_at);
            });
            qb.build().execute(&mut **tx).await?;
        }
        Ok(())
    }

    /// Atomically CLAIM up to `limit` due deliveries for `worker_id` (C9).
    ///
    /// A single `UPDATE … WHERE id IN (SELECT … FOR UPDATE SKIP LOCKED)` stamps
    /// a `locked_by`/`locked_until` lease and returns the claimed rows, so two
    /// replicas never claim the same delivery. Rows whose lease is unset or
    /// expired are (re-)claimable — an owner that crashed mid-delivery is
    /// recovered once `locked_until` passes.
    pub async fn claim_due(
        pool: &Pool<Postgres>,
        limit: i64,
        worker_id: Uuid,
        lease_secs: i64,
    ) -> Result<Vec<WebhookDelivery>> {
        let sql = format!(
            "UPDATE webhook_deliveries \
             SET locked_by = $2, locked_until = NOW() + make_interval(secs => $3) \
             WHERE id IN ( \
                SELECT id FROM webhook_deliveries \
                WHERE status = 'pending' AND next_attempt_at <= NOW() \
                  AND (locked_until IS NULL OR locked_until < NOW()) \
                ORDER BY next_attempt_at ASC \
                LIMIT $1 \
                FOR UPDATE SKIP LOCKED \
             ) \
             RETURNING {DELIVERY_COLUMNS}"
        );
        Ok(sqlx::query_as::<_, WebhookDelivery>(&sql)
            .bind(limit)
            .bind(worker_id)
            .bind(lease_secs.max(1) as f64)
            .fetch_all(pool)
            .await?)
    }

    /// Mark a delivery acknowledged (2xx). Only the LEASE OWNER may finalize
    /// (`AND locked_by = $3`), and the lease is cleared (C9).
    ///
    /// Returns `true` when a row was actually updated. `false` means ownership
    /// was lost (the lease expired and another worker re-claimed the row) — the
    /// caller must log it and must NOT treat the delivery as its own finalized.
    pub async fn mark_delivered(
        pool: &Pool<Postgres>,
        id: Uuid,
        response_status: i32,
        worker_id: Uuid,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE webhook_deliveries \
             SET status = 'delivered', attempts = attempts + 1, response_status = $2, \
                 last_error = NULL, delivered_at = NOW(), updated_at = NOW(), \
                 locked_by = NULL, locked_until = NULL \
             WHERE id = $1 AND locked_by = $3",
        )
        .bind(id)
        .bind(response_status)
        .bind(worker_id)
        .execute(pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Record a failed attempt (owner-gated, C9). `dead = true` parks the row
    /// terminally; otherwise it returns to `pending`, due at `next_at`, with the
    /// lease released so any worker can re-claim it after `next_at`.
    ///
    /// Returns `true` when a row was actually updated. `false` means ownership
    /// was lost (lease expired, row re-claimed) — the caller must log it.
    pub async fn mark_failed(
        pool: &Pool<Postgres>,
        id: Uuid,
        next_at: DateTime<Utc>,
        last_error: &str,
        response_status: Option<i32>,
        dead: bool,
        worker_id: Uuid,
    ) -> Result<bool> {
        let status = if dead { "dead" } else { "pending" };
        let result = sqlx::query(
            "UPDATE webhook_deliveries \
             SET status = $2, attempts = attempts + 1, next_attempt_at = $3, \
                 last_error = $4, response_status = $5, updated_at = NOW(), \
                 locked_by = NULL, locked_until = NULL \
             WHERE id = $1 AND locked_by = $6",
        )
        .bind(id)
        .bind(status)
        .bind(next_at)
        .bind(last_error)
        .bind(response_status)
        .bind(worker_id)
        .execute(pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Extend the lease on a delivery this worker still owns (C9).
    ///
    /// `UPDATE … SET locked_until = NOW()+lease WHERE id=$1 AND locked_by=$2`.
    /// Returns `true` when the row was renewed, `false` when ownership was lost
    /// (the lease already expired and another worker re-claimed it). The
    /// per-delivery renewal loop calls this while the task is queued on the
    /// concurrency semaphore AND in flight, so a row is never reclaimed out from
    /// under an in-progress delivery (which would double-POST). On `false` the
    /// caller aborts the attempt.
    pub async fn renew_lease(
        pool: &Pool<Postgres>,
        id: Uuid,
        worker_id: Uuid,
        lease_secs: i64,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE webhook_deliveries \
             SET locked_until = NOW() + make_interval(secs => $3) \
             WHERE id = $1 AND locked_by = $2",
        )
        .bind(id)
        .bind(worker_id)
        .bind(lease_secs.max(1) as f64)
        .execute(pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn get_by_id(pool: &Pool<Postgres>, id: Uuid) -> Result<Option<WebhookDelivery>> {
        let sql = format!("SELECT {DELIVERY_COLUMNS} FROM webhook_deliveries WHERE id = $1");
        Ok(sqlx::query_as::<_, WebhookDelivery>(&sql)
            .bind(id)
            .fetch_optional(pool)
            .await?)
    }

    /// Count deliveries for an event, grouped check by status — used by tests
    /// and observability ("how many of this event's fan-out are delivered?").
    pub async fn count_for_event_with_status(
        pool: &Pool<Postgres>,
        event_id: Uuid,
        status: &str,
    ) -> Result<i64> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM webhook_deliveries WHERE event_id = $1 AND status = $2",
        )
        .bind(event_id)
        .bind(status)
        .fetch_one(pool)
        .await?;
        Ok(n)
    }
}
