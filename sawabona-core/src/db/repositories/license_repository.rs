//! License repository for database operations

use crate::error::Result;
use crate::models::{License, LicenseListing};
use sqlx::PgPool;
use sqlx::Pool;
use sqlx::Postgres;
use sqlx::Transaction;
use uuid::Uuid;

/// License repository for CRUD operations
pub struct LicenseRepository;

/// What the two listings select: every licence column, read off `l`, and the
/// plan's slug and name off `pl` (a `LEFT JOIN plans pl`), so a listing shows
/// the plan without a query per row.
const LISTING_COLS: &str = "l.id, l.key_hash, l.tenant_id, l.product_id, l.plan_id, l.status, \
     l.issued_at, l.expires_at, l.max_activations, l.current_activations, l.created_at, \
     l.updated_at, l.environment, l.device_capped, l.scope, l.metadata, l.quantity, \
     pl.slug AS plan_slug, pl.name AS plan_name";

impl LicenseRepository {
    /// Create a new license.
    ///
    /// Generic over the executor so it can run against the pool OR inside a
    /// caller-owned transaction (e.g. the webhook fulfillment txn that also
    /// inserts the pending key and flips the event to `succeeded` atomically —
    /// C1).
    pub async fn create<'e, E>(executor: E, license: &License) -> Result<()>
    where
        E: sqlx::Executor<'e, Database = Postgres>,
    {
        sqlx::query(
            r#"
            INSERT INTO licenses (id, key_hash, tenant_id, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at, environment, device_capped, scope, metadata, quantity)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
            "#,
        )
        .bind(license.id)
        .bind(&license.key_hash)
        .bind(&license.tenant_id)
        .bind(license.product_id)
        .bind(license.plan_id)
        .bind(license.status)
        .bind(license.issued_at)
        .bind(license.expires_at)
        .bind(license.max_activations)
        .bind(license.current_activations)
        .bind(license.created_at)
        .bind(license.updated_at)
        .bind(&license.environment)
        .bind(license.device_capped)
        .bind(&license.scope)
        .bind(sqlx::types::Json(&license.metadata))
        .bind(license.quantity)
        .execute(executor)
        .await?;

        Ok(())
    }

    /// Get a license by ID
    pub async fn get_by_id(pool: &Pool<Postgres>, id: Uuid) -> Result<Option<License>> {
        let license = sqlx::query_as::<_, License>(
            "SELECT id, key_hash, tenant_id, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at, environment, device_capped, scope, metadata, quantity FROM licenses WHERE id = $1"
        )
        .bind(id)
        .fetch_optional(pool)
        .await?;

        Ok(license)
    }

    /// Get a license by the SHA-256 hex hash of its plaintext key.
    ///
    /// Callers that hold the plaintext should hash it via
    /// `License::hash_plaintext` before calling this. The plaintext
    /// is never accepted directly here so no caller can accidentally
    /// log or persist it.
    pub async fn get_by_key_hash(pool: &Pool<Postgres>, key_hash: &str) -> Result<Option<License>> {
        let license = sqlx::query_as::<_, License>(
            "SELECT id, key_hash, tenant_id, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at, environment, device_capped, scope, metadata, quantity FROM licenses WHERE key_hash = $1"
        )
        .bind(key_hash)
        .fetch_optional(pool)
        .await?;

        Ok(license)
    }

    /// Convenience wrapper: hash the plaintext, look up by hash.
    ///
    /// Provided so handlers that already hold the plaintext (because
    /// the customer just presented it in a request) don't have to
    /// import the hash helper. The plaintext stays in the function's
    /// stack frame and is never persisted.
    pub async fn get_by_plaintext_key(
        pool: &Pool<Postgres>,
        plaintext_key: &str,
    ) -> Result<Option<License>> {
        let hash = License::hash_plaintext(plaintext_key);
        Self::get_by_key_hash(pool, &hash).await
    }

    /// Get all licenses
    pub async fn get_all(pool: &Pool<Postgres>) -> Result<Vec<License>> {
        let licenses = sqlx::query_as::<_, License>(
            "SELECT id, key_hash, tenant_id, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at, environment, device_capped, scope, metadata, quantity FROM licenses"
        )
        .fetch_all(pool)
        .await?;

        Ok(licenses)
    }

    /// List licenses with **cursor-based** pagination, optionally filtered by status.
    ///
    /// Ordered by `(created_at DESC, id DESC)`. `id` is the tiebreaker
    /// for rows sharing a `created_at`, which makes the order total and
    /// stable — without it, a cursor pointing at the boundary between
    /// two same-timestamp rows would be ambiguous and could either skip
    /// or duplicate rows on the next page. Newest issuance is page 1.
    ///
    /// `cursor` is `Some((created_at, id))` returned from the previous
    /// page; the row at that boundary is excluded (strict `<`), so the
    /// next page picks up immediately after. `None` returns the first
    /// page.
    ///
    /// `status_filter` is a case-insensitive match against the stored
    /// enum's string form ("active" / "expired" / "suspended" /
    /// "revoked"); unknown values yield an empty page.
    ///
    /// Always scoped to `environment` ("live"/"test") so the management plane
    /// of one environment never lists the other's licenses.
    ///
    /// `tenant_filter` further restricts the listing to a single tenant. The API
    /// handler passes the caller's resolved [`RequestTenantScope`]: `Some(tenant)`
    /// for a tenant-bound API key (so it can only enumerate its own licenses,
    /// never every tenant's), `None` for an unscoped trusted gateway / JWT caller
    /// (which keeps the cross-tenant management view).
    pub async fn list_paginated(
        pool: &Pool<Postgres>,
        environment: &str,
        status_filter: Option<&str>,
        tenant_filter: Option<&str>,
        product_filter: Option<&[Uuid]>,
        limit: i64,
        cursor: Option<(chrono::DateTime<chrono::Utc>, Uuid)>,
    ) -> Result<Vec<LicenseListing>> {
        // The set of predicates varies (status / tenant / cursor are each
        // optional), so the placeholder numbering is computed as conditions are
        // appended rather than enumerated combinatorially. `environment` is
        // always $1; each further optional predicate claims the next $N in the
        // same order it is bound below. The composite cursor compares as a tuple
        // — Postgres supports (a, b) < ($c, $d) in lexicographic order, which
        // matches the strict-less ranking ORDER BY (a DESC, b DESC) defines.
        // The plan's slug and name come from the same query: a listing that
        // fetched each plan would be one query per row.
        let mut sql = format!(
            "SELECT {LISTING_COLS} FROM licenses l LEFT JOIN plans pl ON pl.id = l.plan_id \
             WHERE l.environment = $1"
        );
        let mut n = 1;
        if status_filter.is_some() {
            n += 1;
            sql.push_str(&format!(" AND LOWER(l.status::text) = LOWER(${n})"));
        }
        if tenant_filter.is_some() {
            n += 1;
            sql.push_str(&format!(" AND l.tenant_id = ${n}"));
        }
        if product_filter.is_some() {
            n += 1;
            sql.push_str(&format!(" AND l.product_id = ANY(${n})"));
        }
        if cursor.is_some() {
            let a = n + 1;
            let b = n + 2;
            n += 2;
            sql.push_str(&format!(" AND (l.created_at, l.id) < (${a}, ${b})"));
        }
        let limit_ph = n + 1;
        sql.push_str(&format!(
            " ORDER BY l.created_at DESC, l.id DESC LIMIT ${limit_ph}"
        ));

        let mut q = sqlx::query_as::<_, LicenseListing>(&sql).bind(environment);
        if let Some(s) = status_filter {
            q = q.bind(s);
        }
        if let Some(t) = tenant_filter {
            q = q.bind(t);
        }
        if let Some(p) = product_filter {
            q = q.bind(p);
        }
        if let Some((cur_ts, cur_id)) = cursor {
            q = q.bind(cur_ts).bind(cur_id);
        }
        q = q.bind(limit);

        let licenses = q.fetch_all(pool).await?;
        Ok(licenses)
    }

    /// Total license count, scoped to `environment`, with the same
    /// status-filter semantics as [`list_paginated`]. Optional sanity figure
    /// for clients that want to render "X of Y" — pagination itself does not
    /// need it.
    pub async fn count(
        pool: &Pool<Postgres>,
        environment: &str,
        status_filter: Option<&str>,
        tenant_filter: Option<&str>,
        product_filter: Option<&[Uuid]>,
    ) -> Result<i64> {
        // Same optional-predicate / sequential-placeholder scheme as
        // [`list_paginated`]; `tenant_filter` scopes the figure to one tenant
        // for tenant-bound callers.
        let mut sql = "SELECT COUNT(*) FROM licenses WHERE environment = $1".to_string();
        let mut n = 1;
        if status_filter.is_some() {
            n += 1;
            sql.push_str(&format!(" AND LOWER(status::text) = LOWER(${n})"));
        }
        if tenant_filter.is_some() {
            n += 1;
            sql.push_str(&format!(" AND tenant_id = ${n}"));
        }
        if product_filter.is_some() {
            n += 1;
            sql.push_str(&format!(" AND product_id = ANY(${n})"));
        }

        let mut q = sqlx::query_as::<_, (i64,)>(&sql).bind(environment);
        if let Some(s) = status_filter {
            q = q.bind(s);
        }
        if let Some(t) = tenant_filter {
            q = q.bind(t);
        }
        if let Some(p) = product_filter {
            q = q.bind(p);
        }
        let count: (i64,) = q.fetch_one(pool).await?;
        Ok(count.0)
    }

    /// The licences a vendor ISSUED: every licence on a product that `issuer`
    /// owns (`products.tenant_id`), whoever holds it.
    ///
    /// [`Self::list_paginated`] filters on the HOLDER (`licenses.tenant_id`).
    /// On a sale the holder is the buyer, so a vendor listing its own licences
    /// that way saw only the ones issued to itself and none it had sold. The
    /// two questions are kept apart on purpose: this one never widens what a
    /// holder may see, and that one never answers for a vendor.
    ///
    /// Same order, cursor, status and environment semantics as
    /// [`Self::list_paginated`]; `product_filter` narrows further (a product
    /// key's own products).
    #[allow(clippy::too_many_arguments)]
    pub async fn list_issued_paginated(
        pool: &Pool<Postgres>,
        issuer: &str,
        environment: &str,
        status_filter: Option<&str>,
        usable_only: bool,
        product_filter: Option<&[Uuid]>,
        limit: i64,
        cursor: Option<(chrono::DateTime<chrono::Utc>, Uuid)>,
    ) -> Result<Vec<LicenseListing>> {
        let (mut sql, mut n) = Self::issued_where(
            &format!("SELECT {LISTING_COLS}"),
            true,
            status_filter,
            usable_only,
            product_filter,
        );
        if cursor.is_some() {
            let a = n + 1;
            let b = n + 2;
            n += 2;
            sql.push_str(&format!(" AND (l.created_at, l.id) < (${a}, ${b})"));
        }
        sql.push_str(&format!(
            " ORDER BY l.created_at DESC, l.id DESC LIMIT ${}",
            n + 1
        ));

        let mut q = sqlx::query_as::<_, LicenseListing>(&sql)
            .bind(issuer)
            .bind(environment);
        if let Some(s) = status_filter {
            q = q.bind(s);
        }
        if let Some(p) = product_filter {
            q = q.bind(p);
        }
        if let Some((cur_ts, cur_id)) = cursor {
            q = q.bind(cur_ts).bind(cur_id);
        }
        Ok(q.bind(limit).fetch_all(pool).await?)
    }

    /// How many licences `issuer` issued — the figure [`Self::list_issued_paginated`]
    /// pages through, with the same filters.
    pub async fn count_issued(
        pool: &Pool<Postgres>,
        issuer: &str,
        environment: &str,
        status_filter: Option<&str>,
        usable_only: bool,
        product_filter: Option<&[Uuid]>,
    ) -> Result<i64> {
        let (sql, _) = Self::issued_where(
            "SELECT COUNT(*)",
            false,
            status_filter,
            usable_only,
            product_filter,
        );
        let mut q = sqlx::query_as::<_, (i64,)>(&sql)
            .bind(issuer)
            .bind(environment);
        if let Some(s) = status_filter {
            q = q.bind(s);
        }
        if let Some(p) = product_filter {
            q = q.bind(p);
        }
        Ok(q.fetch_one(pool).await?.0)
    }

    /// The shared FROM/WHERE of the issuer queries: `$1` issuer, `$2`
    /// environment, then the optional filters in order. Returns the SQL and the
    /// last placeholder number used.
    ///
    /// `usable_only` keeps the licences that would validate now: status
    /// active, not past their expiry, on a product that is switched on. The
    /// stored status alone does not say that — nothing rewrites it when the
    /// date passes, and the billing kill-switch stops a product, not its
    /// licences — so a count read off `status=active` billed a vendor for
    /// licences that had stopped working.
    ///
    /// `with_plan` joins the licence's plan as `pl`, for a listing that shows
    /// it; a count has no use for it.
    fn issued_where(
        select: &str,
        with_plan: bool,
        status_filter: Option<&str>,
        usable_only: bool,
        product_filter: Option<&[Uuid]>,
    ) -> (String, usize) {
        let plan_join = if with_plan {
            " LEFT JOIN plans pl ON pl.id = l.plan_id"
        } else {
            ""
        };
        let mut sql = format!(
            "{select} FROM licenses l JOIN products p ON p.id = l.product_id{plan_join} \
             WHERE p.tenant_id = $1 AND l.environment = $2"
        );
        let mut n = 2;
        if usable_only {
            sql.push_str(
                " AND LOWER(l.status::text) = 'active' AND l.expires_at >= NOW() AND p.is_active",
            );
        }
        if status_filter.is_some() {
            n += 1;
            sql.push_str(&format!(" AND LOWER(l.status::text) = LOWER(${n})"));
        }
        if product_filter.is_some() {
            n += 1;
            sql.push_str(&format!(" AND l.product_id = ANY(${n})"));
        }
        (sql, n)
    }

    /// Update a license (status, activations, and key_hash).
    ///
    /// On a key rotation the API handler hashes the new plaintext,
    /// sets `license.key_hash`, and returns the new plaintext to the
    /// caller exactly once.
    pub async fn update(pool: &Pool<Postgres>, license: &License) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE licenses
            SET key_hash = $1, status = $2, current_activations = $3, updated_at = $4
            WHERE id = $5
            "#,
        )
        .bind(&license.key_hash)
        .bind(license.status)
        .bind(license.current_activations)
        .bind(license.updated_at)
        .bind(license.id)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Delete a license
    pub async fn delete(pool: &Pool<Postgres>, id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM licenses WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await?;

        Ok(())
    }

    /// Transaction-aware variant of [`create`].
    pub async fn create_in_tx(tx: &mut Transaction<'_, Postgres>, license: &License) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO licenses (id, key_hash, tenant_id, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at, environment, device_capped, scope, metadata, quantity)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
            "#,
        )
        .bind(license.id)
        .bind(&license.key_hash)
        .bind(&license.tenant_id)
        .bind(license.product_id)
        .bind(license.plan_id)
        .bind(license.status)
        .bind(license.issued_at)
        .bind(license.expires_at)
        .bind(license.max_activations)
        .bind(license.current_activations)
        .bind(license.created_at)
        .bind(license.updated_at)
        .bind(&license.environment)
        // `device_capped` is column/placeholder $14; without this bind sqlx
        // errors on the argument-count mismatch and EVERY transfer 500s.
        .bind(license.device_capped)
        // And `scope`, $15: a transfer that dropped it would hand the buyer
        // the whole product where they had bought a part.
        .bind(&license.scope)
        .bind(sqlx::types::Json(&license.metadata))
        .bind(license.quantity)
        .execute(&mut **tx)
        .await?;

        Ok(())
    }

    /// Transaction-aware variant of [`update`]. Mirrors [`update`]'s
    /// column set (key_hash, status, current_activations, updated_at).
    pub async fn update_in_tx(tx: &mut Transaction<'_, Postgres>, license: &License) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE licenses
            SET key_hash = $1, status = $2, current_activations = $3, updated_at = $4
            WHERE id = $5
            "#,
        )
        .bind(&license.key_hash)
        .bind(license.status)
        .bind(license.current_activations)
        .bind(license.updated_at)
        .bind(license.id)
        .execute(&mut **tx)
        .await?;

        Ok(())
    }

    /// Lock a license row `FOR UPDATE` inside a transaction and return it.
    ///
    /// Column list mirrors [`get_by_id`]. Callers use this to make a
    /// read-check-mutate sequence (e.g. rotate/revoke) atomic: the row stays
    /// locked until the transaction commits or rolls back. Returns `None` when
    /// the row does not exist.
    pub async fn get_by_id_for_update(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
    ) -> Result<Option<License>> {
        let license = sqlx::query_as::<_, License>(
            "SELECT id, key_hash, tenant_id, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at, environment, device_capped, scope, metadata, quantity FROM licenses WHERE id = $1 FOR UPDATE"
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;

        Ok(license)
    }
}

/// The licence-lifecycle acts worth a permanent record.
///
/// Not an exhaustive list of endpoints — a list of things someone later
/// disputes. "You revoked me without notice", "I never transferred this
/// licence", "my key changed by itself" are answerable only if the act was
/// written down when it happened.
pub mod audit_event {
    pub const VALIDATE: &str = "validate";
    pub const ACTIVATE: &str = "activate";
    pub const REVOKE: &str = "revoke";
    pub const ROTATE: &str = "rotate";
    pub const TRANSFER: &str = "transfer";
    /// The licence moved to another plan. Its own verb, not "activate": an
    /// upgrade is a commercial act somebody may have to answer for later.
    pub const PLAN_CHANGE: &str = "plan_change";
    pub const OFFLINE_TOKEN: &str = "offline_token";
    /// A key that resolved to no licence at all — the shape of a key sweep.
    pub const UNKNOWN_KEY: &str = "unknown_key";
    /// The holder freed one of their own seats — the other half of a device
    /// transfer, and the thing a transfer budget is counted from.
    pub const RELEASE: &str = "release";
}

/// What happened, to which licence, at whose hand.
#[derive(Debug, Clone, Default)]
pub struct AuditEntry<'a> {
    pub event: &'a str,
    /// `None` only for [`audit_event::UNKNOWN_KEY`] — nothing was identified.
    pub license_id: Option<Uuid>,
    pub product_id: Option<Uuid>,
    pub tenant_id: &'a str,
    pub succeeded: bool,
    /// The operator or API key that acted. `None` when the holder acted on
    /// their own licence, which is the normal case for a validation.
    pub actor: Option<&'a str>,
    pub ip_address: Option<&'a str>,
    pub user_agent: Option<&'a str>,
    pub error_message: Option<&'a str>,
    /// Act-specific facts: the device transferred, the expiry moved, the
    /// reason given. Never a place for a plaintext key.
    pub details: Option<serde_json::Value>,
    /// First 16 hex characters of the SHA-256 of a key that matched nothing.
    /// Enough to correlate a sweep, far too little to reconstruct a key.
    pub key_fingerprint: Option<&'a str>,
}

/// Write one row of the licence audit trail.
///
/// Deliberately best-effort: an act that succeeded must not be turned into a
/// failure because its audit row could not be written. The error is logged.
pub async fn record_audit(pool: &PgPool, entry: AuditEntry<'_>) {
    let result = sqlx::query(
        "INSERT INTO license_audit_log \
             (id, event, license_id, product_id, tenant_id, succeeded, occurred_at, \
              actor, ip_address, user_agent, error_message, details, key_fingerprint) \
         VALUES ($1, $2, $3, $4, $5, $6, NOW(), $7, $8, $9, $10, $11, $12)",
    )
    .bind(Uuid::new_v4())
    .bind(entry.event)
    .bind(entry.license_id)
    .bind(entry.product_id)
    .bind(entry.tenant_id)
    .bind(entry.succeeded)
    .bind(entry.actor.map(|s| truncate(s, 255)))
    .bind(entry.ip_address)
    // Both are caller-supplied and the columns are bounded, so an over-long
    // value would abort the INSERT — losing the audit row for exactly the
    // request most worth auditing. Truncated on a CHARACTER boundary, because
    // slicing bytes would panic on UTF-8.
    .bind(entry.user_agent.map(|s| truncate(s, 500)))
    .bind(entry.error_message.map(|s| truncate(s, 1000)))
    .bind(entry.details)
    .bind(entry.key_fingerprint.map(|s| truncate(s, 64)))
    .execute(pool)
    .await;

    if let Err(e) = result {
        tracing::error!("Could not record audit event {:?}: {}", entry.event, e);
    }
}

/// Record an audit row inside a transaction, and FAIL if it cannot be written.
///
/// [`record_audit`] logs and continues, which is right for a record nothing
/// depends on. It is wrong for a record something is COUNTED from: the transfer
/// budget is measured by counting successful release rows, so a release whose
/// audit row silently failed to write would be a transfer that happened and
/// does not count against the allowance. Enforcement-relevant events go through
/// this one, in the same transaction as the change they describe.
pub async fn record_audit_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    entry: AuditEntry<'_>,
) -> Result<()> {
    sqlx::query(
        "INSERT INTO license_audit_log \
             (id, event, license_id, product_id, tenant_id, succeeded, occurred_at, \
              actor, ip_address, user_agent, error_message, details, key_fingerprint) \
         VALUES ($1, $2, $3, $4, $5, $6, NOW(), $7, $8, $9, $10, $11, $12)",
    )
    .bind(Uuid::new_v4())
    .bind(entry.event)
    .bind(entry.license_id)
    .bind(entry.product_id)
    .bind(entry.tenant_id)
    .bind(entry.succeeded)
    .bind(entry.actor.map(|s| truncate(s, 255)))
    .bind(entry.ip_address)
    .bind(entry.user_agent.map(|s| truncate(s, 500)))
    .bind(entry.error_message.map(|s| truncate(s, 1000)))
    .bind(entry.details)
    .bind(entry.key_fingerprint.map(|s| truncate(s, 64)))
    .execute(&mut **tx)
    .await?;
    Ok(())
}

/// The same count as [`count_events_since`], read inside a transaction.
///
/// Counting outside the transaction that performs the release is what let two
/// concurrent transfers each read "one used, two allowed" and both commit. Read
/// under the license lock, after it is held, the second caller sees the first.
pub async fn count_events_since_in_tx(
    tx: &mut Transaction<'_, Postgres>,
    license_id: Uuid,
    event: &str,
    since_days: i64,
) -> Result<i64> {
    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM license_audit_log \
          WHERE license_id = $1 AND event = $2 AND succeeded \
            AND occurred_at > NOW() - ($3 || ' days')::interval",
    )
    .bind(license_id)
    .bind(event)
    .bind(since_days.clamp(1, 3650).to_string())
    .fetch_one(&mut **tx)
    .await?;
    Ok(count)
}

/// First 16 hex characters of the SHA-256 of a presented key.
///
/// Recorded ONLY for keys that matched nothing. Long enough that repeated
/// attempts on one key correlate; short enough that the trail cannot be turned
/// into an offline attack on a real key, and the full hash — which IS the
/// stored credential digest — never appears.
pub fn key_fingerprint(presented_key: &str) -> String {
    crate::crypto::primitives::sha256_hex(presented_key.as_bytes())
        .chars()
        .take(16)
        .collect()
}

/// Truncate on a CHARACTER boundary — slicing bytes would panic on UTF-8.
fn truncate(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        return value.to_string();
    }
    value.chars().take(max_chars).collect()
}

/// One recorded act, as a vendor reads it back.
#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct AuditLogEntry {
    pub id: Uuid,
    pub event: String,
    pub license_id: Option<Uuid>,
    pub tenant_id: String,
    pub succeeded: bool,
    pub occurred_at: chrono::DateTime<chrono::Utc>,
    pub actor: Option<String>,
    /// `None` once the retention sweep has redacted it — the row survives, the
    /// identifying field does not.
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub error_message: Option<String>,
    pub details: Option<serde_json::Value>,
    pub key_fingerprint: Option<String>,
}

/// Attempts that resolved to NO licence, newest first — operator scope only.
///
/// Deliberately not in the per-product view. An unresolved key cannot be
/// attributed: the only thing naming a product is the key segment the caller
/// typed, and the caller is precisely the party under suspicion. Showing one
/// vendor a sweep because an attacker wrote their product slug into a made-up
/// key would let anyone inject rows into anyone's audit trail.
///
/// Note when reading counts: a client SDK retries a failed validation, so one
/// human attempt can appear several times.
pub async fn list_unresolved_attempts(pool: &PgPool, limit: i64) -> Result<Vec<AuditLogEntry>> {
    let rows = sqlx::query_as::<_, AuditLogEntry>(
        "SELECT id, event, license_id, tenant_id, succeeded, occurred_at, actor, \
                ip_address, user_agent, error_message, details, key_fingerprint \
           FROM license_audit_log \
          WHERE license_id IS NULL \
          ORDER BY occurred_at DESC \
          LIMIT $1",
    )
    .bind(limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// How many times an event has been recorded for a licence since a cutoff.
///
/// Exists so a transfer budget is counted from the audit trail rather than from
/// a separate counter that could disagree with it. The trail is already the
/// record of what happened; a second tally would be a second truth.
pub async fn count_events_since(
    pool: &PgPool,
    license_id: Uuid,
    event: &str,
    since_days: i64,
) -> Result<i64> {
    let (count,): (i64,) = sqlx::query_as(
        "SELECT COUNT(*) FROM license_audit_log \
          WHERE license_id = $1 AND event = $2 AND succeeded \
            AND occurred_at > NOW() - ($3 || ' days')::interval",
    )
    .bind(license_id)
    .bind(event)
    .bind(since_days.clamp(1, 3650).to_string())
    .fetch_one(pool)
    .await?;
    Ok(count)
}

/// One key, everything tried against it.
#[derive(Debug, Clone, serde::Serialize, sqlx::FromRow)]
pub struct UnresolvedAttemptSummary {
    pub key_fingerprint: Option<String>,
    /// Rows, NOT distinct human attempts — a client SDK retries, so this is
    /// inflated by the retry factor.
    pub attempts: i64,
    /// Minutes in which at least one attempt landed. Retries collapse into one,
    /// so a mistyped key scores 1 however many rows it wrote while someone
    /// grinding for an hour scores 60.
    pub distinct_minutes: i64,
    /// How many source addresses tried this key. The discriminator a per-address
    /// grouping destroys: one key from fifty addresses is the most suspicious
    /// pattern there is, and grouping by address renders it as fifty innocuous
    /// rows of one minute each.
    pub distinct_ips: i64,
    pub first_seen: chrono::DateTime<chrono::Utc>,
    pub last_seen: chrono::DateTime<chrono::Utc>,
}

/// Unresolved attempts grouped by KEY, most persistent first.
///
/// Two things make the raw list unreadable at the scale it is produced, and
/// both are handled here rather than left to the reader.
///
/// Retries: a client SDK retries a failed validation, so four human attempts
/// wrote 56 rows in production. `distinct_minutes` is what a threshold should
/// read; `attempts` stays available but drives nothing.
///
/// Distribution: grouping by (key, address) — the first shape of this query —
/// splits one key tried from many addresses into many small rows, diluting the
/// signal precisely when the attempt is more capable. Grouping by key alone and
/// counting `distinct_ips` inverts that: the distributed case becomes the
/// loudest row rather than the quietest.
pub async fn summarise_unresolved_attempts(
    pool: &PgPool,
    since_hours: i64,
    limit: i64,
) -> Result<Vec<UnresolvedAttemptSummary>> {
    let rows = sqlx::query_as::<_, UnresolvedAttemptSummary>(
        "SELECT key_fingerprint, \
                COUNT(*) AS attempts, \
                COUNT(DISTINCT date_trunc('minute', occurred_at)) AS distinct_minutes, \
                COUNT(DISTINCT ip_address) AS distinct_ips, \
                MIN(occurred_at) AS first_seen, \
                MAX(occurred_at) AS last_seen \
           FROM license_audit_log \
          WHERE license_id IS NULL \
            AND occurred_at > NOW() - ($1 || ' hours')::interval \
          GROUP BY key_fingerprint \
          ORDER BY distinct_ips DESC, distinct_minutes DESC, attempts DESC \
          LIMIT $2",
    )
    .bind(since_hours.clamp(1, 24 * 90).to_string())
    .bind(limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;
    Ok(rows)
}

/// Audit trail for ONE product, newest first.
///
/// Scoped by product rather than offered whole: Sawabona hosts several vendors'
/// catalogues, and one vendor reading another's activation traffic — which
/// licences, from which addresses, how often — would be a disclosure, not a
/// feature.
///
/// Rows with NO licence are excluded: an unresolved key cannot be attributed to
/// a product without trusting the segment the caller typed, and the caller is
/// the party under suspicion. They are read through
/// [`list_unresolved_attempts`] at operator scope instead.
pub async fn list_audit_for_product(
    pool: &PgPool,
    product_id: Uuid,
    limit: i64,
) -> Result<Vec<AuditLogEntry>> {
    let rows = sqlx::query_as::<_, AuditLogEntry>(
        "SELECT a.id, a.event, a.license_id, a.tenant_id, a.succeeded, a.occurred_at, \
                a.actor, a.ip_address, a.user_agent, a.error_message, a.details, \
                a.key_fingerprint \
           FROM license_audit_log a \
           LEFT JOIN licenses l ON l.id = a.license_id \
          WHERE COALESCE(l.product_id, a.product_id) = $1 \
          ORDER BY a.occurred_at DESC \
          LIMIT $2",
    )
    .bind(product_id)
    .bind(limit.clamp(1, 500))
    .fetch_all(pool)
    .await?;
    Ok(rows)
}
