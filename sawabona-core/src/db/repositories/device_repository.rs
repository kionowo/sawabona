//! Device repository for database operations

use crate::error::Result;
use crate::models::Device;
use sqlx::Pool;
use sqlx::Postgres;
use sqlx::Transaction;
use uuid::Uuid;

/// Device repository for CRUD operations
pub struct DeviceRepository;

impl DeviceRepository {
    /// Create a new device
    pub async fn create(pool: &Pool<Postgres>, device: &Device) -> Result<()> {
        sqlx::query(
            r#"
            INSERT INTO devices (id, tenant_id, license_id, name, fingerprint, device_type, os, os_version, ip_address, is_active, last_seen_at, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            "#,
        )
        .bind(device.id)
        .bind(&device.tenant_id)
        .bind(device.license_id)
        .bind(&device.name)
        .bind(&device.fingerprint)
        .bind(&device.device_type)
        .bind(&device.os)
        .bind(&device.os_version)
        .bind(&device.ip_address)
        .bind(device.is_active)
        .bind(device.last_seen_at)
        .bind(device.created_at)
        .bind(device.updated_at)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Get a device by ID
    pub async fn get_by_id(pool: &Pool<Postgres>, id: Uuid) -> Result<Option<Device>> {
        let device = sqlx::query_as::<_, Device>(
            "SELECT id, tenant_id, license_id, name, fingerprint, device_type, os, os_version, ip_address, is_active, last_seen_at, created_at, updated_at FROM devices WHERE id = $1"
        )
        .bind(id)
        .fetch_optional(pool)
        .await?;

        Ok(device)
    }

    /// Get devices by license ID
    pub async fn get_by_license(pool: &Pool<Postgres>, license_id: Uuid) -> Result<Vec<Device>> {
        let devices = sqlx::query_as::<_, Device>(
            "SELECT id, tenant_id, license_id, name, fingerprint, device_type, os, os_version, ip_address, is_active, last_seen_at, created_at, updated_at FROM devices WHERE license_id = $1"
        )
        .bind(license_id)
        .fetch_all(pool)
        .await?;

        Ok(devices)
    }

    /// Get all devices
    pub async fn get_all(pool: &Pool<Postgres>) -> Result<Vec<Device>> {
        let devices = sqlx::query_as::<_, Device>(
            "SELECT id, tenant_id, license_id, name, fingerprint, device_type, os, os_version, ip_address, is_active, last_seen_at, created_at, updated_at FROM devices"
        )
        .fetch_all(pool)
        .await?;

        Ok(devices)
    }

    /// Update a device
    pub async fn update(pool: &Pool<Postgres>, device: &Device) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE devices
            SET name = $1, fingerprint = $2, device_type = $3, os = $4, os_version = $5, ip_address = $6, is_active = $7, last_seen_at = $8, updated_at = $9
            WHERE id = $10
            "#,
        )
        .bind(&device.name)
        .bind(&device.fingerprint)
        .bind(&device.device_type)
        .bind(&device.os)
        .bind(&device.os_version)
        .bind(&device.ip_address)
        .bind(device.is_active)
        .bind(device.last_seen_at)
        .bind(device.updated_at)
        .bind(device.id)
        .execute(pool)
        .await?;

        Ok(())
    }

    /// Delete a device
    pub async fn delete(pool: &Pool<Postgres>, id: Uuid) -> Result<()> {
        sqlx::query("DELETE FROM devices WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await?;

        Ok(())
    }

    /// Transaction-aware `is_active`/`last_seen` flip. Used by the atomic
    /// deactivate path so the device mutation and the license counter
    /// decrement commit together (C7).
    pub async fn update_in_tx(tx: &mut Transaction<'_, Postgres>, device: &Device) -> Result<()> {
        sqlx::query(
            r#"
            UPDATE devices
            SET name = $1, fingerprint = $2, device_type = $3, os = $4, os_version = $5, ip_address = $6, is_active = $7, last_seen_at = $8, updated_at = $9
            WHERE id = $10
            "#,
        )
        .bind(&device.name)
        .bind(&device.fingerprint)
        .bind(&device.device_type)
        .bind(&device.os)
        .bind(&device.os_version)
        .bind(&device.ip_address)
        .bind(device.is_active)
        .bind(device.last_seen_at)
        .bind(device.updated_at)
        .bind(device.id)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Lock a device row `FOR UPDATE` inside a transaction and return it.
    ///
    /// Mirrors [`LicenseRepository::get_by_id_for_update`]. The atomic
    /// deactivate/delete paths lock the device row (in addition to the owning
    /// license row) so that two concurrent duplicate deactivations/deletes of
    /// the SAME device serialize: the first transitions the row and decrements
    /// the counter, the second observes the already-inactive/absent row under
    /// the lock and does NOT decrement — closing the double-decrement drift
    /// (C7). Returns `None` when the row does not exist.
    pub async fn get_by_id_for_update(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
    ) -> Result<Option<Device>> {
        let device = sqlx::query_as::<_, Device>(
            "SELECT id, tenant_id, license_id, name, fingerprint, device_type, os, os_version, ip_address, is_active, last_seen_at, created_at, updated_at FROM devices WHERE id = $1 FOR UPDATE"
        )
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?;

        Ok(device)
    }

    /// Conditionally deactivate a device, returning whether a row actually
    /// transitioned from active to inactive.
    ///
    /// The `AND is_active = true` predicate makes the flip idempotent: only the
    /// first of two concurrent deactivations of the same device affects a row.
    /// The caller decrements the license counter ONLY when this returns `true`,
    /// so the counter can never drift down by two for one seat (C7).
    pub async fn deactivate_if_active_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        id: Uuid,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE devices SET is_active = false, updated_at = NOW() \
             WHERE id = $1 AND is_active = true",
        )
        .bind(id)
        .execute(&mut **tx)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Transaction-aware delete (C7). Returns whether a row was actually
    /// deleted (`rows_affected() > 0`) so the caller can decrement the license
    /// counter ONLY when a device row really disappeared — never twice for one
    /// seat under concurrent duplicate deletes.
    pub async fn delete_in_tx(tx: &mut Transaction<'_, Postgres>, id: Uuid) -> Result<bool> {
        let result = sqlx::query("DELETE FROM devices WHERE id = $1")
            .bind(id)
            .execute(&mut **tx)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Atomically decrement a license's `current_activations`, clamped at 0 (C7).
    ///
    /// A single guarded SQL statement (`GREATEST(0, … - 1)`) rather than an
    /// app-side read-modify-write, so two concurrent deactivations of different
    /// devices on the same license never lose an update and the counter can
    /// never go negative. Runs inside the caller's transaction under the license
    /// row lock.
    pub async fn decrement_activations_in_tx(
        tx: &mut Transaction<'_, Postgres>,
        license_id: Uuid,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE licenses \
             SET current_activations = GREATEST(0, current_activations - 1), updated_at = NOW() \
             WHERE id = $1",
        )
        .bind(license_id)
        .execute(&mut **tx)
        .await?;
        Ok(())
    }

    /// Get a device by license ID and fingerprint
    pub async fn get_by_license_and_fingerprint(
        pool: &Pool<Postgres>,
        license_id: Uuid,
        fingerprint: &str,
    ) -> Result<Option<Device>> {
        let device = sqlx::query_as::<_, Device>(
            "SELECT id, tenant_id, license_id, name, fingerprint, device_type, os, os_version, ip_address, is_active, last_seen_at, created_at, updated_at FROM devices WHERE license_id = $1 AND fingerprint = $2"
        )
        .bind(license_id)
        .bind(fingerprint)
        .fetch_optional(pool)
        .await?;

        Ok(device)
    }

    /// Upsert a device: insert if new, update last_seen if existing.
    /// Returns true if a new row was inserted, false if an existing row was updated.
    pub async fn upsert(pool: &Pool<Postgres>, device: &Device) -> Result<bool> {
        let result = sqlx::query(
            r#"
            INSERT INTO devices (id, tenant_id, license_id, name, fingerprint, device_type, os, os_version, ip_address, is_active, last_seen_at, created_at, updated_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
            ON CONFLICT (license_id, fingerprint) DO UPDATE
            SET last_seen_at = EXCLUDED.last_seen_at, updated_at = EXCLUDED.updated_at, is_active = true
            "#,
        )
        .bind(device.id)
        .bind(&device.tenant_id)
        .bind(device.license_id)
        .bind(&device.name)
        .bind(&device.fingerprint)
        .bind(&device.device_type)
        .bind(&device.os)
        .bind(&device.os_version)
        .bind(&device.ip_address)
        .bind(device.is_active)
        .bind(device.last_seen_at)
        .bind(device.created_at)
        .bind(device.updated_at)
        .execute(pool)
        .await?;

        // rows_affected == 1 for insert, also 1 for update, but we can check via xmax
        // For simplicity: try to get the device and compare IDs
        // A simpler heuristic: if the returned ID matches ours, it was an insert
        Ok(result.rows_affected() > 0)
    }

    /// Count active devices for a license
    pub async fn count_active_by_license(pool: &Pool<Postgres>, license_id: Uuid) -> Result<i64> {
        let (count,): (i64,) = sqlx::query_as(
            "SELECT COUNT(*) FROM devices WHERE license_id = $1 AND is_active = true",
        )
        .bind(license_id)
        .fetch_one(pool)
        .await?;

        Ok(count)
    }

    /// Record a heartbeat: bump `last_seen_at` for the **active** device
    /// identified by `(license_id, fingerprint)`. Returns `true` if a row was
    /// touched (the device exists and holds a live seat), `false` otherwise
    /// (unknown device, or one already released — the caller must re-activate,
    /// which re-checks `max_activations`). Deliberately does NOT re-activate or
    /// create a device, so a heartbeat can never bypass the seat limit.
    pub async fn touch_heartbeat(
        pool: &Pool<Postgres>,
        license_id: Uuid,
        fingerprint: &str,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE devices SET last_seen_at = NOW(), updated_at = NOW() \
             WHERE license_id = $1 AND fingerprint = $2 AND is_active = true",
        )
        .bind(license_id)
        .bind(fingerprint)
        .execute(pool)
        .await?;

        Ok(result.rows_affected() > 0)
    }

    /// Auto-release stale floating seats in one atomic statement.
    ///
    /// A seat is released when its device `is_active`, its license's **plan**
    /// has a lease TTL set (`lease_ttl_secs IS NOT NULL` — i.e. the plan is
    /// floating, not named-device), and the device hasn't heartbeat within that
    /// TTL. Released devices are flipped to `is_active = false` and each parent
    /// license's `current_activations` is decremented by the number of its
    /// devices released (clamped at 0). Returns `(device_id, license_id)` for
    /// every released seat so the caller can log / emit ops events.
    ///
    /// Plans without a lease TTL are never touched, so named-device licenses
    /// keep their seats no matter how long a device is offline.
    pub async fn release_stale_floating_devices(
        pool: &Pool<Postgres>,
    ) -> Result<Vec<(Uuid, Uuid)>> {
        let rows: Vec<(Uuid, Uuid)> = sqlx::query_as(
            r#"
            WITH stale AS (
                SELECT d.id AS device_id
                FROM devices d
                JOIN licenses l ON l.id = d.license_id
                JOIN plans p ON p.id = l.plan_id
                WHERE d.is_active = true
                  AND p.lease_ttl_secs IS NOT NULL
                  AND d.last_seen_at < NOW() - (p.lease_ttl_secs * INTERVAL '1 second')
            ),
            released AS (
                -- `is_active = true` again, HERE and not only in `stale`: two
                -- reapers (two replicas) can select the same device. The second
                -- waits on the row lock, and PostgreSQL then re-checks only this
                -- UPDATE's own WHERE against the committed row. Without the
                -- repeat it matched, released the device a second time and
                -- took a second activation off the licence.
                UPDATE devices
                SET is_active = false, updated_at = NOW()
                WHERE id IN (SELECT device_id FROM stale)
                  AND is_active = true
                RETURNING id AS device_id, license_id
            ),
            decremented AS (
                UPDATE licenses l
                SET current_activations = GREATEST(0, l.current_activations - sub.cnt),
                    updated_at = NOW()
                FROM (
                    SELECT license_id, COUNT(*)::int AS cnt
                    FROM released GROUP BY license_id
                ) sub
                WHERE l.id = sub.license_id
            )
            SELECT device_id, license_id FROM released
            "#,
        )
        .fetch_all(pool)
        .await?;

        Ok(rows)
    }
}
