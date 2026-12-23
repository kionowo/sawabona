//! Device management handlers

use actix_web::{web, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::auth::enforce_license_ownership;
use crate::middleware::tenant::enforce_tenant_ownership;
use crate::state::AppState;
use sawabona_core::db::{DeviceRepository, LicenseRepository};

/// Device response
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct DeviceResponse {
    pub id: Uuid,
    pub license_id: Uuid,
    pub name: String,
    pub fingerprint: String,
    pub device_type: String,
    pub os: Option<String>,
    pub os_version: Option<String>,
    pub is_active: bool,
    pub last_seen_at: String,
    pub created_at: String,
}

/// List devices for a license
#[utoipa::path(
    get,
    path = "/api/v1/licenses/{license_id}/devices",
    responses(
        (status = 200, description = "Devices listed", body = Vec<DeviceResponse>),
        (status = 404, description = "License not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn list_devices(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let license_id = path.into_inner();

    // Verify license exists and the caller's tenant owns it before listing its
    // devices (fingerprints / IPs).
    let license = LicenseRepository::get_by_id(state.db(), license_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", license_id)))?;
    enforce_tenant_ownership(&http_req, &license.tenant_id)?;
    crate::middleware::auth::enforce_license_environment(&http_req, &license.environment)?;
    crate::middleware::enforce_product_scope(&http_req, state.get_ref(), license.product_id)
        .await?;
    // A license token may only list its OWN license's devices.
    enforce_license_ownership(&http_req, &license_id)?;
    // A licence token must name the licence's CURRENT key, and the licence
    // must be usable: a token minted before a rotation, or for a revoked
    // licence, does not get the device list.
    crate::middleware::auth::enforce_license_credential(&http_req, &license)?;

    devices_response(&state, license_id).await
}

/// The devices of one licence, once the caller has been authorised.
///
/// One query for both views: the holder's route and the issuer's
/// (`GET /api/v1/issuer/licenses/{id}/devices`) differ in who may ask and in
/// how much of each device they are shown, never in which devices.
pub(crate) async fn devices_of_license(
    state: &web::Data<AppState>,
    license_id: Uuid,
) -> Result<Vec<sawabona_core::models::Device>, ApiError> {
    DeviceRepository::get_by_license(state.db(), license_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))
}

/// The holder's view: everything it registered about its own machines.
async fn devices_response(
    state: &web::Data<AppState>,
    license_id: Uuid,
) -> Result<HttpResponse, ApiError> {
    let response: Vec<DeviceResponse> = devices_of_license(state, license_id)
        .await?
        .into_iter()
        .map(|d| DeviceResponse {
            id: d.id,
            license_id: d.license_id,
            name: d.name,
            fingerprint: d.fingerprint,
            device_type: d.device_type,
            os: d.os,
            os_version: d.os_version,
            is_active: d.is_active,
            last_seen_at: d.last_seen_at.to_rfc3339(),
            created_at: d.created_at.to_rfc3339(),
        })
        .collect();

    Ok(HttpResponse::Ok().json(response))
}

/// A device as the VENDOR of the licence sees it — its buyer's machine.
///
/// **Data minimisation.** The vendor needs to know how many machines a licence
/// it sold is on, of what kind, and whether they are still in use. It does not
/// need to know who or which: the device `name` is free text, often a person's
/// name or a hostname; the raw `fingerprint` identifies the hardware; the OS
/// version and the IP address narrow it further. None of those is returned,
/// and the two dates are cut to the day.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct IssuerDeviceResponse {
    pub id: Uuid,
    pub license_id: Uuid,
    /// An opaque reference to the machine, stable for one vendor: the first
    /// 16 hex characters of SHA-256(`issuer` + ":" + fingerprint). The vendor
    /// can tell devices apart and count them; two vendors get different
    /// references for the same machine, so they cannot correlate it.
    pub device_ref: String,
    pub device_type: String,
    pub os: Option<String>,
    pub is_active: bool,
    /// The day the device was last seen, `YYYY-MM-DD` (UTC).
    pub last_seen_at: String,
    /// The day the device was registered, `YYYY-MM-DD` (UTC).
    pub created_at: String,
}

/// The per-issuer opaque reference of a device fingerprint.
pub(crate) fn issuer_device_ref(issuer: &str, fingerprint: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(issuer.as_bytes());
    h.update(b":");
    h.update(fingerprint.as_bytes());
    hex::encode(h.finalize())[..16].to_string()
}

impl IssuerDeviceResponse {
    pub(crate) fn from_device(issuer: &str, d: sawabona_core::models::Device) -> Self {
        Self {
            id: d.id,
            license_id: d.license_id,
            device_ref: issuer_device_ref(issuer, &d.fingerprint),
            device_type: d.device_type,
            os: d.os,
            is_active: d.is_active,
            last_seen_at: d.last_seen_at.format("%Y-%m-%d").to_string(),
            created_at: d.created_at.format("%Y-%m-%d").to_string(),
        }
    }
}

#[cfg(test)]
mod issuer_view_tests {
    use super::issuer_device_ref;

    #[test]
    fn the_reference_is_stable_per_issuer_and_differs_between_issuers() {
        let a = issuer_device_ref("vendor-a", "fp-1");
        assert_eq!(a, issuer_device_ref("vendor-a", "fp-1"));
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, issuer_device_ref("vendor-b", "fp-1"));
        assert_ne!(a, issuer_device_ref("vendor-a", "fp-2"));
        // The separator keeps `ab` + `c` apart from `a` + `bc`.
        assert_ne!(issuer_device_ref("ab", "c"), issuer_device_ref("a", "bc"));
    }
}

/// Deactivate a device
#[utoipa::path(
    post,
    path = "/api/v1/devices/{id}/deactivate",
    responses(
        (status = 200, description = "Device deactivated"),
        (status = 404, description = "Device not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn deactivate_device(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let device_id = path.into_inner();

    // Ownership is enforced from a pre-lock read (cheap, read-only). The
    // decrement-affecting decision, however, is made ENTIRELY from the row
    // locked inside the transaction — never from this snapshot — so two
    // concurrent duplicate deactivations of the same device cannot both pass
    // an is_active gate and both decrement (C7 double-decrement drift).
    let device = DeviceRepository::get_by_id(state.db(), device_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("Device {} not found", device_id)))?;

    // A tenant-bound key may only touch its own tenant's devices.
    enforce_tenant_ownership(&http_req, &device.tenant_id)?;
    crate::middleware::enforce_product_scope_of_license(
        &http_req,
        state.get_ref(),
        device.license_id,
    )
    .await?;
    // A license token may only touch devices of its OWN license.
    enforce_license_ownership(&http_req, &device.license_id)?;

    // No budget: this is the ADMIN path. An operator releasing a device on a
    // customer's behalf is not spending that customer's transfer allowance.
    release_device_locked(&state, &device, None).await
}

/// Flip a device inactive and give its seat back, under the canonical locks.
///
/// Extracted so the admin path and the self-service path share ONE
/// implementation. The lock ordering below is not incidental — it is the fix
/// for a reproducible deadlock — and a second copy of it would drift from this
/// one the first time either was touched.
/// A self-service release must charge the allowance, and record itself.
///
/// **It carries no limit.** The allowance belongs to the plan the licence is on
/// AT THE MOMENT OF THE RELEASE, and a limit read before the transaction is a
/// limit that can change underneath: a licence moved to another plan between
/// the lookup and the lock had the old plan's allowance enforced. The limit,
/// the product and the tenant are all derived from the licence row locked
/// inside the transaction.
///
/// The count and the successful record live there too. They used to sit either
/// side of it, so two releases on two devices of one licence both read the same
/// "used" figure and both committed.
pub(crate) struct TransferBudget<'a> {
    pub window_days: i64,
    pub ip_address: &'a str,
}

pub(crate) async fn release_device_locked(
    state: &web::Data<AppState>,
    device: &sawabona_core::models::Device,
    budget: Option<TransferBudget<'_>>,
) -> Result<HttpResponse, ApiError> {
    use sawabona_core::db::repositories::license_repository as audit;
    use sawabona_core::db::repositories::PlanRepository;
    let device_id = device.id;

    // C7 + lock order: flip the device AND decrement the license counter
    // atomically, under a FOR UPDATE lock on BOTH the owning license row and the
    // device row. Locks are acquired in a SINGLE canonical order across every
    // device/license workflow — LICENSE first, DEVICE second — matching the
    // `validate` path (which locks the license row then mutates devices under
    // it). The reverse order (device then license) would reproduce an ABBA
    // deadlock against `validate`. The decrement decision is
    // still made ENTIRELY from the row locked inside the transaction. Every DB
    // error propagates (no swallowed `let _ =`).
    let mut tx = state
        .db()
        .begin()
        .await
        .map_err(|e| ApiError::InternalServerError(format!("tx begin: {e}")))?;

    // Lock the owning license row FIRST, keyed by the pre-read device's
    // license_id (license → device order).
    let locked_license = LicenseRepository::get_by_id_for_update(&mut tx, device.license_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    // Lock the device row SECOND, then re-read its state under the lock. If it
    // vanished between the pre-lock read and here, treat it as already gone.
    let locked_device = DeviceRepository::get_by_id_for_update(&mut tx, device_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    let already_inactive = match &locked_device {
        Some(d) => !d.is_active,
        None => true,
    };
    if already_inactive {
        // Idempotent: the row is inactive (or gone) under the lock — nothing to
        // transition, so nothing to decrement.
        tx.commit()
            .await
            .map_err(|e| ApiError::InternalServerError(format!("tx commit: {e}")))?;
        return Ok(HttpResponse::Ok().json(serde_json::json!({
            "message": "Device is already inactive"
        })));
    }

    let locked_device = locked_device.expect("locked_device is Some when not already_inactive");

    // Revalidate under the locks: the device must still belong to the SAME
    // license we locked AND the SAME tenant the request was authorized against.
    // If it moved license/tenant between the pre-read and the lock (should not
    // happen), fail rather than decrement the wrong license.
    if locked_device.license_id != device.license_id || locked_device.tenant_id != device.tenant_id
    {
        return Err(ApiError::Conflict(
            "Device ownership changed during the request; retry".to_string(),
        ));
    }

    let license_id = locked_device.license_id;

    // **Counted under the lock, not before it.** The licence row is held from
    // here, so a second release on another device of the same licence waits and
    // then reads a count that includes this one. Refusing rolls the transaction
    // back: nothing was changed yet.
    // The policy in force, read from what is locked. `locked_license` is the
    // row this transaction holds; its plan is loaded through the same
    // transaction, so a plan change racing this release cannot be enforced.
    // The context is always derived; only the LIMIT is optional. A plan that
    // states no allowance is a plan that does not cap transfers — it is not a
    // plan whose transfers go unrecorded, which is what skipping the whole
    // block did: an unlimited licence released devices and left no trail.
    let mut context: Option<(uuid::Uuid, String)> = None;
    let mut limit: Option<i64> = None;
    if budget.is_some() {
        let Some(license) = locked_license.as_ref() else {
            return Err(ApiError::NotFound(
                "The licence this device belongs to no longer exists".to_string(),
            ));
        };
        let plan = PlanRepository::get_by_id_in_tx(&mut tx, license.plan_id)
            .await
            .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
        context = Some((license.product_id, license.tenant_id.clone()));
        limit = plan
            .as_ref()
            .and_then(|p| p.metadata.get("max_transfers_per_month"))
            .and_then(|v| v.as_i64());
        if limit.is_none() {
            tracing::warn!(
                "Plan {:?} states no max_transfers_per_month; allowing the release. \
                 Sawabona does not choose a transfer policy on a product's behalf.",
                license.plan_id
            );
        }
    }

    if let (Some(b), Some(limit), Some((product_id, tenant_id))) =
        (budget.as_ref(), limit, context.as_ref())
    {
        let used = audit::count_events_since_in_tx(
            &mut tx,
            license_id,
            audit::audit_event::RELEASE,
            b.window_days,
        )
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
        if used >= limit {
            let detail = format!(
                "Transfer limit reached ({used}/{}, in {} days). \
                 It resets as older transfers age out.",
                limit, b.window_days
            );
            // Rolled back with the refusal, so the refusal itself is recorded
            // outside it — a record nothing is counted from.
            drop(tx);
            audit::record_audit(
                state.db(),
                audit::AuditEntry {
                    event: audit::audit_event::RELEASE,
                    license_id: Some(license_id),
                    product_id: Some(*product_id),
                    tenant_id,
                    succeeded: false,
                    ip_address: Some(b.ip_address),
                    error_message: Some(&detail),
                    ..Default::default()
                },
            )
            .await;
            return Err(ApiError::Forbidden(detail));
        }
    }

    // Conditional flip: affects a row ONLY if it is still active under the lock.
    let transitioned = DeviceRepository::deactivate_if_active_in_tx(&mut tx, device_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    // Decrement ONLY when this call actually transitioned an active row AND the
    // license row still exists; the GREATEST(0,…) guard keeps it non-negative.
    if transitioned && locked_license.is_some() {
        DeviceRepository::decrement_activations_in_tx(&mut tx, license_id)
            .await
            .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
    }

    // **The record the budget is counted from commits with the release.** Best
    // effort is not good enough here: a release whose audit row was lost is a
    // transfer that happened and does not count against the allowance.
    if transitioned {
        // Recorded whether or not a limit exists: the trail is what an assessor
        // reads, and "no cap" is not "no record".
        if let (Some(b), Some((product_id, tenant_id))) = (budget.as_ref(), context.as_ref()) {
            audit::record_audit_in_tx(
                &mut tx,
                audit::AuditEntry {
                    event: audit::audit_event::RELEASE,
                    license_id: Some(license_id),
                    product_id: Some(*product_id),
                    tenant_id,
                    succeeded: true,
                    ip_address: Some(b.ip_address),
                    details: Some(serde_json::json!({
                        "device_id": device_id,
                        "self_service": true,
                    })),
                    ..Default::default()
                },
            )
            .await
            .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
        }
    }

    tx.commit()
        .await
        .map_err(|e| ApiError::InternalServerError(format!("tx commit: {e}")))?;

    if !transitioned {
        // A concurrent deactivation won the race between our lock acquisition
        // and the conditional update (should not happen while we hold the
        // device lock, but stay idempotent).
        return Ok(HttpResponse::Ok().json(serde_json::json!({
            "message": "Device is already inactive"
        })));
    }

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "message": "Device deactivated successfully",
        "device_id": device_id
    })))
}

/// Delete a device
#[utoipa::path(
    delete,
    path = "/api/v1/devices/{id}",
    responses(
        (status = 200, description = "Device deleted"),
        (status = 404, description = "Device not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn delete_device(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let device_id = path.into_inner();

    // Pre-lock read for ownership enforcement only. The is_active decision that
    // gates the decrement is taken from the row LOCKED inside the transaction,
    // so two concurrent duplicate deletes of the same active device cannot both
    // decrement the counter (C7 double-decrement drift).
    let device = DeviceRepository::get_by_id(state.db(), device_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("Device {} not found", device_id)))?;

    // A tenant-bound key may only delete its own tenant's devices.
    enforce_tenant_ownership(&http_req, &device.tenant_id)?;
    crate::middleware::enforce_product_scope_of_license(
        &http_req,
        state.get_ref(),
        device.license_id,
    )
    .await?;
    // A license token may only delete devices of its OWN license.
    enforce_license_ownership(&http_req, &device.license_id)?;

    // C7 + lock order: delete the device AND (if it was active) decrement the
    // license counter atomically under a FOR UPDATE lock on BOTH the owning
    // license row and the device row, acquired in the canonical LICENSE-first,
    // DEVICE-second order (matching `validate` and `deactivate_device`) so this
    // path can never ABBA-deadlock against license validation. This also keeps
    // the prior decrement-strictly-gated-on-a-real-deletion fix. Every DB error
    // propagates.
    let mut tx = state
        .db()
        .begin()
        .await
        .map_err(|e| ApiError::InternalServerError(format!("tx begin: {e}")))?;

    // Lock the owning license row FIRST, keyed by the pre-read device's
    // license_id (license → device order).
    let locked_license = LicenseRepository::get_by_id_for_update(&mut tx, device.license_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    // Lock and re-read the device row SECOND: the authoritative is_active comes
    // from HERE, not the pre-lock snapshot. A concurrent delete that already
    // removed it yields None → 404 (idempotent not-found).
    let locked_device = DeviceRepository::get_by_id_for_update(&mut tx, device_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound(format!("Device {} not found", device_id)))?;

    // Revalidate under the locks: the locked device must still belong to the
    // SAME license we locked AND the SAME tenant the request was authorized
    // against. If it moved between the pre-read and the lock, fail rather than
    // decrement the wrong license.
    if locked_device.license_id != device.license_id || locked_device.tenant_id != device.tenant_id
    {
        return Err(ApiError::Conflict(
            "Device ownership changed during the request; retry".to_string(),
        ));
    }

    let was_active = locked_device.is_active;
    let license_id = locked_device.license_id;

    // DELETE reports whether a row actually disappeared. We hold the row lock,
    // so this is true here; capturing it keeps the decrement strictly gated on
    // a real deletion.
    let deleted = DeviceRepository::delete_in_tx(&mut tx, device_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    // Decrement ONLY when an ACTIVE row was actually deleted and the license
    // still exists.
    if deleted && was_active && locked_license.is_some() {
        DeviceRepository::decrement_activations_in_tx(&mut tx, license_id)
            .await
            .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
    }

    tx.commit()
        .await
        .map_err(|e| ApiError::InternalServerError(format!("tx commit: {e}")))?;

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "message": "Device deleted successfully",
        "device_id": device_id
    })))
}

/// Free one of your own seats, with nothing but the licence key.
#[derive(Debug, Deserialize, ToSchema)]
pub struct SelfReleaseRequest {
    pub license_key: String,
    /// The machine to release, as the client computes it for activation.
    pub device_fingerprint: String,
}

/// Days a transfer budget is measured over.
const TRANSFER_WINDOW_DAYS: i64 = 30;

/// Release a device from your own licence — no admin key required.
///
/// Freeing a seat needed an admin key, so a developer swapping laptops had to
/// open a support ticket. That is the friction the market answers with device
/// transfers (LicenseSpring) or overage tolerance (Keygen), and without it a
/// tight per-seat allowance turns every machine change into a ticket. This ran
/// into it directly: unblocking a licence during testing meant reaching for the
/// operator API.
///
/// Authenticated by the licence key itself, like `/validate` and `/heartbeat`:
/// holding it IS the credential, and anyone holding it can already do more
/// (activate a machine) than release one of their own.
///
/// The transfer budget comes from the PLAN (`metadata.max_transfers_per_month`),
/// never from this engine. A plan that states none allows the release and logs
/// the omission — unlimited free transfers would defeat a seat cap, but
/// inventing a limit here is the product owner's decision taken silently.
#[utoipa::path(
    post,
    path = "/api/v1/licenses/self/devices/release",
    request_body = SelfReleaseRequest,
    responses(
        (status = 200, description = "Seat released"),
        (status = 403, description = "Transfer budget exhausted"),
        (status = 404, description = "License or device not found"),
    ),
    tag = "devices",
)]
pub async fn release_own_device(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    req: web::Json<SelfReleaseRequest>,
) -> Result<HttpResponse, ApiError> {
    use sawabona_core::db::repositories::license_repository as audit;

    let ip = crate::middleware::client_ip::client_ip_of(
        &http_req,
        &state.config.security.trusted_proxies,
    )
    .to_string();

    let license = LicenseRepository::get_by_plaintext_key(state.db(), &req.license_key)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    let Some(license) = license else {
        // Same treatment as the challenge path: an unrecognised key is recorded
        // with a fingerprint and no licence, so this endpoint cannot become a
        // quiet oracle for probing keys.
        let fingerprint = audit::key_fingerprint(&req.license_key);
        audit::record_audit(
            state.db(),
            audit::AuditEntry {
                event: audit::audit_event::UNKNOWN_KEY,
                tenant_id: "unknown",
                succeeded: false,
                ip_address: Some(&ip),
                error_message: Some("License not found"),
                key_fingerprint: Some(&fingerprint),
                ..Default::default()
            },
        )
        .await;
        return Err(ApiError::NotFound("License not found".to_string()));
    };

    let devices = DeviceRepository::get_by_license(state.db(), license.id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
    let Some(device) = devices
        .into_iter()
        .find(|d| d.fingerprint == req.device_fingerprint && d.is_active)
    else {
        // Idempotent and non-disclosing: an already-released machine and one
        // that was never here read the same, so this cannot be used to test
        // whether a given fingerprint belongs to someone else's licence.
        return Ok(HttpResponse::Ok().json(serde_json::json!({
            "message": "No active device with that fingerprint on this license"
        })));
    };

    // The plan, the allowance, the product and the tenant are all read from
    // the licence row this release locks — not from the snapshot above, which a
    // plan change could make stale between the lookup and the lock.
    let response = release_device_locked(
        &state,
        &device,
        Some(TransferBudget {
            window_days: TRANSFER_WINDOW_DAYS,
            ip_address: &ip,
        }),
    )
    .await?;

    Ok(response)
}
