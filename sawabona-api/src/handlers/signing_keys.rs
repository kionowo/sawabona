//! Whose key signs an ISV's entitlements — the two doors in.
//!
//! An ISV that registers a key here has its entitlements signed under that
//! key, with that key's `kid` in the envelope, so its SDK pins its own public
//! key rather than ours. What it buys is not secrecy — we hold the key in
//! order to sign with it — it is **portability**: entitlements already issued
//! stay verifiable under a key the ISV controls, and they can rotate without
//! us. That is the promise, and saying it plainly costs less than a customer
//! discovering it.
//!
//! **Two doors, one price.** An ISV with an HSM sends a seed it generated
//! there; one without asks the engine for a fresh one. They cost us the same
//! to run, so the difference between them is assurance rather than cost, and
//! charging for assurance inside one feature reads as a ransom.
//!
//! By default a generated seed is returned **once**, in the response to the call that
//! made it, and never again — not by the read, not by any other route. It is
//! the only moment it can be captured, which is why the sentence beside it
//! says so.
//!
//! **The engine applies it; it does not decide who may have it.** The plan
//! condition belongs to the gateway in front, as it does for branding — a
//! self-hosted engine has no gateway and no such condition.

use actix_web::{web, HttpRequest, HttpResponse};
use sawabona_core::db::repositories::{
    clear_tenant_signing_key, generate_seed_b64, get_tenant_signing_key, set_tenant_signing_key,
};
use serde::Deserialize;
use tracing::info;

use crate::error::ApiError;
// The same anti-spoofing branding uses: an admin key bound to one ISV must
// not write another ISV's key, and the tenant here comes from the path.
use crate::handlers::payments::require_own_tenant;
use crate::state::AppState;

/// What an ISV sends to register a key.
///
/// `secret_seed_b64` absent is the request to generate one here. Present is
/// the ISV's own, from wherever they made it.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct RegisterSigningKey {
    /// Goes into every envelope this tenant's entitlements carry, so a
    /// verifier can tell which key to pin. Theirs to choose.
    pub kid: String,
    /// Base64 of the 32-byte Ed25519 secret seed. Absent asks the engine for
    /// a fresh one, returned once unless `omit_secret_seed` is true.
    #[serde(default)]
    pub secret_seed_b64: Option<String>,
    /// When generating, omit the secret from the response. Defaults to false
    /// for compatibility with clients that need to back it up themselves.
    #[serde(default)]
    pub omit_secret_seed: bool,
}

/// Generate and retain a key without returning its secret.
#[derive(Deserialize, utoipa::ToSchema)]
pub struct ManagedSigningKey {
    pub kid: String,
    #[serde(default)]
    pub secret_seed_b64: Option<String>,
    #[serde(default)]
    pub replace: bool,
}

/// Which key this tenant signs under. Never the secret.
#[utoipa::path(
    get,
    path = "/api/v1/admin/signing-key/tenants/{tenant}",
    params(("tenant" = String, Path, description = "Tenant whose signing key to read")),
    responses(
        (status = 200, description = "`signed_by` is `tenant` (with `kid` and `public_key_b64`) or `engine`"),
        (status = 403, description = "Admin-tier API key acting for this tenant required"),
    ),
    tag = "payments-admin",
)]
pub async fn get_signing_key(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
) -> std::result::Result<HttpResponse, ApiError> {
    let tenant = path.into_inner();
    crate::middleware::require_tenant_admin(&http_req, &tenant)?;
    require_own_tenant(&http_req, &tenant)?;

    let key = get_tenant_signing_key(state.db(), &tenant)
        .await
        .map_err(|e| ApiError::InternalServerError(format!("{e}")))?;

    Ok(HttpResponse::Ok().json(match key {
        Some(key) => serde_json::json!({
            "tenant": tenant,
            "signed_by": "tenant",
            "kid": key.kid,
            "public_key_b64": key.public_key_b64,
        }),
        // Said as a state rather than an absence: "no row" and "the engine's
        // key" are the same fact, and a console should be able to show it
        // without inferring.
        None => serde_json::json!({
            "tenant": tenant,
            "signed_by": "engine",
            "kid": serde_json::Value::Null,
            "public_key_b64": serde_json::Value::Null,
        }),
    }))
}

/// Register or replace this tenant's key, by either door.
#[utoipa::path(
    put,
    path = "/api/v1/admin/signing-key/tenants/{tenant}",
    params(("tenant" = String, Path, description = "Tenant whose signing key to set")),
    request_body = RegisterSigningKey,
    responses(
        (status = 200, description = "The kid and public key; generated seed returned once unless omit_secret_seed is true"),
        (status = 400, description = "Seed is not 32 bytes of base64, or the kid is unusable"),
        (status = 403, description = "Admin-tier API key acting for this tenant required"),
    ),
    tag = "payments-admin",
)]
pub async fn set_signing_key(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
    req: web::Json<RegisterSigningKey>,
) -> std::result::Result<HttpResponse, ApiError> {
    set_signing_key_inner(http_req, state, path.into_inner(), req.into_inner(), false).await
}

/// This separate route fails closed on older engine versions, even during a rolling deployment.
#[utoipa::path(
    put,
    path = "/api/v1/admin/signing-key/tenants/{tenant}/managed",
    params(("tenant" = String, Path, description = "Tenant whose signing key to set")),
    request_body = ManagedSigningKey,
    responses(
        (status = 200, description = "The kid and public key; the secret is never returned"),
        (status = 400, description = "Seed or key id is invalid"),
        (status = 403, description = "Admin-tier API key acting for this tenant required"),
        (status = 409, description = "A key already exists and replace is false"),
    ),
    tag = "payments-admin",
)]
pub async fn set_managed_signing_key(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
    req: web::Json<ManagedSigningKey>,
) -> std::result::Result<HttpResponse, ApiError> {
    let req = req.into_inner();
    set_signing_key_inner(
        http_req,
        state,
        path.into_inner(),
        RegisterSigningKey {
            kid: req.kid,
            secret_seed_b64: req.secret_seed_b64,
            omit_secret_seed: true,
        },
        !req.replace,
    )
    .await
}

async fn set_signing_key_inner(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    tenant: String,
    req: RegisterSigningKey,
    create_only: bool,
) -> std::result::Result<HttpResponse, ApiError> {
    crate::middleware::require_tenant_admin(&http_req, &tenant)?;
    require_own_tenant(&http_req, &tenant)?;

    let generated = req.secret_seed_b64.is_none();
    let seed_b64 = req.secret_seed_b64.unwrap_or_else(generate_seed_b64);

    let public_key_b64 =
        set_tenant_signing_key(state.db(), &tenant, &seed_b64, &req.kid, create_only)
            .await
            .map_err(|e| match e {
                sawabona_core::Error::ValidationError(m) => ApiError::BadRequest(m),
                sawabona_core::Error::Conflict(m) => ApiError::Conflict(m),
                other => ApiError::InternalServerError(format!("{other}")),
            })?;

    // The kid and the public key, never the seed. A log line is the one place
    // a secret outlives the request that carried it.
    info!(
        "Tenant {} now signs under its own key (kid {}, {})",
        tenant,
        req.kid,
        if generated {
            "generated here"
        } else {
            "supplied"
        }
    );

    let body = signing_key_response(
        &tenant,
        &req.kid,
        &public_key_b64,
        generated,
        req.omit_secret_seed,
        &seed_b64,
    );
    Ok(HttpResponse::Ok().json(body))
}

fn signing_key_response(
    tenant: &str,
    kid: &str,
    public_key_b64: &str,
    generated: bool,
    omit_secret_seed: bool,
    seed_b64: &str,
) -> serde_json::Value {
    let mut body = serde_json::json!({
        "tenant": tenant,
        "signed_by": "tenant",
        "kid": kid,
        "public_key_b64": public_key_b64,
    });
    if generated && !omit_secret_seed {
        // The only moment this can be captured. Said in the response rather
        // than in the documentation, because the reader who needs it is
        // looking at this and not at a page.
        body["secret_seed_b64"] = serde_json::Value::String(seed_b64.to_owned());
        body["secret_seed_note"] = serde_json::Value::String(
            "Shown once and never again. Store it where you keep your own \
             secrets: we hold a copy in order to sign with it, and we cannot \
             show you this one a second time."
                .to_string(),
        );
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_seed_is_only_returned_when_requested_by_legacy_behavior() {
        let legacy: RegisterSigningKey = serde_json::from_str(r#"{"kid":"k"}"#).unwrap();
        assert!(!legacy.omit_secret_seed);
        for (generated, omit, expected) in [
            (true, false, true),
            (true, true, false),
            (false, false, false),
            (false, true, false),
        ] {
            let body = signing_key_response("tenant", "kid", "public", generated, omit, "private");
            assert_eq!(body.get("secret_seed_b64").is_some(), expected);
            assert_eq!(body.get("secret_seed_note").is_some(), expected);
            assert_eq!(body["public_key_b64"], "public");
        }
    }
}

/// Stop signing for this tenant under their own key.
#[utoipa::path(
    delete,
    path = "/api/v1/admin/signing-key/tenants/{tenant}",
    params(("tenant" = String, Path, description = "Tenant whose signing key to remove")),
    responses(
        (status = 200, description = "Back to the engine's key; what was already issued stays verifiable"),
        (status = 403, description = "Admin-tier API key acting for this tenant required"),
    ),
    tag = "payments-admin",
)]
pub async fn clear_signing_key(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
) -> std::result::Result<HttpResponse, ApiError> {
    let tenant = path.into_inner();
    crate::middleware::require_tenant_admin(&http_req, &tenant)?;
    require_own_tenant(&http_req, &tenant)?;

    let removed = clear_tenant_signing_key(state.db(), &tenant)
        .await
        .map_err(|e| ApiError::InternalServerError(format!("{e}")))?;
    info!("Tenant {} signing key removed: {}", tenant, removed);

    // What is already issued stays verifiable — it carries the kid and the ISV
    // keeps the public key. Only the next signature changes.
    Ok(HttpResponse::Ok().json(serde_json::json!({
        "tenant": tenant,
        "signed_by": "engine",
        "removed": removed,
        "note": "Entitlements already issued stay verifiable under the key that signed them.",
    })))
}
