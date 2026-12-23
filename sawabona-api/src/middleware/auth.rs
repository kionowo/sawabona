//! Authentication middleware

use actix_web::{
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    error::ResponseError,
    http::Method,
    web, Error, HttpMessage,
};
use futures::future::LocalBoxFuture;
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use std::future::{ready, Ready};
use std::rc::Rc;
use tracing::warn;

use crate::error::{ApiError, LicenseRefusal};
use crate::middleware::security_features::SecurityContext;
use crate::state::AppState;
use sawabona_core::models::License;
use sawabona_core::security::{SecurityEvent, SecurityEventType};
use sawabona_core::services::license::{LicenseClaims, LICENSE_TOKEN_TYPE};

/// Marker stamped on a request's extensions by the auth middleware
/// when the API key the caller presented is admin-tier. Handlers that
/// need to gate on admin (e.g. license transfer) read this from the
/// request extensions and 403 when missing/false.
///
/// JWT-authenticated requests never carry this marker (defaults to
/// false on read) — admin tier requires API-key auth by design.
#[derive(Clone, Copy, Debug, Default)]
pub struct IsAdminRequest(pub bool);

/// Coarse role carried by a management API key, resolved from config:
/// - `ReadOnly` — authenticates but may only make safe (GET/HEAD) requests;
///   any mutation is rejected with 403 at the middleware. For dashboards /
///   monitoring / CI that must never change state.
/// - `Write` — the default: read + mutate, but not admin-gated operations.
/// - `Admin` — everything, including admin-gated routes (transfer, webhook
///   endpoint management).
///
/// This is coarse, blast-radius scoping; finer per-resource scopes can layer
/// on later. JWT-authenticated requests default to `Write` (management is
/// API-key territory by design).
///
/// `LicenseClient` is the one role NOT resolved from an API key: it is stamped
/// on a request authenticated by a self-contained **license JWT** (the token
/// `/api/v1/licenses/validate` hands SDK clients). A license token authenticates
/// a *license*, not a management principal — so it is confined to the
/// license-scoped surface ([`license_token_path_allowed`]) and rejected at the
/// middleware on every management route. It never carries the admin marker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRole {
    ReadOnly,
    Write,
    Admin,
    LicenseClient,
}

/// The whole surface a licence token may reach, by METHOD and path.
///
/// **Nothing about `/api/v1/devices/` is here, and that is the point.** The two
/// routes under it — `POST /{id}/deactivate` and `DELETE /{id}` — are the
/// OPERATOR's seat release: they hand a seat back and charge nothing, because an
/// operator acting for a customer is not spending that customer's transfer
/// allowance. A blanket prefix allowance let a licence holder call them
/// directly, so the allowance the plan sells (`max_transfers_per_month`) was a
/// number nobody had to respect: release, reactivate elsewhere, repeat.
///
/// A holder releasing their own seat uses `POST
/// /api/v1/licenses/self/devices/release`, which charges the allowance inside
/// the same transaction that frees the seat. That route is bootstrap-open — the
/// licence key IS the credential — so it needs no entry here either.
///
/// Matching on the METHOD as well as the path is what keeps this list honest:
/// a route added under an allowed prefix tomorrow is refused until somebody
/// writes it down, rather than granted because its path happens to fit.
pub fn license_token_path_allowed(method: &Method, path: &str) -> bool {
    // Keyless usage / entitlement tracking.
    if method == Method::POST && path == "/api/v1/licenses/usage" {
        return true;
    }
    // The caller's own machines, read only. Ownership is enforced in the
    // handler; this only says the surface exists for a licence token.
    if method == Method::GET && path.starts_with("/api/v1/licenses/") && path.ends_with("/devices")
    {
        return true;
    }
    false
}

/// The resolved [`KeyRole`] for a request, stamped on its extensions.
#[derive(Clone, Copy, Debug)]
pub struct RequestRole(pub KeyRole);

/// The license a [`KeyRole::LicenseClient`] request is bound to, taken from the
/// token's `license_id` claim. `None` means "no license scope" — an API-key /
/// trusted-gateway caller. A license token always carries `Some(id)`: a
/// malformed (non-UUID) `license_id` claim is rejected with 401 by the auth
/// middleware rather than degraded to `None`, so `None` here never denotes a
/// license client. Read by license-scoped handlers via
/// [`enforce_license_ownership`] so a license token cannot touch another
/// license's devices or usage records — the surface allowed by
/// [`license_token_path_allowed`] is coarse (it lets a license token *reach*
/// device/usage routes) and MUST be paired with this per-resource binding.
#[derive(Clone, Copy, Debug, Default)]
pub struct RequestLicenseScope(pub Option<uuid::Uuid>);

/// The `credential` claim of a licence token — the fingerprint of the key it
/// was minted for — or `None` when the token carries none. Stamped beside
/// [`RequestLicenseScope`]; read by [`enforce_license_credential`].
#[derive(Clone, Debug, Default)]
pub struct RequestLicenseCredential(pub Option<String>);

/// A licence token may act for its licence only while it names the licence's
/// CURRENT key and the licence is usable.
///
/// Rotating a key replaced the stored hash and revoked the old key, but a
/// token minted before the rotation carried nothing that changed — signature,
/// licence id and expiry all still held — so for up to a day it kept
/// consuming the quota and listing the devices of a licence whose key had
/// been rotated precisely to stop that. The token now carries the key's
/// fingerprint ([`License::credential_fingerprint`]) and the routes a licence
/// token may reach call this after loading the licence:
///
/// - a token whose fingerprint is not the licence's answers 401
///   `license_token_stale` — rotated, validate again;
/// - a token with no fingerprint answers the same: it predates the check and
///   proves nothing about the key the licence has now. Fail closed; a token
///   lasts a day at most, and the alternative is a day in which a rotated key
///   still works;
/// - a licence that is not active answers the refusal that says why
///   (revoked, suspended, expired, pending activation) — the usage route
///   already did, the device list did not.
///
/// A caller that is not a licence token (API key, trusted gateway) passes:
/// it is gated by its own role and tenant checks, and an operator may list
/// the devices of a revoked licence.
pub fn enforce_license_credential(
    req: &actix_web::HttpRequest,
    license: &License,
) -> Result<(), ApiError> {
    let bound = req
        .extensions()
        .get::<RequestLicenseScope>()
        .and_then(|s| s.0)
        .is_some();
    if !bound {
        return Ok(());
    }
    let presented = req
        .extensions()
        .get::<RequestLicenseCredential>()
        .and_then(|c| c.0.clone());
    match presented {
        Some(fingerprint) if fingerprint == license.credential_fingerprint() => {}
        Some(_) => return Err(token_stale_refusal(license)),
        None => {
            warn!(
                "License token for {} carries no credential claim; refused as stale",
                license.id
            );
            return Err(ApiError::LicenseRefused(
                LicenseRefusal::TokenStale,
                "This licence token predates the engine's key check and cannot be \
                 tied to the licence's current key. Validate again and use the token \
                 that returns."
                    .to_string(),
            ));
        }
    }
    if !license.is_active() {
        return Err(crate::handlers::licenses::refusal_for(license));
    }
    Ok(())
}

/// The refusal for a licence token minted for a key the licence no longer
/// has: 401 `license_token_stale`. Raised before the row lock by
/// [`enforce_license_credential`], and under it by the quota consumption
/// when a rotation committed in between.
pub(crate) fn token_stale_refusal(license: &License) -> ApiError {
    warn!(
        "License token for {} names a key the licence no longer has (rotated)",
        license.id
    );
    ApiError::LicenseRefused(
        LicenseRefusal::TokenStale,
        "This licence token was issued for a key the licence no longer has. \
         Validate again with the current key and use the token that returns."
            .to_string(),
    )
}

/// The key fingerprint a licence-token caller presents, for a check that
/// must be repeated under a lock. `None` for a caller that is not a licence
/// token. A licence token with no claim also answers `None` here — it never
/// gets this far, because [`enforce_license_credential`] refuses it first.
pub fn presented_license_credential(req: &actix_web::HttpRequest) -> Option<String> {
    let ext = req.extensions();
    let bound = ext.get::<RequestLicenseScope>().and_then(|s| s.0).is_some();
    if !bound {
        return None;
    }
    ext.get::<RequestLicenseCredential>()
        .and_then(|c| c.0.clone())
}

/// Enforce that a license-scoped caller may only touch resources belonging to
/// its own license.
///
/// When the request carries a [`RequestLicenseScope`] of `Some(bound)` (a
/// license JWT), the resource's `license_id` must equal `bound` — otherwise the
/// request is rejected. A caller with no license scope (API key / trusted
/// gateway) is always allowed; those callers are already gated by
/// [`enforce_tenant_ownership`](crate::middleware::tenant::enforce_tenant_ownership).
///
/// Rejection is a 404 (not 403) so a license token cannot probe which device /
/// usage ids exist under other licenses — same non-oracle posture as the
/// tenant-scoped not-found paths.
pub fn enforce_license_ownership(
    req: &actix_web::HttpRequest,
    resource_license_id: &uuid::Uuid,
) -> Result<(), ApiError> {
    let scope = req
        .extensions()
        .get::<RequestLicenseScope>()
        .and_then(|s| s.0);
    match scope {
        Some(bound) if &bound != resource_license_id => {
            Err(ApiError::NotFound("Resource not found".to_string()))
        }
        _ => Ok(()),
    }
}

impl Default for RequestRole {
    fn default() -> Self {
        RequestRole(KeyRole::Write)
    }
}

/// Resolve an authenticated key's role from the configured subset lists.
/// Admin wins over read-only if a key is listed in both; anything else is
/// `Write` (back-compatible with the prior admin/non-admin model).
///
/// Entries may be Argon2id hashes or plaintext; both are matched through
/// [`sawabona_core::security::KeyMatcher`], so a list may hold a hash of the
/// key rather than the very string `keys` holds.
pub(crate) fn resolve_key_role(
    key: &str,
    admin_keys: &[String],
    readonly_keys: &[String],
) -> KeyRole {
    let matcher = sawabona_core::security::KeyMatcher::global();
    if matcher.any(key, admin_keys) {
        KeyRole::Admin
    } else if matcher.any(key, readonly_keys) {
        KeyRole::ReadOnly
    } else {
        KeyRole::Write
    }
}

/// Whether a request must be rejected: a read-only key attempting an unsafe
/// (mutating) method. `is_safe()` covers GET/HEAD/OPTIONS/TRACE.
pub(crate) fn readonly_request_forbidden(role: KeyRole, method: &actix_web::http::Method) -> bool {
    role == KeyRole::ReadOnly && !method.is_safe()
}

/// Gate a handler on admin-tier auth. Reads the [`IsAdminRequest`] marker the
/// auth middleware stamped from the API key's role and returns 403 when the
/// caller is not admin.
///
/// Admin-namespaced routes (`/api/v1/admin/...`, webhook-endpoint management)
/// MUST call this: the `/admin/` path prefix and the OpenAPI docs are not a
/// guard by themselves — the check has to live in the handler. JWT-authenticated
/// requests never carry the admin marker, so they are rejected here by design.
pub fn require_admin(req: &actix_web::HttpRequest) -> Result<(), ApiError> {
    let is_admin = req
        .extensions()
        .get::<IsAdminRequest>()
        .copied()
        .unwrap_or_default()
        .0;
    if is_admin {
        Ok(())
    } else {
        Err(ApiError::Forbidden(
            "Admin-tier API key required".to_string(),
        ))
    }
}

/// Platform resources require an admin key with no tenant or product scope.
/// An act-as tenant is a scope too, even when the original key is unbound.
pub fn require_operator(req: &actix_web::HttpRequest) -> Result<(), ApiError> {
    require_admin(req)?;
    let extensions = req.extensions();
    let tenant_scoped = extensions
        .get::<crate::middleware::tenant::RequestTenantScope>()
        .is_some_and(|scope| scope.0.is_some());
    let product_scoped = extensions
        .get::<crate::middleware::RequestProductScope>()
        .is_some_and(|scope| scope.0.is_some());
    if tenant_scoped || product_scoped {
        return Err(ApiError::Forbidden(
            "Engine-operator API key required".into(),
        ));
    }
    Ok(())
}

/// Check the environment of a management credential against a loaded licence.
/// Public SDK requests and licence JWTs have no management environment marker;
/// their credential already identifies the licence they may use.
pub fn enforce_license_environment(
    req: &actix_web::HttpRequest,
    environment: &str,
) -> Result<(), ApiError> {
    if req
        .extensions()
        .get::<RequestEnvironment>()
        .is_some_and(|scope| scope.0 != environment)
    {
        return Err(ApiError::Forbidden(
            "This API key may not access another environment".into(),
        ));
    }
    Ok(())
}

/// The optional, deployment-wide security features: the IP allowlist and TOTP.
///
/// **One place, and it is the API-key path.** Both checks lived in the `Bearer`
/// branch, where they applied to licence tokens and to nothing else; a
/// management key never met either. Both are off by default, so no deployment
/// changed behaviour when they moved — but a deployment that turns them on now
/// gets what the setting says.
///
/// **They are not the same kind of control.** The IP allowlist applies to every
/// API key, because an address is something a machine has. TOTP applies only to
/// a key a PERSON holds — see [`ApiKeyConfig::is_service_key`]. A gateway's
/// credential is exempt from the second factor and from nothing else.
///
/// Refusals, and why each status:
///
/// * an address that is not on the list — 403. The credential is right and the
///   place is wrong, and saying so does not help an attacker who already holds
///   the key.
/// * the list is on and unusable — 401. `Config::from_env` refuses to start in
///   that state, so reaching it means the list was replaced underneath a
///   running process; failing closed is the only safe answer.
/// * no TOTP code, or a wrong one — 401. A second factor that is missing is
///   not an authorization problem, it is an incomplete credential.
fn evaluate_optional_security(
    state: &web::Data<AppState>,
    ctx: &crate::middleware::security_features::SecurityContext,
    is_service_key: bool,
) -> Result<(), ApiError> {
    let config = &state.config().security;

    if config.enable_ip_whitelist {
        match state.ip_whitelist().is_whitelisted(&ctx.ip_address) {
            Ok(true) => {}
            Ok(false) => {
                warn!("IP {} not whitelisted", ctx.ip_address);
                if let Ok(mut monitor) = state.security_monitor().lock() {
                    let event = SecurityEvent::new(
                        SecurityEventType::IpMismatch,
                        None,
                        ctx.ip_address.clone(),
                        "IP not in whitelist".to_string(),
                    );
                    let _ = monitor.log_event(event);
                }
                return Err(ApiError::Forbidden(
                    "IP address not whitelisted".to_string(),
                ));
            }
            Err(e) => {
                warn!("IP whitelist check error: {:?}", e);
                return Err(ApiError::Unauthorized(format!(
                    "IP whitelist check failed: {e:?}"
                )));
            }
        }
    }

    // **TOTP is for a person, and only a person.** A second factor is
    // something somebody types; a gateway calling this engine has nobody at the
    // keyboard. Requiring one of it hardens nothing and stops the product — and
    // it did: with the check running against every API key, turning
    // `SAWABONA_SECURITY__ENABLE_TOTP` on refused every gateway request with a
    // 401 on the first call. The IP allowlist above is deliberately NOT skipped:
    // it is the control that suits a machine, because a gateway calls from an
    // address you can name.
    if config.enable_totp && !is_service_key {
        let Some(code) = ctx.totp_code.as_deref() else {
            warn!("TOTP code required but absent for IP {}", ctx.ip_address);
            return Err(ApiError::Unauthorized("TOTP code required".to_string()));
        };
        match state.totp_manager().verify_code(code) {
            Ok(true) => {}
            _ => {
                warn!("TOTP verification failed for IP {}", ctx.ip_address);
                if let Ok(mut monitor) = state.security_monitor().lock() {
                    let event = SecurityEvent::new(
                        SecurityEventType::SuspiciousActivity,
                        None,
                        ctx.ip_address.clone(),
                        "Invalid TOTP code".to_string(),
                    );
                    let _ = monitor.log_event(event);
                }
                return Err(ApiError::Unauthorized(
                    "TOTP verification failed".to_string(),
                ));
            }
        }
    }

    Ok(())
}

/// Logical environment the authenticated API key operates in: `"live"` or
/// `"test"`. Stamped by the auth middleware from `AppState::environment_for_key`
/// so handlers scope management reads and writes to the right environment.
/// Licence JWT and public SDK requests do not carry this marker.
#[derive(Clone, Debug)]
pub struct RequestEnvironment(pub String);

impl Default for RequestEnvironment {
    fn default() -> Self {
        RequestEnvironment("live".to_string())
    }
}

/// Authentication middleware for validating API keys and JWT tokens
pub struct AuthMiddleware {
    app_state: Option<web::Data<AppState>>,
}

impl AuthMiddleware {
    /// Create a new auth middleware with optional app state
    pub fn new() -> Self {
        AuthMiddleware { app_state: None }
    }

    /// Create a new auth middleware with app state
    pub fn with_state(app_state: web::Data<AppState>) -> Self {
        AuthMiddleware {
            app_state: Some(app_state),
        }
    }
}

impl Default for AuthMiddleware {
    fn default() -> Self {
        Self::new()
    }
}

impl<S, B> Transform<S, ServiceRequest> for AuthMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type InitError = ();
    type Transform = AuthMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(AuthMiddlewareService {
            service: Rc::new(service),
            app_state: self.app_state.clone(),
        }))
    }
}

pub struct AuthMiddlewareService<S> {
    // Shared, so the slow API-key path (Argon2id off the worker thread) can
    // call the next service from inside its future.
    service: Rc<S>,
    app_state: Option<web::Data<AppState>>,
}

/// Validate a Bearer token by verifying its JWT signature and expiration
fn validate_jwt_token(token: &str, jwt_secret: &str) -> Result<LicenseClaims, String> {
    let key = DecodingKey::from_secret(jwt_secret.as_bytes());
    let mut validation = Validation::new(Algorithm::HS256);
    validation.validate_exp = true;

    decode::<LicenseClaims>(token, &key, &validation)
        .map(|data| data.claims)
        .map_err(|e| format!("JWT verification failed: {}", e))
}

/// Validate a presented API key against the configured ones.
///
/// A configured entry is either an Argon2id hash, verified with Argon2 (the
/// outcome cached for the process, keyed by an HMAC of the presented key), or
/// — during the transition — the key itself, compared in constant time. See
/// [`sawabona_core::security::api_keys`]. Logs nothing about either value.
///
/// `None` when Argon2id work remains: the middleware then verifies off the
/// worker thread with `KeyMatcher::verify_and_warm`. A key that has
/// authenticated once in this process is answered here, from the cache.
pub(crate) fn validate_api_key(key: &str, configured_keys: &[String]) -> Option<bool> {
    if configured_keys.is_empty() || key.is_empty() {
        // No API keys configured — reject all API key auth attempts
        return Some(false);
    }
    sawabona_core::security::KeyMatcher::global().quick(key, configured_keys)
}

/// The middleware's refusal, as the error actix expects.
fn refusal(error: ApiError) -> Error {
    let response = error.error_response();
    actix_web::error::InternalError::from_response(error, response).into()
}

/// Everything after "this key is valid": the optional security features, then
/// the key's role, environment and product scope stamped on the request.
fn admit_api_key(
    state: &web::Data<AppState>,
    req: &ServiceRequest,
    key: &str,
    security_context: &SecurityContext,
    path: &str,
) -> Result<(), ApiError> {
    // **What this key IS, before what it must present.** The optional checks
    // used to run here with nothing resolved, so the TOTP decision could not
    // tell a gateway's credential from an operator's — and refused both.
    let is_service_key = state.is_service_key(key);
    evaluate_optional_security(state, security_context, is_service_key)?;

    // Resolve the key's role and stamp tier/role/environment on the request so
    // handlers can gate without re-reading the header.
    let role = state.role_for_key(key);

    // Read-only keys are confined to safe methods: a leaked
    // monitoring/dashboard key can never mutate or escalate.
    if readonly_request_forbidden(role, req.method()) {
        warn!("Read-only API key attempted {} on {}", req.method(), path);
        return Err(ApiError::Forbidden(
            "This API key is read-only; it may only perform GET requests".to_string(),
        ));
    }

    req.extensions_mut()
        .insert(IsAdminRequest(role == KeyRole::Admin));
    req.extensions_mut().insert(RequestRole(role));
    // Scope the request to the key's environment (live/test) so handlers
    // create/list in the right sandbox.
    let env = state.environment_for_key(key).to_string();
    req.extensions_mut().insert(RequestEnvironment(env));
    // The products this key is confined to, if any (see
    // `middleware::product_scope`).
    let confined_to = state.products_for_key(key);
    req.extensions_mut()
        .insert(crate::middleware::product_scope::RequestProductScope(
            (!confined_to.is_empty()).then_some(confined_to),
        ));
    Ok(())
}

impl<S, B> Service<ServiceRequest> for AuthMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        // ── A CORS preflight carries no credentials, by design ──────────────
        //
        // The browser sends `OPTIONS` BEFORE the real request and deliberately
        // omits `Authorization` — it is asking whether it may send one at all.
        // Answering 401 refuses the question, so the browser never sends the
        // request it was asking about. Every cross-origin call to an
        // authenticated route died here, and it is invisible from inside the
        // engine: the refusal happens in the browser, and the only trace in the
        // log is a 401 on `OPTIONS` that reads like an unauthenticated caller.
        //
        // Nothing is granted by letting it through. A preflight has no body and
        // performs nothing; `actix-cors` answers it from the origin, method and
        // header lists in `create_router`, and the request that follows is
        // authenticated exactly as before.
        if req.method() == actix_web::http::Method::OPTIONS {
            return Box::pin(self.service.call(req));
        }

        // Skip auth for health check, unauthenticated bootstrap endpoints, and
        // webhook endpoints (webhooks use provider-signature verification
        // instead). The API description is among them only when the operator
        // opened it (`server.public_api_docs`); closed, it goes through the
        // checks below and its handler asks for an engine-operator key.
        let path = req.path().to_string();
        let docs_public = self
            .app_state
            .as_ref()
            .is_some_and(|s| s.config.server.public_api_docs);
        if path == "/health"
            || (docs_public && (path.starts_with("/api-docs") || path.starts_with("/swagger")))
            || path == "/api/v1/geometric-proof/challenge"
            || path == "/api/v1/geometric-proof/prove"
            || path == "/api/v1/licenses/validate"
            // Package-entitlement mint is self-authenticating exactly like
            // /validate: holding the license key AND solving the geometric-proof
            // challenge is the credential. Keep it bootstrap-open.
            || path == "/api/v1/licenses/package-entitlement"
            // Heartbeat is self-authenticating (the license key in the body
            // is the credential), like /validate — keep it bootstrap-open.
            || path == "/api/v1/licenses/heartbeat"
            // Self-service seat release is self-authenticating for the same
            // reason: the licence key IS the credential, and whoever holds it
            // can already activate a machine — a strictly larger power than
            // releasing one of their own.
            || path == "/api/v1/licenses/self/devices/release"
            // An offline token for its own licence: a validation answered in
            // advance, and the key already obtains the online one. The plan
            // decides whether it is allowed at all, inside the handler.
            || path == "/api/v1/licenses/self/offline-token"
            || path.starts_with("/api/v1/webhooks/")
            // A store's server notification carries the store's own signature
            // and none of our credentials — Apple, Google and Huawei do not
            // hold an API key of ours and never will. Same posture as a
            // payment webhook: open at the middleware, authenticated inside
            // the handler by the store's adapter, which refuses anything it
            // cannot check.
            || path.starts_with("/api/v1/store-notifications/")
            // Catalog snapshot path: public reads gated by Ed25519
            // signature on the body, NOT by middleware-level auth.
            // The optional ReadToken gate (when enabled) is checked
            // inside the handler itself.
            || path == "/api/v1/catalog/public-key"
            || path == "/api/v1/catalogue"
            // Where a prepaid period can be bought. Public with the catalogue
            // and for the same reason: a pricing page reads it before it can
            // offer mobile money, and it has no key. Registering the route in
            // the same scope was not enough — this list is matched on the exact
            // path, so a route added beside a public one is private.
            || path == "/api/v1/catalogue/markets"
            || (path.starts_with("/api/v1/products/")
                && path.ends_with("/catalog-snapshot"))
        {
            let fut = self.service.call(req);
            return Box::pin(async move {
                let res = fut.await?;
                Ok(res)
            });
        }

        // Use app_state from middleware if available
        let app_state = self.app_state.clone();

        // Trusted proxies drive client-IP resolution; empty when no app state,
        // so the peer address is used verbatim (a forwarded header alone is
        // never trusted).
        let trusted_proxies: Vec<String> = app_state
            .as_ref()
            .map(|s| s.config.security.trusted_proxies.clone())
            .unwrap_or_default();

        // Extract security context from request (trusted-proxy-aware client IP)
        let security_context = SecurityContext::from_request(req.request(), &trusted_proxies);

        // Check for Authorization header and clone it before moving req
        let auth_header = req
            .headers()
            .get("Authorization")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());

        // Perform security checks synchronously before calling service
        if let Some(auth_str) = &auth_header {
            if let Some(token) = auth_str.strip_prefix("Bearer ") {
                // Validate JWT token signature and expiration
                if let Some(state) = &app_state {
                    let claims = match validate_jwt_token(token, state.jwt_secret()) {
                        Ok(claims) => claims,
                        Err(e) => {
                            warn!("JWT validation failed for {}: {}", path, e);

                            // Log security event
                            if let Ok(mut monitor) = state.security_monitor().lock() {
                                let event = SecurityEvent::new(
                                    SecurityEventType::InvalidToken,
                                    None,
                                    security_context.ip_address.clone(),
                                    format!("JWT validation failed: {}", e),
                                );
                                let _ = monitor.log_event(event);
                            }

                            let error =
                                ApiError::Unauthorized(format!("Invalid Bearer token: {}", e));
                            let response = error.error_response();
                            return Box::pin(async move {
                                Err(
                                    actix_web::error::InternalError::from_response(error, response)
                                        .into(),
                                )
                            });
                        }
                    };

                    // A Bearer token is a licence token (what
                    // `/api/v1/licenses/validate` hands SDK clients), told apart
                    // by its `token_type` claim.
                    let is_license_token = claims.token_type == LICENSE_TOKEN_TYPE;

                    // A license JWT authenticates a *license*, not a management
                    // principal. Confine it to the license-scoped surface and
                    // reject management routes here at the middleware — do NOT
                    // let it fall through to a handler with the default `Write`
                    // role. (Bootstrap-open license endpoints — validate /
                    // heartbeat / proof / catalog — are skipped before auth and
                    // never reach this branch.)
                    if is_license_token {
                        if !license_token_path_allowed(req.method(), &path) {
                            warn!("License JWT rejected on management route {}", path);
                            if let Ok(mut monitor) = state.security_monitor().lock() {
                                let event = SecurityEvent::new(
                                    SecurityEventType::SuspiciousActivity,
                                    None,
                                    security_context.ip_address.clone(),
                                    format!("License token attempted management route: {}", path),
                                );
                                let _ = monitor.log_event(event);
                            }
                            let error = ApiError::Forbidden(
                                "License tokens may not access management endpoints".to_string(),
                            );
                            let response = error.error_response();
                            return Box::pin(async move {
                                Err(
                                    actix_web::error::InternalError::from_response(error, response)
                                        .into(),
                                )
                            });
                        }
                        // Bind the request to the token's license so handlers can
                        // reject a license token that targets another license's
                        // device / usage record (per-resource ownership). A license
                        // token MUST carry a valid-UUID `license_id`; a malformed
                        // claim is rejected with 401 rather than silently degraded
                        // to a `None` scope, which `enforce_license_ownership` would
                        // treat as unscoped (fully allowed) — turning a bad claim
                        // into a per-resource authorization bypass.
                        let license_scope = match uuid::Uuid::parse_str(&claims.license_id) {
                            Ok(id) => id,
                            Err(e) => {
                                warn!(
                                    "License JWT with non-UUID license_id claim '{}' on {}: {}",
                                    claims.license_id, path, e
                                );
                                if let Ok(mut monitor) = state.security_monitor().lock() {
                                    let event = SecurityEvent::new(
                                        SecurityEventType::InvalidToken,
                                        None,
                                        security_context.ip_address.clone(),
                                        format!(
                                            "License token has malformed license_id claim: {}",
                                            claims.license_id
                                        ),
                                    );
                                    let _ = monitor.log_event(event);
                                }
                                let error = ApiError::Unauthorized(
                                    "Invalid license token: malformed license_id claim".to_string(),
                                );
                                let response = error.error_response();
                                return Box::pin(async move {
                                    Err(actix_web::error::InternalError::from_response(
                                        error, response,
                                    )
                                    .into())
                                });
                            }
                        };
                        // Stamp an explicit restricted role (and clear any admin
                        // marker) so no handler ever treats a license token as a
                        // Write-capable management key.
                        req.extensions_mut()
                            .insert(RequestRole(KeyRole::LicenseClient));
                        req.extensions_mut().insert(IsAdminRequest(false));
                        req.extensions_mut()
                            .insert(RequestLicenseScope(Some(license_scope)));
                        req.extensions_mut()
                            .insert(RequestLicenseCredential(claims.credential.clone()));
                    }

                    // **Any other Bearer token is refused.** It was sent to a
                    // session store that nothing ever wrote to, which refused
                    // it only while session validation was on. With the flag
                    // off, a signed JWT that was not a licence token reached
                    // the handlers with the default `Write` role and no scope.
                    // Management calls authenticate with `ApiKey`.
                    if !is_license_token {
                        warn!("Non-licence Bearer token rejected on {}", path);
                        if let Ok(mut monitor) = state.security_monitor().lock() {
                            let event = SecurityEvent::new(
                                SecurityEventType::InvalidToken,
                                None,
                                security_context.ip_address.clone(),
                                format!("Bearer token of type {:?} refused", claims.token_type),
                            );
                            let _ = monitor.log_event(event);
                        }
                        let error = ApiError::Unauthorized(
                            "A Bearer token must be a licence token; management calls use \
                             `Authorization: ApiKey <key>`"
                                .to_string(),
                        );
                        let response = error.error_response();
                        return Box::pin(async move {
                            Err(
                                actix_web::error::InternalError::from_response(error, response)
                                    .into(),
                            )
                        });
                    }

                    // The IP allowlist and TOTP used to be checked HERE, and
                    // only here — inside the branch that authenticates a
                    // LICENCE token. A licence token is held by an end user's
                    // device, anywhere in the world, so an address allowlist on
                    // it would refuse every customer and a second factor has
                    // nobody to prompt. Meanwhile every management API key —
                    // the credentials that mint licences, configure payment
                    // providers and map store products — went past both. They
                    // are evaluated on the API-key branch now, in
                    // `evaluate_optional_security`.
                } else {
                    // No AppState available — cannot validate JWT, reject
                    warn!("No AppState available for JWT validation on {}", path);
                    let error =
                        ApiError::Unauthorized("Authentication service unavailable".to_string());
                    let response = error.error_response();
                    return Box::pin(async move {
                        Err(actix_web::error::InternalError::from_response(error, response).into())
                    });
                }
            } else if let Some(key) = auth_str.strip_prefix("ApiKey ") {
                let Some(state) = app_state.clone() else {
                    warn!("Invalid API key for {}", path);
                    let error = refusal(ApiError::Unauthorized("Invalid API key".to_string()));
                    return Box::pin(async move { Err(error) });
                };
                match validate_api_key(key, state.api_keys()) {
                    Some(true) => {
                        if let Err(error) =
                            admit_api_key(&state, &req, key, &security_context, &path)
                        {
                            let error = refusal(error);
                            return Box::pin(async move { Err(error) });
                        }
                    }
                    Some(false) => {
                        warn!("Invalid API key for {}", path);
                        let error = refusal(ApiError::Unauthorized("Invalid API key".to_string()));
                        return Box::pin(async move { Err(error) });
                    }
                    None => {
                        // Argon2id work remains: done on the blocking pool,
                        // with a bounded number of slots, while this request
                        // waits without holding the worker thread.
                        let key = key.to_string();
                        let entries = state.api_keys().to_vec();
                        let warm = state.key_entries_to_warm();
                        let service = Rc::clone(&self.service);
                        return Box::pin(async move {
                            let matcher = sawabona_core::security::KeyMatcher::global();
                            match matcher.verify_and_warm(key.clone(), entries, warm).await {
                                Ok(true) => {}
                                Ok(false) => {
                                    warn!("Invalid API key for {}", path);
                                    return Err(refusal(ApiError::Unauthorized(
                                        "Invalid API key".to_string(),
                                    )));
                                }
                                Err(_) => {
                                    warn!("API key verification busy for {}", path);
                                    return Err(refusal(ApiError::ServiceUnavailable(
                                        "Too many API keys are being verified at once; retry \
                                         shortly"
                                            .to_string(),
                                    )));
                                }
                            }
                            admit_api_key(&state, &req, &key, &security_context, &path)
                                .map_err(refusal)?;
                            service.call(req).await
                        });
                    }
                }
            } else {
                warn!("Invalid Authorization header format for {}", path);
                let error = ApiError::Unauthorized(
                    "Invalid Authorization header format. Use 'Bearer <token>' or 'ApiKey <key>'"
                        .to_string(),
                );
                let response = error.error_response();
                return Box::pin(async move {
                    Err(actix_web::error::InternalError::from_response(error, response).into())
                });
            }
        } else {
            warn!("Missing Authorization header for {}", path);
            let error = ApiError::Unauthorized("Missing Authorization header".to_string());
            let response = error.error_response();
            return Box::pin(async move {
                Err(actix_web::error::InternalError::from_response(error, response).into())
            });
        }

        // All checks passed.
        let fut = self.service.call(req);
        Box::pin(async move {
            let res = fut.await?;
            Ok(res)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use sawabona_core::services::license::LicenseClaims;

    fn make_jwt(secret: &str, exp_offset_secs: i64) -> String {
        let now = chrono::Utc::now().timestamp();
        let claims = LicenseClaims {
            token_type: LICENSE_TOKEN_TYPE.to_string(),
            license_id: uuid::Uuid::new_v4().to_string(),
            product_id: uuid::Uuid::new_v4().to_string(),
            device_fingerprint: Some("test-device".to_string()),
            plan: None,
            tier: None,
            features: Vec::new(),
            entitlements: None,
            credential: None,
            iat: now,
            exp: now + exp_offset_secs,
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .unwrap()
    }

    #[test]
    fn test_validate_api_key_valid() {
        let keys = vec!["key-abc-123".to_string(), "key-def-456".to_string()];
        assert_eq!(validate_api_key("key-abc-123", &keys), Some(true));
        assert_eq!(validate_api_key("key-def-456", &keys), Some(true));
    }

    #[test]
    fn test_validate_api_key_hashed() {
        use sawabona_core::security::ApiKeyManager;
        let keys = vec![
            ApiKeyManager::hash_key("key-hashed-1").unwrap(),
            "key-plain-2".to_string(),
        ];
        // Plaintext answers at once; a hash not yet verified needs the slow
        // path (None), then answers from the cache.
        assert_eq!(validate_api_key("key-plain-2", &keys), Some(true));
        assert_eq!(validate_api_key("key-hashed-1", &keys), None);
        let matcher = sawabona_core::security::KeyMatcher::global();
        assert!(matcher.any("key-hashed-1", &keys));
        assert!(!matcher.any("key-hashed-x", &keys));
        assert_eq!(validate_api_key("key-hashed-1", &keys), Some(true));
        assert_eq!(validate_api_key("key-hashed-x", &keys), Some(false));
    }

    #[test]
    fn test_validate_api_key_invalid() {
        let keys = vec!["key-abc-123".to_string()];
        assert_eq!(validate_api_key("wrong-key", &keys), Some(false));
    }

    #[test]
    fn test_validate_api_key_empty_config() {
        assert_eq!(validate_api_key("any-key", &[]), Some(false));
    }

    // ---- role scoping tests ----

    #[test]
    fn operator_requires_unconfined_admin() {
        use crate::middleware::{tenant::RequestTenantScope, RequestProductScope};
        let req = actix_web::test::TestRequest::default().to_http_request();
        assert!(require_operator(&req).is_err());
        req.extensions_mut().insert(IsAdminRequest(true));
        assert!(require_operator(&req).is_ok());
        req.extensions_mut()
            .insert(RequestProductScope(Some(vec!["product".into()])));
        assert!(require_operator(&req).is_err());
        req.extensions_mut().insert(RequestProductScope(None));
        req.extensions_mut()
            .insert(RequestTenantScope(Some("tenant".into())));
        assert!(require_operator(&req).is_err());
        req.extensions_mut().insert(RequestTenantScope(None));
        assert!(require_operator(&req).is_ok());
    }

    #[test]
    fn environment_is_scoped_to_management_credentials() {
        let req = actix_web::test::TestRequest::default().to_http_request();
        // A public SDK or licence JWT is checked by its own credential.
        assert!(enforce_license_environment(&req, "test").is_ok());
        for environment in ["test", "live"] {
            req.extensions_mut()
                .insert(RequestEnvironment(environment.into()));
            assert!(enforce_license_environment(&req, environment).is_ok());
            let other = if environment == "test" {
                "live"
            } else {
                "test"
            };
            assert!(enforce_license_environment(&req, other).is_err());
        }
    }

    #[test]
    fn test_resolve_key_role() {
        let admin = vec!["admin-k".to_string()];
        let readonly = vec!["ro-k".to_string()];
        assert_eq!(
            resolve_key_role("admin-k", &admin, &readonly),
            KeyRole::Admin
        );
        assert_eq!(
            resolve_key_role("ro-k", &admin, &readonly),
            KeyRole::ReadOnly
        );
        // Unlisted key → Write (back-compat default).
        assert_eq!(
            resolve_key_role("plain-k", &admin, &readonly),
            KeyRole::Write
        );
        // Admin wins if a key is (mis)listed in both.
        assert_eq!(
            resolve_key_role("admin-k", &admin, &["admin-k".to_string()]),
            KeyRole::Admin
        );
    }

    #[test]
    fn test_readonly_request_forbidden() {
        use actix_web::http::Method;
        // Read-only may only do safe methods.
        assert!(readonly_request_forbidden(KeyRole::ReadOnly, &Method::POST));
        assert!(readonly_request_forbidden(
            KeyRole::ReadOnly,
            &Method::DELETE
        ));
        assert!(!readonly_request_forbidden(KeyRole::ReadOnly, &Method::GET));
        assert!(!readonly_request_forbidden(
            KeyRole::ReadOnly,
            &Method::HEAD
        ));
        // Write/Admin are never blocked by this gate.
        assert!(!readonly_request_forbidden(KeyRole::Write, &Method::POST));
        assert!(!readonly_request_forbidden(KeyRole::Admin, &Method::DELETE));
    }

    // ---- license-token surface tests ----

    #[test]
    fn test_license_token_path_allowed_surface() {
        // The two routes, with their methods. Nothing else.
        assert!(license_token_path_allowed(
            &Method::POST,
            "/api/v1/licenses/usage"
        ));
        assert!(license_token_path_allowed(
            &Method::GET,
            "/api/v1/licenses/xyz/devices"
        ));
    }

    #[test]
    fn test_a_licence_token_may_not_release_a_seat_for_free() {
        // The operator's seat release charges no transfer allowance, which is
        // right for an operator acting on a customer's behalf and wrong for the
        // customer: release, reactivate elsewhere, repeat, and the allowance the
        // plan sells is a number nobody has to respect. A holder releases their
        // own seat through `/api/v1/licenses/self/devices/release`, which spends
        // it inside the transaction that frees the seat.
        assert!(!license_token_path_allowed(
            &Method::POST,
            "/api/v1/devices/dev-1/deactivate"
        ));
        assert!(!license_token_path_allowed(
            &Method::DELETE,
            "/api/v1/devices/dev-1"
        ));
    }

    #[test]
    fn test_the_method_is_part_of_the_decision() {
        // A path that is allowed for one method is not allowed for another, so
        // a route added under an allowed prefix is refused until somebody
        // writes it down.
        assert!(!license_token_path_allowed(
            &Method::DELETE,
            "/api/v1/licenses/xyz/devices"
        ));
        assert!(!license_token_path_allowed(
            &Method::GET,
            "/api/v1/licenses/usage"
        ));
    }

    #[test]
    fn test_license_token_path_forbidden_management() {
        // Management routes are OFF the license-scoped surface.
        for p in [
            "/api/v1/licenses",
            "/api/v1/licenses/abc",
            "/api/v1/licenses/abc/revoke",
            "/api/v1/licenses/abc/rotate",
            "/api/v1/licenses/abc/transfer",
            "/api/v1/licenses/abc/offline-token",
            "/api/v1/products",
            "/api/v1/products/abc",
            "/api/v1/plans",
            "/api/v1/tenant",
            "/api/v1/admin/read-tokens",
            "/api/v1/admin/payments/providers",
            "/api/v1/webhook-endpoints",
        ] {
            for method in [Method::GET, Method::POST, Method::DELETE, Method::PUT] {
                assert!(
                    !license_token_path_allowed(&method, p),
                    "management route {method} {p} must be rejected for license tokens"
                );
            }
        }
    }

    // ---- license ownership binding tests ----

    #[test]
    fn test_enforce_license_ownership_binds_to_token_license() {
        use actix_web::test::TestRequest;
        let license_a = uuid::Uuid::new_v4();
        let license_b = uuid::Uuid::new_v4();

        // A license token bound to A may touch A's resource...
        let req = TestRequest::default().to_http_request();
        req.extensions_mut()
            .insert(RequestLicenseScope(Some(license_a)));
        assert!(enforce_license_ownership(&req, &license_a).is_ok());

        // ...but NOT license B's resource → 404 (non-oracle).
        assert!(matches!(
            enforce_license_ownership(&req, &license_b),
            Err(ApiError::NotFound(_))
        ));
    }

    #[test]
    fn test_enforce_license_ownership_unscoped_caller_allowed() {
        use actix_web::test::TestRequest;
        let any_license = uuid::Uuid::new_v4();

        // Explicit None scope (API key / gateway) → allowed.
        let req = TestRequest::default().to_http_request();
        req.extensions_mut().insert(RequestLicenseScope(None));
        assert!(enforce_license_ownership(&req, &any_license).is_ok());

        // No scope stamped at all (non-license auth) → also allowed.
        let req2 = TestRequest::default().to_http_request();
        assert!(enforce_license_ownership(&req2, &any_license).is_ok());
    }

    // ---- require_admin tests ----

    #[test]
    fn test_require_admin_allows_admin_marker() {
        use actix_web::test::TestRequest;
        let req = TestRequest::default().to_http_request();
        req.extensions_mut().insert(IsAdminRequest(true));
        assert!(require_admin(&req).is_ok());
    }

    #[test]
    fn test_require_admin_rejects_non_admin_marker() {
        use actix_web::test::TestRequest;
        let req = TestRequest::default().to_http_request();
        req.extensions_mut().insert(IsAdminRequest(false));
        assert!(matches!(require_admin(&req), Err(ApiError::Forbidden(_))));
    }

    #[test]
    fn test_require_admin_rejects_missing_marker() {
        use actix_web::test::TestRequest;
        // No IsAdminRequest stamped (e.g. JWT auth) → defaults to not-admin → 403.
        let req = TestRequest::default().to_http_request();
        assert!(matches!(require_admin(&req), Err(ApiError::Forbidden(_))));
    }

    // ---- validate_jwt_token tests ----

    #[test]
    fn test_validate_jwt_valid_token() {
        let secret = "test-jwt-secret";
        let token = make_jwt(secret, 3600); // expires in 1 hour
        let result = validate_jwt_token(&token, secret);
        assert!(result.is_ok());
        let claims = result.unwrap();
        assert_eq!(claims.device_fingerprint, Some("test-device".to_string()));
    }

    #[test]
    fn test_validate_jwt_expired_token() {
        let secret = "test-jwt-secret";
        let token = make_jwt(secret, -3600); // expired 1 hour ago
        let result = validate_jwt_token(&token, secret);
        assert!(result.is_err());
        let err_msg = result.unwrap_err();
        assert!(
            err_msg.contains("expired") || err_msg.contains("Expired") || err_msg.contains("JWT"),
            "Expected expiration error, got: {}",
            err_msg
        );
    }

    #[test]
    fn test_validate_jwt_wrong_secret() {
        let token = make_jwt("secret-a", 3600);
        let result = validate_jwt_token(&token, "secret-b");
        assert!(result.is_err());
    }

    #[test]
    fn test_validate_jwt_garbage_token() {
        let result = validate_jwt_token("not.a.jwt", "secret");
        assert!(result.is_err());
    }

    // ---- AuthMiddleware construction ----

    #[test]
    fn test_auth_middleware_new() {
        let m = AuthMiddleware::new();
        assert!(m.app_state.is_none());
    }

    #[test]
    fn test_auth_middleware_default() {
        let m = AuthMiddleware::default();
        assert!(m.app_state.is_none());
    }
}
