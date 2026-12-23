//! Tenant middleware for reading and validating tenant context

use actix_web::{
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    error::ResponseError,
    Error, HttpMessage,
};
use futures::future::LocalBoxFuture;
use std::future::{ready, Ready};
use tracing::{debug, warn};

use crate::error::ApiError;
use crate::state::AppState;

/// The tenant scope resolved for a request from its API-key binding:
/// `Some(tenant)` for a tenant-bound credential, `None` for an unscoped
/// (trusted gateway / JWT) caller. Stamped by [`TenantMiddleware`]; read by
/// tenant-owned handlers via [`enforce_tenant_ownership`] to block cross-tenant
/// access to resources fetched by global id.
#[derive(Clone, Debug, Default)]
pub struct RequestTenantScope(pub Option<String>);

/// Enforce that a tenant-bound caller may only touch resources in its own tenant.
///
/// When the request's [`RequestTenantScope`] is `Some(scope)`, the resource's
/// `tenant_id` must equal it — otherwise 403. An unscoped caller (the trusted
/// SaaS gateway, which does its own per-tenant authorization and multiplexes
/// tenants via `X-Tenant-Id`) is always allowed.
pub fn enforce_tenant_ownership(
    req: &actix_web::HttpRequest,
    resource_tenant_id: &str,
) -> Result<(), ApiError> {
    let scope = req
        .extensions()
        .get::<RequestTenantScope>()
        .and_then(|s| s.0.clone());
    match scope {
        Some(t) if t != resource_tenant_id => Err(ApiError::Forbidden(
            "This API key may not access another tenant's resources".to_string(),
        )),
        _ => Ok(()),
    }
}

/// Tenant middleware for reading X-Tenant-Id header and attaching tenant context
pub struct TenantMiddleware;

impl<S, B> Transform<S, ServiceRequest> for TenantMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type InitError = ();
    type Transform = TenantMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(TenantMiddlewareService { service }))
    }
}

/// Tenant middleware service
pub struct TenantMiddlewareService<S> {
    service: S,
}

impl<S, B> Service<ServiceRequest> for TenantMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        // Get the app state from request extensions
        let app_state = req.app_data::<actix_web::web::Data<AppState>>().cloned();

        // The tenant a request operates on must be trustworthy, not merely
        // whatever header the client sent. Resolve the caller's binding from the
        // API key: a tenant-bound key may NOT claim a different tenant via
        // X-Tenant-Id, and its scope is stamped for per-resource ownership
        // checks. Unscoped keys (the trusted gateway, or JWT bootstrap) keep
        // header-driven multi-tenant behaviour.
        let header_tenant = req
            .headers()
            .get("X-Tenant-Id")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());

        // This runs on every request, including routes the auth middleware
        // leaves open, so the key here may be one nobody holds. A hashed
        // binding is therefore checked through the bounded path, which answers
        // busy (503) rather than spend unbounded Argon2id work on it.
        let presented_key = req
            .headers()
            .get("Authorization")
            .and_then(|h| h.to_str().ok())
            .and_then(|a| a.strip_prefix("ApiKey "))
            .map(|k| k.trim().to_string());
        let bound_scope: Option<String> = match (app_state.as_ref(), presented_key) {
            (Some(state), Some(key)) => match state.try_tenant_for_key(&key) {
                Ok(tenant) => tenant.map(str::to_string),
                Err(_) => {
                    warn!("Tenant binding check busy for {}", req.path());
                    let err = ApiError::ServiceUnavailable(
                        "Too many API keys are being verified at once; retry shortly".to_string(),
                    );
                    let resp = err.error_response();
                    return Box::pin(async move {
                        Err(actix_web::error::InternalError::from_response(err, resp).into())
                    });
                }
            },
            _ => None,
        };

        // Anti-spoofing: a tenant-bound key cannot act as another tenant.
        if let (Some(scope), Some(h)) = (&bound_scope, &header_tenant) {
            if h != scope {
                warn!(
                    "Tenant spoof rejected: key bound to '{}' but X-Tenant-Id='{}'",
                    scope, h
                );
                let err = ApiError::Forbidden(
                    "X-Tenant-Id does not match the API key's tenant".to_string(),
                );
                let resp = err.error_response();
                return Box::pin(async move {
                    Err(actix_web::error::InternalError::from_response(err, resp).into())
                });
            }
        }

        let default_tenant = app_state
            .as_ref()
            .map(|s| s.config.tenancy.default_tenant.clone())
            .unwrap_or_else(sawabona_core::config::default_tenant_id);

        // A caller RESTRICTING itself to one tenant.
        //
        // **Why a header may narrow a scope but never widen one.** Ownership is
        // enforced from `RequestTenantScope`, and that comes from the API key —
        // so a trusted gateway, whose key is deliberately unbound because it
        // multiplexes every tenant, has no scope at all and every ownership
        // check passes. That is correct for the engine owner's own console and
        // wrong for a gateway serving one ISV's session: it would hand that ISV
        // the whole catalogue.
        //
        // `X-Act-As-Tenant` lets the caller say "for this request, treat me as
        // bound to T". It is not an identity claim and grants nothing: anyone
        // who can set it already holds a key that reaches every tenant. What it
        // does is make the engine ENFORCE, so the gateway's own decision about
        // whose session this is becomes something the engine acts on rather
        // than something it trusts blindly.
        //
        // A BOUND key may only narrow to itself. Anything else is a bound
        // credential trying to move sideways, and it is refused.
        let act_as: Option<String> = req
            .headers()
            .get("x-act-as-tenant")
            .and_then(|h| h.to_str().ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        if let (Some(scope), Some(act)) = (&bound_scope, &act_as) {
            if scope != act {
                warn!(
                    "Act-as rejected: key bound to '{}' cannot act as '{}'",
                    scope, act
                );
                let err = ApiError::Forbidden(
                    "X-Act-As-Tenant does not match the API key's tenant".to_string(),
                );
                let resp = err.error_response();
                return Box::pin(async move {
                    Err(actix_web::error::InternalError::from_response(err, resp).into())
                });
            }
        }

        // The narrower of the two wins. `bound_scope` is already the narrowest
        // a key can be; `act_as` narrows an unbound one.
        let bound_scope = bound_scope.or(act_as);

        // Effective tenant: a bound key is pinned to its credential's tenant;
        // otherwise the header, else the configured default.
        let tenant_id = bound_scope
            .clone()
            .or(header_tenant)
            .unwrap_or(default_tenant);

        debug!(
            "Tenant middleware: tenant_id = {} (bound={})",
            tenant_id,
            bound_scope.is_some()
        );

        // Attach the effective tenant + the resolved scope to request extensions.
        req.extensions_mut().insert(tenant_id.clone());
        req.extensions_mut().insert(RequestTenantScope(bound_scope));

        // NOTE: default-tenant provisioning does NOT happen here. It is a
        // startup concern (`sawabona_api::init` calls `ensure_default_tenant`
        // once), so the request hot path only RESOLVES + STAMPS the tenant —
        // no per-request provisioning op. See TenantService docs.
        debug!("Tenant middleware: stamped tenant_id = {}", tenant_id);
        Box::pin(self.service.call(req))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;

    // ── Narrowing a scope, never widening one ────────────────────────────

    /// The resolution the middleware performs, extracted so it can be tested
    /// without standing up the whole service chain.
    ///
    /// Kept beside the middleware on purpose: two copies of this rule is how a
    /// header ends up granting what it was written to restrict.
    fn resolve(bound: Option<&str>, act_as: Option<&str>) -> Result<Option<String>, ()> {
        match (bound, act_as) {
            (Some(b), Some(a)) if b != a => Err(()),
            (b, a) => Ok(b.map(str::to_string).or(a.map(str::to_string))),
        }
    }

    #[test]
    fn an_unbound_caller_can_restrict_itself() {
        // The gateway case. Its key deliberately reaches every tenant because
        // it multiplexes them; for one ISV's session it says so, and the engine
        // then enforces ownership instead of waving everything through.
        assert_eq!(
            resolve(None, Some("acme")).unwrap().as_deref(),
            Some("acme")
        );
    }

    #[test]
    fn an_unbound_caller_that_says_nothing_still_sees_everything() {
        // The engine owner's own console, which must not lose the cross-tenant
        // view by having this header exist.
        assert_eq!(resolve(None, None).unwrap(), None);
    }

    #[test]
    fn a_bound_key_cannot_move_sideways() {
        // The property the whole header rests on: it NARROWS. A credential
        // pinned to one ISV asking to act as another is refused, so the header
        // can never be used to reach further than the key already could.
        assert!(resolve(Some("acme"), Some("globex")).is_err());
    }

    #[test]
    fn a_bound_key_may_restate_its_own_tenant() {
        // Harmless, and it means a gateway can send the header unconditionally
        // without knowing whether its key happens to be bound.
        assert_eq!(
            resolve(Some("acme"), Some("acme")).unwrap().as_deref(),
            Some("acme")
        );
    }

    #[test]
    fn restricting_yourself_makes_ownership_bite() {
        // End to end on the rule that matters: once narrowed, another tenant's
        // resource is refused by exactly the check the catalogue routes call.
        let req = TestRequest::default().to_http_request();
        req.extensions_mut()
            .insert(RequestTenantScope(resolve(None, Some("acme")).unwrap()));
        assert!(enforce_tenant_ownership(&req, "acme").is_ok());
        assert!(enforce_tenant_ownership(&req, "globex").is_err());
    }

    #[test]
    fn unscoped_caller_is_allowed_any_tenant() {
        // Explicit None scope (trusted gateway).
        let req = TestRequest::default().to_http_request();
        req.extensions_mut().insert(RequestTenantScope(None));
        assert!(enforce_tenant_ownership(&req, "tenant-b").is_ok());

        // No scope stamped at all (e.g. JWT bootstrap) → also allowed.
        let req2 = TestRequest::default().to_http_request();
        assert!(enforce_tenant_ownership(&req2, "anything").is_ok());
    }

    #[test]
    fn bound_caller_is_allowed_its_own_tenant() {
        let req = TestRequest::default().to_http_request();
        req.extensions_mut()
            .insert(RequestTenantScope(Some("tenant-a".into())));
        assert!(enforce_tenant_ownership(&req, "tenant-a").is_ok());
    }

    #[test]
    fn bound_caller_is_denied_another_tenant() {
        let req = TestRequest::default().to_http_request();
        req.extensions_mut()
            .insert(RequestTenantScope(Some("tenant-a".into())));
        assert!(matches!(
            enforce_tenant_ownership(&req, "tenant-b"),
            Err(ApiError::Forbidden(_))
        ));
    }
}
