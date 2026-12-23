//! Request logging middleware

use actix_web::{
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    Error,
};
use futures::future::LocalBoxFuture;
use std::borrow::Cow;
use std::future::{ready, Ready};
use std::time::Instant;
use tracing::info;

/// Redact a plaintext license key from request paths before logging.
///
/// No current route carries the live key as a URL path segment — the key-in-URL
/// routes were removed in favour of the keyless usage endpoint and the
/// body-based lookup. This stays as defense-in-depth: should a `.../key/<key>`
/// or `.../<key>/usage` path ever appear again, logging the raw path would write
/// the key into application logs / SIEM / upstream access logs, violating the
/// hash-only "plaintext shown once, never re-exposed" doctrine. Replace the key
/// segment with `***`. Paths that carry a license UUID (revoke/rotate/etc.) are
/// NOT secret and pass through unchanged.
fn redact_sensitive_path(path: &str) -> Cow<'_, str> {
    if let Some(rest) = path.strip_prefix("/api/v1/licenses/key/") {
        if !rest.is_empty() {
            return Cow::Owned("/api/v1/licenses/key/***".to_string());
        }
    }
    if let Some(inner) = path.strip_prefix("/api/v1/licenses/") {
        if let Some(key) = inner.strip_suffix("/usage") {
            if !key.is_empty() && !key.contains('/') {
                return Cow::Owned("/api/v1/licenses/***/usage".to_string());
            }
        }
    }
    Cow::Borrowed(path)
}

/// Request logging middleware
pub struct RequestLoggingMiddleware;

impl<S, B> Transform<S, ServiceRequest> for RequestLoggingMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type InitError = ();
    type Transform = RequestLoggingMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(RequestLoggingMiddlewareService { service }))
    }
}

pub struct RequestLoggingMiddlewareService<S> {
    service: S,
}

impl<S, B> Service<ServiceRequest> for RequestLoggingMiddlewareService<S>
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
        let method = req.method().to_string();
        // Redact license-key-bearing paths so plaintext keys never reach logs.
        let path = redact_sensitive_path(req.path()).into_owned();
        let start = Instant::now();

        let fut = self.service.call(req);

        Box::pin(async move {
            let res = fut.await?;
            let duration = start.elapsed();
            let status = res.status();

            info!(
                method = %method,
                path = %path,
                status = status.as_u16(),
                duration_ms = duration.as_millis(),
                "Request completed"
            );

            Ok(res)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::redact_sensitive_path;

    #[test]
    fn redacts_license_key_lookup_path() {
        assert_eq!(
            redact_sensitive_path("/api/v1/licenses/key/saw_acme_widget_live_deadbeef_f0e1"),
            "/api/v1/licenses/key/***",
        );
    }

    #[test]
    fn redacts_usage_path_key_segment() {
        assert_eq!(
            redact_sensitive_path("/api/v1/licenses/saw_acme_widget_live_deadbeef_f0e1/usage"),
            "/api/v1/licenses/***/usage",
        );
    }

    #[test]
    fn leaves_uuid_and_other_paths_unchanged() {
        // UUID-bearing license routes are not secret — pass through.
        for p in [
            "/api/v1/licenses/3f2504e0-4f89-41d3-9a0c-0305e82c3301/revoke",
            "/api/v1/licenses/validate",
            "/health",
            "/api/v1/licenses/key/", // no key present
        ] {
            assert_eq!(redact_sensitive_path(p), p);
        }
    }
}
