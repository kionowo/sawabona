//! One door in: the edge secret.
//!
//! The service is published behind a CDN on its own hostname, and the platform
//! that runs it ALSO answers on a platform hostname that the CDN never sees.
//! Everything the CDN adds — the WAF, the TLS floor, the real client address —
//! is worth nothing while that second door stands open, and on 2026-09-07 it
//! did: every service answered `200` on its platform hostname.
//!
//! The CDN is told to add `X-Edge-Auth: <secret>` to every request it forwards,
//! and so is every console that proxies to this service. A request that carries
//! the secret came through a door we control; one that does not is refused,
//! with a code a client can branch on, unless it names an internal host.
//!
//! **Why a header and not the peer address.** TLS ends at the platform's edge,
//! so the TCP peer this process sees is the platform's proxy for every request,
//! whoever sent it. There is no address to allow-list.
//!
//! **Why an internal host is trusted without the secret.** Neighbouring
//! services call this one over the private network, naming it by its private
//! hostname. The platform edge routes by `Host` and refuses to forward a name
//! it does not publish (verified 2026-09-07: `Host: <private name>` through the
//! public edge answers 404 from the edge, never from this process). So a
//! request that arrived carrying the private name did not come through the
//! edge. The peer address must be a non-routable one too — belt and braces,
//! at no cost to a legitimate caller.
//!
//! `/health` is exempt: the platform probes it from inside, with no header, and
//! a probe that fails keeps the previous image in service — which is the
//! failure that looks like a code defect and is not.

use std::future::{ready, Ready};
use std::net::IpAddr;
use std::sync::Arc;

use actix_web::{
    body::EitherBody,
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    http::header::HeaderMap,
    Error, HttpMessage, HttpResponse,
};
use futures::future::LocalBoxFuture;
use sawabona_core::config::SecurityFeatureConfig;
use sawabona_core::crypto::constant_time_compare;

use crate::error::ErrorResponse;

/// The header the edge — and every console proxying to this service — sets.
pub const EDGE_HEADER: &str = "x-edge-auth";

/// The header the CDN sets to the address of the client it is forwarding for.
/// Honoured only on a request that proved it came through the CDN.
pub const CLIENT_IP_HEADER: &str = "cf-connecting-ip";

/// The refusal code. Published in `docs/reference/REFUSAL-CODES.md`; a test
/// fails the build if it is not.
pub const REASON: &str = "edge_required";

/// Which door a request came through. Stamped on the request for the parts
/// that need to know who the client is (rate limiting, audit).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EdgeSource {
    /// Through the CDN, or a console that proxies to us: carried the secret.
    /// `CF-Connecting-IP` is the client.
    Edge,
    /// Over the private network, naming an internal host. The peer is the
    /// client.
    Internal,
}

/// What the middleware decided.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Let through; stamp the source when there is one to stamp.
    Allow(Option<EdgeSource>),
    /// 403 `edge_required`.
    Refuse,
}

pub struct EdgeAuthMiddleware {
    secret: Option<Arc<Vec<u8>>>,
    internal_hosts: Arc<Vec<String>>,
}

impl EdgeAuthMiddleware {
    pub fn from_config(security: &SecurityFeatureConfig) -> Self {
        let secret = security
            .edge_secret
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| Arc::new(s.as_bytes().to_vec()));
        let internal_hosts = Arc::new(
            security
                .internal_hosts
                .iter()
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect(),
        );
        Self {
            secret,
            internal_hosts,
        }
    }
}

/// The decision, as a pure function of what the request shows.
pub fn classify(
    path: &str,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    secret: Option<&[u8]>,
    internal_hosts: &[String],
) -> Verdict {
    if path == "/health" {
        return Verdict::Allow(None);
    }
    let Some(secret) = secret else {
        // Not configured. Refused at start-up outside development, so this is
        // a developer's laptop.
        return Verdict::Allow(None);
    };
    if let Some(presented) = headers.get(EDGE_HEADER) {
        if constant_time_compare(presented.as_bytes(), secret) {
            return Verdict::Allow(Some(EdgeSource::Edge));
        }
        // A wrong secret is a wrong secret, whatever else the request says.
        return Verdict::Refuse;
    }
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .map(strip_port)
        .unwrap_or_default();
    let names_internal_host = !host.is_empty() && internal_hosts.iter().any(|h| h == &host);
    if names_internal_host && peer.is_some_and(is_non_routable) {
        return Verdict::Allow(Some(EdgeSource::Internal));
    }
    Verdict::Refuse
}

/// `host:port` → `host`, lowercased; a bracketed IPv6 literal keeps its brackets.
fn strip_port(host: &str) -> String {
    let host = host.trim();
    let bare = if host.starts_with('[') {
        host.split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        host.split(':').next().unwrap_or_default().to_string()
    };
    bare.to_ascii_lowercase()
}

/// Loopback, private, link-local, unique-local, or an IPv4-mapped one of those.
/// `IpAddr::is_global` is not stable; this is the part of it we need.
fn is_non_routable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_routable(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // fe80::/10 link local
        }
    }
}

impl<S, B> Transform<S, ServiceRequest> for EdgeAuthMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type InitError = ();
    type Transform = EdgeAuthMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(EdgeAuthMiddlewareService {
            service,
            secret: self.secret.clone(),
            internal_hosts: self.internal_hosts.clone(),
        }))
    }
}

pub struct EdgeAuthMiddlewareService<S> {
    service: S,
    secret: Option<Arc<Vec<u8>>>,
    internal_hosts: Arc<Vec<String>>,
}

impl<S, B> Service<ServiceRequest> for EdgeAuthMiddlewareService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<EitherBody<B>>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        let verdict = classify(
            req.path(),
            req.headers(),
            req.peer_addr().map(|a| a.ip()),
            self.secret.as_deref().map(Vec::as_slice),
            &self.internal_hosts,
        );
        match verdict {
            Verdict::Allow(source) => {
                if let Some(source) = source {
                    req.extensions_mut().insert(source);
                }
                let fut = self.service.call(req);
                Box::pin(async move { fut.await.map(ServiceResponse::map_into_left_body) })
            }
            Verdict::Refuse => {
                tracing::warn!(
                    path = %req.path(),
                    host = ?req.headers().get("host").and_then(|v| v.to_str().ok()),
                    "refused: reached without the edge secret ({REASON})"
                );
                let body = ErrorResponse {
                    error: "forbidden".to_string(),
                    message: "This service is reached through its public hostname. \
                              Direct platform access is not accepted."
                        .to_string(),
                    status: 403,
                    reason: Some(REASON.to_string()),
                    resets_at: None,
                };
                let res = HttpResponse::Forbidden().json(body).map_into_right_body();
                Box::pin(async move { Ok(req.into_response(res)) })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::http::header::{HeaderName, HeaderValue};
    use std::net::{Ipv4Addr, Ipv6Addr};

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(
                HeaderName::from_lowercase(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn internal() -> Vec<String> {
        vec!["engine.railway.internal".to_string()]
    }

    fn public_peer() -> Option<IpAddr> {
        Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)))
    }

    fn private_peer() -> Option<IpAddr> {
        Some(IpAddr::V6(Ipv6Addr::new(0xfd12, 0x1, 0, 0, 0, 0, 0, 0x7)))
    }

    #[test]
    fn the_right_secret_opens_the_door_and_names_the_edge() {
        let h = headers(&[("x-edge-auth", std::str::from_utf8(SECRET).unwrap())]);
        assert_eq!(
            classify(
                "/api/v1/licenses/validate",
                &h,
                public_peer(),
                Some(SECRET),
                &internal()
            ),
            Verdict::Allow(Some(EdgeSource::Edge))
        );
    }

    #[test]
    fn a_wrong_secret_is_refused_even_from_an_internal_host() {
        let h = headers(&[
            ("x-edge-auth", "nope"),
            ("host", "engine.railway.internal:8000"),
        ]);
        assert_eq!(
            classify(
                "/api/v1/tenant",
                &h,
                private_peer(),
                Some(SECRET),
                &internal()
            ),
            Verdict::Refuse
        );
    }

    #[test]
    fn no_secret_and_a_public_host_is_refused() {
        let h = headers(&[("host", "engine-production.up.railway.app")]);
        assert_eq!(
            classify(
                "/api/v1/tenant",
                &h,
                public_peer(),
                Some(SECRET),
                &internal()
            ),
            Verdict::Refuse
        );
    }

    #[test]
    fn an_internal_host_from_the_private_network_needs_no_secret() {
        let h = headers(&[("host", "Engine.Railway.Internal:8000")]);
        assert_eq!(
            classify(
                "/api/v1/tenant",
                &h,
                private_peer(),
                Some(SECRET),
                &internal()
            ),
            Verdict::Allow(Some(EdgeSource::Internal))
        );
    }

    #[test]
    fn an_internal_host_from_a_public_peer_is_refused() {
        let h = headers(&[("host", "engine.railway.internal:8000")]);
        assert_eq!(
            classify(
                "/api/v1/tenant",
                &h,
                public_peer(),
                Some(SECRET),
                &internal()
            ),
            Verdict::Refuse
        );
    }

    #[test]
    fn an_internal_host_with_no_peer_at_all_is_refused() {
        let h = headers(&[("host", "engine.railway.internal:8000")]);
        assert_eq!(
            classify("/api/v1/tenant", &h, None, Some(SECRET), &internal()),
            Verdict::Refuse
        );
    }

    #[test]
    fn health_is_probed_without_a_secret() {
        let h = headers(&[("host", "engine-production.up.railway.app")]);
        assert_eq!(
            classify("/health", &h, public_peer(), Some(SECRET), &internal()),
            Verdict::Allow(None)
        );
    }

    #[test]
    fn unconfigured_means_a_developer_laptop_and_nothing_is_checked() {
        let h = headers(&[("host", "localhost:8000")]);
        assert_eq!(
            classify("/api/v1/tenant", &h, public_peer(), None, &[]),
            Verdict::Allow(None)
        );
    }

    #[test]
    fn non_routable_covers_the_private_network_shapes() {
        assert!(is_non_routable("fd12::7".parse().unwrap()));
        assert!(is_non_routable("fe80::1".parse().unwrap()));
        assert!(is_non_routable("::1".parse().unwrap()));
        assert!(is_non_routable("10.0.0.4".parse().unwrap()));
        assert!(is_non_routable("::ffff:10.0.0.4".parse().unwrap()));
        assert!(!is_non_routable("203.0.113.9".parse().unwrap()));
        assert!(!is_non_routable("2606:4700::1111".parse().unwrap()));
    }

    #[test]
    fn strip_port_handles_names_and_ipv6_literals() {
        assert_eq!(
            strip_port("Engine.Railway.Internal:8000"),
            "engine.railway.internal"
        );
        assert_eq!(strip_port("[fd12::7]:8000"), "[fd12::7]");
        assert_eq!(strip_port("api.example"), "api.example");
    }

    #[actix_web::test]
    async fn the_response_carries_the_published_code() {
        use actix_web::{test, web, App};
        let security = SecurityFeatureConfig {
            edge_secret: Some(String::from_utf8(SECRET.to_vec()).unwrap()),
            internal_hosts: internal(),
            ..SecurityFeatureConfig::default()
        };
        let app = test::init_service(
            App::new()
                .wrap(EdgeAuthMiddleware::from_config(&security))
                .route("/api/v1/tenant", web::get().to(HttpResponse::Ok)),
        )
        .await;
        let req = test::TestRequest::get()
            .uri("/api/v1/tenant")
            .insert_header(("host", "engine-production.up.railway.app"))
            .to_request();
        let res = test::call_service(&app, req).await;
        assert_eq!(res.status(), 403);
        let body: serde_json::Value = test::read_body_json(res).await;
        assert_eq!(body["reason"], REASON);
        assert_eq!(body["error"], "forbidden");

        let req = test::TestRequest::get()
            .uri("/api/v1/tenant")
            .insert_header((EDGE_HEADER, std::str::from_utf8(SECRET).unwrap()))
            .to_request();
        assert_eq!(test::call_service(&app, req).await.status(), 200);
    }
}
