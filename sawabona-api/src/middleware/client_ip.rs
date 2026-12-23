//! Trusted-proxy-aware client-IP resolution.
//!
//! A single source of truth for "who is the client?" shared by rate limiting,
//! IP-whitelist checks, and security monitoring so they never disagree.
//!
//! `X-Forwarded-For` is attacker-controlled: any direct client can set it. It
//! is therefore honoured **only** when the direct TCP peer is a configured
//! trusted proxy. Otherwise the peer address is used verbatim, so a direct
//! client cannot spoof its IP to dodge rate limits or a whitelist.

use std::net::{IpAddr, Ipv4Addr};

use actix_web::{HttpMessage, HttpRequest};

use crate::middleware::edge::{EdgeSource, CLIENT_IP_HEADER};

/// The client address of a request, for rate limiting and the audit trail.
///
/// A request that proved it came through the CDN (see
/// [`crate::middleware::edge`]) is keyed on the address the CDN forwards for —
/// `CF-Connecting-IP`, which the CDN overwrites on the way in, so nobody
/// upstream of it can choose it. Everything else goes through
/// [`resolve_client_ip`]: the peer, or `X-Forwarded-For` behind a configured
/// trusted proxy.
///
/// Before this existed the engine keyed every request off its TCP peer, and
/// behind the platform's edge that is one address for the whole Internet: one
/// rate-limit bucket for every customer, and an audit trail that named the
/// proxy for every unknown key.
pub fn client_ip_of(req: &HttpRequest, trusted_proxies: &[String]) -> IpAddr {
    if req.extensions().get::<EdgeSource>().copied() == Some(EdgeSource::Edge) {
        if let Some(ip) = req
            .headers()
            .get(CLIENT_IP_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            return ip;
        }
    }
    resolve_client_ip(
        req.peer_addr().map(|a| a.ip()),
        req.headers()
            .get("X-Forwarded-For")
            .and_then(|v| v.to_str().ok()),
        trusted_proxies,
    )
}

/// Resolve the real client IP.
///
/// - `peer_ip`: the direct TCP peer (`req.peer_addr().map(|a| a.ip())`).
/// - `forwarded_for`: the raw `X-Forwarded-For` header value, if present.
/// - `trusted_proxies`: peer IPs allowed to set forwarding headers.
///
/// Rules:
/// 1. No peer address at all → loopback (unroutable, safe default).
/// 2. Peer is **not** a trusted proxy → return the peer, ignore `XFF` entirely.
/// 3. Peer **is** a trusted proxy → walk the `XFF` chain right-to-left and
///    return the first hop that is not itself a trusted proxy (the real client
///    as seen from our trust boundary). A malformed hop, or an all-trusted /
///    empty chain, falls back to the peer — never to an attacker-chosen value.
pub fn resolve_client_ip(
    peer_ip: Option<IpAddr>,
    forwarded_for: Option<&str>,
    trusted_proxies: &[String],
) -> IpAddr {
    let Some(peer) = peer_ip else {
        return IpAddr::V4(Ipv4Addr::LOCALHOST);
    };

    // Only a trusted proxy may speak for another client.
    if !ip_is_trusted(peer, trusted_proxies) {
        return peer;
    }

    let Some(chain) = forwarded_for else {
        return peer;
    };

    // Right-to-left: skip our own trusted proxies to find the first upstream
    // hop we did not add. That hop is the client (or the closest proxy we do
    // not control).
    for hop in chain.split(',').rev() {
        let hop = hop.trim();
        if hop.is_empty() {
            continue;
        }
        match hop.parse::<IpAddr>() {
            // Another trusted proxy in the chain — keep walking outward.
            Ok(ip) if ip_is_trusted(ip, trusted_proxies) => continue,
            // First untrusted, well-formed hop = the real client.
            Ok(ip) => return ip,
            // Malformed chain — do not trust the rest; fall back to the peer.
            Err(_) => return peer,
        }
    }

    // Whole chain was trusted proxies (or empty) → the peer is as far as we go.
    peer
}

/// Whether `ip` matches one of the configured trusted-proxy addresses.
/// Entries that do not parse as an IP are ignored (never match).
fn ip_is_trusted(ip: IpAddr, trusted_proxies: &[String]) -> bool {
    trusted_proxies
        .iter()
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .any(|trusted| trusted == ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    #[test]
    fn direct_client_cannot_spoof_forwarded_for() {
        // No trusted proxies configured (default): XFF is ignored entirely.
        let ip = resolve_client_ip(Some(v4(203, 0, 113, 5)), Some("1.2.3.4"), &[]);
        assert_eq!(ip, v4(203, 0, 113, 5), "spoofed XFF must be ignored");
    }

    #[test]
    fn direct_client_spoof_ignored_even_with_other_trusted_proxies() {
        // Peer is a real client, not the trusted proxy — XFF must not be honoured.
        let trusted = vec!["10.0.0.1".to_string()];
        let ip = resolve_client_ip(Some(v4(203, 0, 113, 5)), Some("9.9.9.9"), &trusted);
        assert_eq!(ip, v4(203, 0, 113, 5));
    }

    #[test]
    fn trusted_proxy_forwards_real_client() {
        let trusted = vec!["10.0.0.1".to_string()];
        let ip = resolve_client_ip(Some(v4(10, 0, 0, 1)), Some("203.0.113.7"), &trusted);
        assert_eq!(
            ip,
            v4(203, 0, 113, 7),
            "real client from XFF via trusted proxy"
        );
    }

    #[test]
    fn trusted_proxy_chain_walks_to_first_untrusted_hop() {
        // client, edge-proxy, our-proxy — the last two are trusted.
        let trusted = vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()];
        let ip = resolve_client_ip(
            Some(v4(10, 0, 0, 2)),
            Some("203.0.113.9, 10.0.0.1, 10.0.0.2"),
            &trusted,
        );
        assert_eq!(ip, v4(203, 0, 113, 9));
    }

    #[test]
    fn trusted_proxy_with_malformed_chain_falls_back_to_peer() {
        let trusted = vec!["10.0.0.1".to_string()];
        let ip = resolve_client_ip(Some(v4(10, 0, 0, 1)), Some("not-an-ip"), &trusted);
        assert_eq!(ip, v4(10, 0, 0, 1), "malformed chain → safe peer fallback");
    }

    #[test]
    fn trusted_proxy_with_empty_chain_uses_peer() {
        let trusted = vec!["10.0.0.1".to_string()];
        let ip = resolve_client_ip(Some(v4(10, 0, 0, 1)), Some("  ,  "), &trusted);
        assert_eq!(ip, v4(10, 0, 0, 1));
    }

    #[test]
    fn missing_peer_defaults_to_loopback() {
        let ip = resolve_client_ip(None, Some("1.2.3.4"), &["1.2.3.4".to_string()]);
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
    }

    #[test]
    fn all_trusted_chain_uses_peer() {
        let trusted = vec!["10.0.0.1".to_string(), "10.0.0.2".to_string()];
        let ip = resolve_client_ip(Some(v4(10, 0, 0, 2)), Some("10.0.0.1, 10.0.0.2"), &trusted);
        assert_eq!(ip, v4(10, 0, 0, 2));
    }
}
