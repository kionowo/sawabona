//! SSRF guard for outbound webhook destinations.
//!
//! Sawabona POSTs to operator-supplied URLs. Without validation an operator (or
//! an attacker who can create endpoints) can point a webhook at loopback,
//! private, link-local, or cloud-metadata (169.254.169.254) services and make
//! Sawabona fetch them on their behalf. This module rejects such destinations
//! at endpoint-creation time AND re-validates the resolved address(es) right
//! before each delivery (a DNS name can rebind to a private address between the
//! two). Redirects are disabled at the HTTP-client level so a 3xx cannot escape
//! the check.

use crate::error::{Error, Result};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

/// Ports a webhook may target. Anything else (e.g. 22, 6379, 3306) is refused.
const ALLOWED_PORTS: &[u16] = &[80, 443];

/// The environment variable an operator lists private destinations in.
pub const PRIVATE_DESTINATIONS_VAR: &str = "SAWABONA_WEBHOOK_PRIVATE_DESTINATIONS";

/// The variable this replaced. Set, it is now a startup error.
pub const RETIRED_SUFFIXES_VAR: &str = "SAWABONA_WEBHOOK_TRUSTED_SUFFIXES";

/// One destination an operator has allowed on the private network.
///
/// A HOST AND A PORT, both exact. Not a suffix.
///
/// **What the suffix form did.** `SAWABONA_WEBHOOK_TRUSTED_SUFFIXES=.platform.internal`
/// exempted every host under that suffix from BOTH the port check and the
/// forbidden-address check. On a managed platform that suffix covers every
/// service in the account — ours and, where the namespace is shared, other
/// people's — on every port. So the guard that exists to stop Sawabona being
/// used as a relay into a private network was, for that whole namespace, not
/// running: a database on 5432, a Redis on 6379, another tenant's admin port.
/// One variable, set once for one legitimate destination, opened all of it.
///
/// An exact pair cannot do that. `gateway.internal:8000` allows one
/// service on one port; `db.internal:5432` is a separate decision the
/// operator has to take on purpose.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PrivateDestination {
    /// Lowercased, no brackets, no trailing dot.
    pub host: String,
    pub port: u16,
}

/// Strip what an operator may type around a host: brackets round an IPv6
/// literal, a trailing root dot, and case.
fn normalise_host(host: &str) -> String {
    host.trim()
        .trim_matches(|c| c == '[' || c == ']')
        .trim_end_matches('.')
        .to_lowercase()
}

/// Parse the operator's list, refusing anything that is not an exact pair.
///
/// Each entry is `host:port`, or an origin (`http://host:port`) for an operator
/// who prefers to paste a URL. A port is REQUIRED in the bare form: the whole
/// point is that the port is a decision, and a default would make it one nobody
/// took.
///
/// Every refusal names the entry, because a malformed list is a delivery that
/// stops working and an operator who cannot see why.
pub fn parse_private_destinations(raw: &str) -> Result<Vec<PrivateDestination>> {
    let mut out: Vec<PrivateDestination> = Vec::new();
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.starts_with('.') || entry.starts_with('*') {
            return Err(Error::validation(format!(
                "{PRIVATE_DESTINATIONS_VAR} entry '{entry}' looks like a suffix. \
                  Suffixes are no longer accepted: one exempted every host under \
                  it, on every port. List each destination as host:port."
            )));
        }

        let candidate = if entry.contains("://") {
            entry.to_string()
        } else {
            // `url::Url` needs a scheme to find a host and a port. The scheme
            // is not part of the decision — the pair is — so any of them does.
            format!("private://{entry}")
        };
        let parsed = url::Url::parse(&candidate).map_err(|e| {
            Error::validation(format!(
                "{PRIVATE_DESTINATIONS_VAR} entry '{entry}' is not a host:port or an origin: {e}"
            ))
        })?;
        if !parsed.path().is_empty() && parsed.path() != "/" {
            return Err(Error::validation(format!(
                "{PRIVATE_DESTINATIONS_VAR} entry '{entry}' carries a path. \
                  A destination is a host and a port; the path comes from the \
                  endpoint's own url."
            )));
        }
        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(Error::validation(format!(
                "{PRIVATE_DESTINATIONS_VAR} entry '{entry}' carries userinfo"
            )));
        }
        let host = parsed
            .host_str()
            .map(normalise_host)
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                Error::validation(format!(
                    "{PRIVATE_DESTINATIONS_VAR} entry '{entry}' has no host"
                ))
            })?;
        let port = parsed.port_or_known_default().ok_or_else(|| {
            Error::validation(format!(
                "{PRIVATE_DESTINATIONS_VAR} entry '{entry}' names no port. \
                  State it: the port is the decision, and a default is a \
                  decision nobody took."
            ))
        })?;

        let destination = PrivateDestination { host, port };
        if !out.contains(&destination) {
            out.push(destination);
        }
    }
    Ok(out)
}

/// The allowed destinations, read from the environment, refusing the retired
/// variable.
///
/// Called at startup so a bad list is a boot failure, and again on each
/// validation so a list that changed under a running process is honoured. Both
/// FAIL CLOSED: a list that does not parse allows nothing, and says why.
pub fn private_destinations() -> Result<Vec<PrivateDestination>> {
    if let Ok(retired) = std::env::var(RETIRED_SUFFIXES_VAR) {
        if !retired.trim().is_empty() {
            return Err(Error::validation(format!(
                "{RETIRED_SUFFIXES_VAR} is retired and is no longer honoured. It \
                  exempted every host under a DNS suffix, on every port, from the \
                  SSRF guard — a relay into the whole private network in one \
                  variable. Replace it with {PRIVATE_DESTINATIONS_VAR}, listing \
                  each destination as host:port (for example \
                  'vendor-gw.platform.internal:8000'). Left set, the engine \
                  refuses to start rather than pretend it is still doing \
                  something."
            )));
        }
    }
    match std::env::var(PRIVATE_DESTINATIONS_VAR) {
        Ok(raw) => parse_private_destinations(&raw),
        Err(_) => Ok(Vec::new()),
    }
}

/// True when the operator listed exactly this host on exactly this port.
fn destination_is_allowed(allowed: &[PrivateDestination], host: &str, port: u16) -> bool {
    let host = normalise_host(host);
    allowed.iter().any(|d| d.host == host && d.port == port)
}

/// Bound on how long host resolution may block. Without it a hostile or slow
/// resolver can hang a delivery worker indefinitely (the request timeout only
/// starts once a connection is attempted). Applied around `lookup_host`.
pub const DNS_RESOLUTION_TIMEOUT_SECS: u64 = 5;

/// Is `ip` a destination Sawabona must never connect to? Covers loopback,
/// RFC1918 private, CGNAT, link-local (incl. 169.254.169.254), unspecified,
/// broadcast/multicast, and the IPv6 equivalents (ULA fc00::/7, link-local
/// fe80::/10, and IPv4-mapped/compatible embeddings).
pub fn ip_is_forbidden(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()      // 169.254.0.0/16 — includes the metadata IP
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || o[0] == 0               // 0.0.0.0/8
                || (o[0] == 100 && (o[1] & 0xC0) == 0x40) // 100.64.0.0/10 CGNAT
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4() {
                // ::ffff:a.b.c.d and ::a.b.c.d — classify by the embedded v4.
                return ip_is_forbidden(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unspecified()
                || (seg0 & 0xfe00) == 0xfc00 // fc00::/7 unique-local
                || (seg0 & 0xffc0) == 0xfe80 // fe80::/10 link-local
        }
    }
}

/// The parsed, SSRF-validated destination plus the exact addresses it resolved
/// to. The delivery path PINS the HTTP client to these `addrs` so reqwest never
/// performs a second, independent DNS lookup — closing the rebinding window
/// where a host validates public but connects private.
#[derive(Debug, Clone)]
pub struct ValidatedDestination {
    /// The parsed destination URL (host preserved for the HTTP `Host` header
    /// and TLS SNI).
    pub url: url::Url,
    /// Lowercased host (no port), the key the client pins the addresses under.
    pub host: String,
    /// Every resolved address, all confirmed non-forbidden.
    pub addrs: Vec<SocketAddr>,
}

/// Validate a webhook destination URL against the SSRF policy.
///
/// Thin wrapper over [`validate_and_resolve`] for callers that only need the
/// scheme/port/userinfo/forbidden-address verdict and the parsed URL (e.g.
/// endpoint registration). The resolved addresses are discarded here; the
/// delivery path uses [`validate_and_resolve`] to PIN them.
pub async fn validate_destination_url(raw: &str, https_only: bool) -> Result<url::Url> {
    Ok(validate_and_resolve(raw, https_only).await?.url)
}

/// Validate a webhook destination AND return the addresses it resolved to.
///
/// Same policy as before — scheme (http/https, or https-only when
/// `https_only`), no userinfo, port in [`ALLOWED_PORTS`], and EVERY resolved
/// address must pass [`ip_is_forbidden`] — but the validated addresses are
/// returned instead of discarded so the delivery path can connect ONLY to them
/// (no independent second lookup that could rebind to a private target). Host
/// resolution is bounded by [`DNS_RESOLUTION_TIMEOUT_SECS`].
pub async fn validate_and_resolve(raw: &str, https_only: bool) -> Result<ValidatedDestination> {
    let url =
        url::Url::parse(raw).map_err(|e| Error::validation(format!("invalid webhook url: {e}")))?;

    match url.scheme() {
        "https" => {}
        "http" if !https_only => {}
        other => {
            return Err(Error::validation(format!(
                "webhook url scheme '{other}' not allowed{}",
                if https_only {
                    " (https only)"
                } else {
                    " (http/https only)"
                }
            )));
        }
    }

    if !url.username().is_empty() || url.password().is_some() {
        return Err(Error::validation("webhook url must not contain userinfo"));
    }

    let host = url
        .host_str()
        .ok_or_else(|| Error::validation("webhook url has no host"))?
        .to_lowercase();

    let port = url
        .port_or_known_default()
        .ok_or_else(|| Error::validation("webhook url has no port"))?;

    // Exempt only if the operator listed THIS host on THIS port. A private
    // sibling service on a platform port is the one case the guard has to make
    // room for, and the room is one destination wide. Everything else — scheme,
    // userinfo, redirects, the DNS timeout — still applies to it.
    //
    // `private_destinations` fails closed: a malformed list allows nothing and
    // says which entry, rather than quietly exempting nothing (which reads as a
    // broken delivery) or everything (which is the defect this replaced).
    let allowed = private_destinations()?;
    let trusted = destination_is_allowed(&allowed, &host, port);

    if !trusted && !ALLOWED_PORTS.contains(&port) {
        return Err(Error::validation(format!(
            "webhook url port {port} not allowed (only 80/443)"
        )));
    }

    // Resolve (an IP literal resolves to itself), bounded by a DNS timeout, and
    // reject if ANY address is forbidden — a hostname must not point at a
    // private/metadata target.
    let lookup = tokio::net::lookup_host((host.as_str(), port));
    let resolved = tokio::time::timeout(Duration::from_secs(DNS_RESOLUTION_TIMEOUT_SECS), lookup)
        .await
        .map_err(|_| {
            Error::validation(format!(
                "resolving webhook host {host} timed out after {DNS_RESOLUTION_TIMEOUT_SECS}s"
            ))
        })?
        .map_err(|e| Error::validation(format!("cannot resolve webhook host {host}: {e}")))?;

    let mut addrs = Vec::new();
    for sa in resolved {
        if !trusted && ip_is_forbidden(sa.ip()) {
            return Err(Error::validation(format!(
                "webhook destination {host} resolves to forbidden address {}",
                sa.ip()
            )));
        }
        addrs.push(sa);
    }
    if addrs.is_empty() {
        return Err(Error::validation(format!(
            "webhook host {host} did not resolve to any address"
        )));
    }

    Ok(ValidatedDestination { url, host, addrs })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn forbids_loopback_private_linklocal_metadata() {
        for ip in [
            "127.0.0.1",
            "10.0.0.5",
            "192.168.1.1",
            "172.16.0.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "224.0.0.1",
        ] {
            assert!(
                ip_is_forbidden(ip.parse().unwrap()),
                "{ip} must be forbidden"
            );
        }
        assert!(ip_is_forbidden(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(ip_is_forbidden("fe80::1".parse().unwrap()));
        assert!(ip_is_forbidden("fc00::1".parse().unwrap()));
        // IPv4-mapped loopback
        assert!(ip_is_forbidden("::ffff:127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn allows_public_addresses() {
        assert!(!ip_is_forbidden(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))));
        assert!(!ip_is_forbidden(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
        assert!(!ip_is_forbidden("2606:4700:4700::1111".parse().unwrap()));
    }

    #[tokio::test]
    async fn rejects_bad_scheme_port_and_metadata_literal() {
        assert!(validate_destination_url("file:///etc/passwd", false)
            .await
            .is_err());
        assert!(validate_destination_url("http://example.com:6379/x", false)
            .await
            .is_err());
        assert!(
            validate_destination_url("http://169.254.169.254/latest/meta-data", false)
                .await
                .is_err()
        );
        assert!(validate_destination_url("http://127.0.0.1/hook", false)
            .await
            .is_err());
        assert!(
            validate_destination_url("http://user:pw@example.com/hook", false)
                .await
                .is_err()
        );
        assert!(validate_destination_url("http://[::1]/hook", false)
            .await
            .is_err());
    }
}

#[cfg(test)]
mod private_destination_tests {
    use super::*;
    use serial_test::serial;

    fn with_env<T>(var: &str, value: Option<&str>, f: impl FnOnce() -> T) -> T {
        match value {
            Some(v) => std::env::set_var(var, v),
            None => std::env::remove_var(var),
        }
        let out = f();
        std::env::remove_var(var);
        out
    }

    #[test]
    #[serial]
    fn off_by_default_nothing_private_is_reachable() {
        with_env(PRIVATE_DESTINATIONS_VAR, None, || {
            assert!(private_destinations().unwrap().is_empty());
        });
    }

    #[test]
    #[serial]
    fn an_exact_pair_is_allowed_and_nothing_else_under_the_same_suffix_is() {
        // The defect this replaced, stated as a test: declaring one service did
        // not declare its neighbours, and did not declare other ports on it.
        with_env(
            PRIVATE_DESTINATIONS_VAR,
            Some("vendor-gw.platform.internal:8000"),
            || {
                let allowed = private_destinations().unwrap();
                assert!(destination_is_allowed(
                    &allowed,
                    "vendor-gw.platform.internal",
                    8000
                ));

                // Another host under the SAME DNS suffix: refused. A suffix
                // allowance covered every service in the platform account.
                assert!(!destination_is_allowed(
                    &allowed,
                    "postgres.platform.internal",
                    8000
                ));
                assert!(!destination_is_allowed(
                    &allowed,
                    "someone-elses.platform.internal",
                    8000
                ));

                // The SAME host on an unlisted port: refused. A suffix
                // allowance skipped the port check entirely, so 5432 and 6379
                // were reachable on every host it covered.
                assert!(!destination_is_allowed(
                    &allowed,
                    "vendor-gw.platform.internal",
                    5432
                ));
                assert!(!destination_is_allowed(
                    &allowed,
                    "vendor-gw.platform.internal",
                    6379
                ));

                // And the lookalike the old matcher already refused still is.
                assert!(!destination_is_allowed(
                    &allowed,
                    "evil-vendor-gw.platform.internal",
                    8000
                ));
            },
        );
    }

    #[test]
    #[serial]
    fn several_destinations_an_origin_and_whitespace_all_parse() {
        with_env(
            PRIVATE_DESTINATIONS_VAR,
            Some(" vendor-gw.platform.internal:8000 , http://other-gw.platform.internal:8080 "),
            || {
                let allowed = private_destinations().unwrap();
                assert!(destination_is_allowed(
                    &allowed,
                    "vendor-gw.platform.internal",
                    8000
                ));
                assert!(destination_is_allowed(
                    &allowed,
                    "other-gw.platform.internal",
                    8080
                ));
                assert_eq!(allowed.len(), 2);
            },
        );
    }

    #[test]
    #[serial]
    fn a_host_is_matched_however_the_operator_spelled_it() {
        with_env(
            PRIVATE_DESTINATIONS_VAR,
            Some("VENDOR-GW.Platform.Internal.:8000"),
            || {
                let allowed = private_destinations().unwrap();
                assert!(destination_is_allowed(
                    &allowed,
                    "vendor-gw.platform.internal",
                    8000
                ));
            },
        );
    }

    #[test]
    #[serial]
    fn a_suffix_is_refused_by_name_because_that_is_what_an_operator_will_type() {
        for entry in [".platform.internal", "*.platform.internal"] {
            with_env(PRIVATE_DESTINATIONS_VAR, Some(entry), || {
                let refusal = private_destinations().unwrap_err().to_string();
                assert!(refusal.contains("suffix"), "{refusal}");
                assert!(refusal.contains("host:port"), "{refusal}");
            });
        }
    }

    #[test]
    #[serial]
    fn a_missing_port_is_refused_rather_than_guessed() {
        with_env(
            PRIVATE_DESTINATIONS_VAR,
            Some("vendor-gw.platform.internal"),
            || {
                let refusal = private_destinations().unwrap_err().to_string();
                assert!(refusal.contains("names no port"), "{refusal}");
            },
        );
    }

    #[test]
    #[serial]
    fn a_path_or_userinfo_is_refused() {
        for entry in [
            "http://vendor-gw.platform.internal:8000/hooks",
            "http://user:pw@vendor-gw.platform.internal:8000",
        ] {
            with_env(PRIVATE_DESTINATIONS_VAR, Some(entry), || {
                assert!(private_destinations().is_err(), "{entry}");
            });
        }
    }

    #[test]
    #[serial]
    fn the_retired_variable_is_refused_and_says_what_to_set_instead() {
        with_env(RETIRED_SUFFIXES_VAR, Some(".platform.internal"), || {
            let refusal = private_destinations().unwrap_err().to_string();
            assert!(refusal.contains(RETIRED_SUFFIXES_VAR), "{refusal}");
            assert!(refusal.contains(PRIVATE_DESTINATIONS_VAR), "{refusal}");
            // Honouring it silently is the one outcome to refuse: an operator
            // would believe a guard was in place that is not.
            assert!(refusal.contains("retired"), "{refusal}");
        });
    }

    #[test]
    #[serial]
    fn listing_a_private_destination_never_opens_cloud_metadata_or_loopback() {
        with_env(
            PRIVATE_DESTINATIONS_VAR,
            Some("vendor-gw.platform.internal:8000"),
            || {
                let allowed = private_destinations().unwrap();
                assert!(!destination_is_allowed(&allowed, "169.254.169.254", 80));
                assert!(!destination_is_allowed(&allowed, "localhost", 80));
                assert!(!destination_is_allowed(
                    &allowed,
                    "metadata.google.internal",
                    80
                ));
            },
        );
        // And the address rule itself is untouched.
        assert!(ip_is_forbidden(
            "169.254.169.254".parse::<IpAddr>().unwrap()
        ));
        assert!(ip_is_forbidden("127.0.0.1".parse::<IpAddr>().unwrap()));
    }

    #[tokio::test]
    #[serial]
    async fn an_unlisted_private_host_is_still_refused_end_to_end() {
        std::env::set_var(PRIVATE_DESTINATIONS_VAR, "allowed.example:8000");
        // 127.0.0.1 is not on the list, so the address check runs as ever.
        assert!(
            validate_destination_url("http://127.0.0.1:8000/hook", false)
                .await
                .is_err()
        );
        // Nor is the port opened for everyone.
        assert!(
            validate_destination_url("http://example.com:5432/hook", false)
                .await
                .is_err()
        );
        std::env::remove_var(PRIVATE_DESTINATIONS_VAR);
    }

    #[tokio::test]
    #[serial]
    async fn a_malformed_list_refuses_the_delivery_rather_than_exempting_it() {
        std::env::set_var(PRIVATE_DESTINATIONS_VAR, ".platform.internal");
        let refusal = validate_destination_url("http://example.com/hook", false)
            .await
            .unwrap_err()
            .to_string();
        assert!(refusal.contains("suffix"), "{refusal}");
        std::env::remove_var(PRIVATE_DESTINATIONS_VAR);
    }
}
