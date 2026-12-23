//! Rate limiting middleware using Governor (token bucket algorithm)

use actix_web::{
    dev::{forward_ready, Service, ServiceRequest, ServiceResponse, Transform},
    error::ResponseError,
    Error,
};
use futures::future::LocalBoxFuture;
use governor::{DefaultDirectRateLimiter, Quota, RateLimiter};
use hashlink::LruCache;
use sawabona_core::config::RateLimitConfig;
use std::future::{ready, Ready};
use std::net::{IpAddr, Ipv6Addr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{debug, warn};

use crate::error::ApiError;

/// Default IPv6 aggregation prefix. Individual IPv6 addresses are essentially
/// free for an attacker (a single /64 allocation is 2^64 addresses), so keying
/// per full address lets a cardinality flood churn the store at will. We collapse
/// IPv6 keys to their /64 network — the smallest unit typically assigned to one
/// subscriber — before rate limiting. Override with
/// [`IPV6_AGGREGATION_PREFIX_ENV`].
const DEFAULT_IPV6_AGGREGATION_PREFIX: u8 = 64;
/// Env override (0..=128) for [`DEFAULT_IPV6_AGGREGATION_PREFIX`].
const IPV6_AGGREGATION_PREFIX_ENV: &str = "SAWABONA_RATE_LIMIT_IPV6_PREFIX";

/// Resolve the IPv6 aggregation prefix from the environment, clamped to `0..=128`.
fn resolve_ipv6_prefix() -> u8 {
    std::env::var(IPV6_AGGREGATION_PREFIX_ENV)
        .ok()
        .and_then(|v| v.parse::<u8>().ok())
        .map(|p| p.min(128))
        .unwrap_or(DEFAULT_IPV6_AGGREGATION_PREFIX)
}

/// Collapse an IPv6 address to its `/prefix` network so a subscriber cannot mint
/// unbounded distinct keys by walking their allocation. IPv4 is returned as-is
/// (a /32 is already a single host).
fn normalize_key(ip: IpAddr, ipv6_prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let prefix = ipv6_prefix.min(128);
            let mask: u128 = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix as u32)
            };
            IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
        }
    }
}

/// One tracked client's token bucket plus the last time it was consulted. The
/// timestamp lets admission decide whether a bucket has *fully replenished*
/// (and is therefore safe to evict — a fresh bucket is indistinguishable from a
/// fully-replenished one) without evicting a bucket that still carries live
/// enforcement state.
struct Bucket {
    limiter: Arc<DefaultDirectRateLimiter>,
    last_seen: Instant,
}

/// Per-IP rate limiter with a HARD cap on tracked keys that NEVER resets an
/// active client's bucket to admit a new key (C13 + C9).
///
/// Each source IP gets its own direct token-bucket limiter, held in an LRU map
/// bounded to `max_tracked_keys`. The subtle attack a plain LRU enables: an
/// adversary rotating **more than** `max_tracked_keys` distinct addresses would
/// force each insertion to evict the least-recently-used bucket — including
/// buckets that have NOT replenished. A victim whose bucket was drained then
/// evicted gets a brand-new full-burst bucket on its next request, bypassing the
/// limit entirely (each revisit = a fresh burst).
///
/// Admission therefore never evicts a non-replenished bucket:
/// - **Free slot** (`len < max`): insert a fresh bucket for the new key.
/// - **At capacity, LRU bucket fully replenished** (idle ≥ `refill_full`, so it
///   is back to full burst and carries no enforcement state): evict it and admit
///   the new key. Since the LRU entry has the greatest idle time, if *it* has not
///   replenished, none have.
/// - **At capacity, no replenished bucket**: route the new key to a single shared
///   `overflow` limiter. Memory stays bounded (map ≤ `max` + one overflow bucket)
///   AND enforcement is preserved — a cardinality flood is throttled collectively
///   by the overflow bucket instead of resetting existing clients' buckets.
///
/// This replaces governor's keyed `DashMap` store, whose only prune
/// (`retain_recent`) drops fully-replenished buckets and offers no way to bound
/// cardinality while entries are still active.
struct BoundedKeyedLimiter {
    quota: Quota,
    /// Idle duration after which a bucket is guaranteed fully replenished (back
    /// to full burst): `burst / rps` seconds. A bucket idle at least this long
    /// carries no enforcement state, so evicting it is indistinguishable from
    /// handing out a fresh bucket.
    refill_full: Duration,
    /// IPv6 aggregation prefix applied to keys before lookup.
    ipv6_prefix: u8,
    map: Mutex<LruCache<IpAddr, Bucket>>,
    /// Shared fallback bucket for keys that arrive at capacity when no tracked
    /// bucket has replenished. Bounds memory and preserves enforcement: an
    /// attacker rotating more than `max_tracked_keys` addresses is throttled
    /// here collectively rather than evicting active victims.
    overflow: Arc<DefaultDirectRateLimiter>,
}

impl BoundedKeyedLimiter {
    fn new(quota: Quota, max_keys: usize, refill_full: Duration, ipv6_prefix: u8) -> Self {
        Self {
            quota,
            refill_full,
            ipv6_prefix,
            // Unbounded storage: eviction is driven by our replenishment-aware
            // policy in `check_key`, NOT by `LruCache`'s blind capacity evict
            // (which would drop non-replenished buckets — the very bug we fix).
            // The cap is still enforced structurally: we only insert a new key
            // when a slot is free or the LRU bucket has fully replenished.
            map: Mutex::new(LruCache::new(max_keys.max(1))),
            overflow: Arc::new(RateLimiter::direct(quota)),
        }
    }

    /// Check-and-consume one cell for `ip`. `Ok(())` = allowed, `Err(())` =
    /// rate-limited.
    ///
    /// Touching an existing IP refreshes its recency and `last_seen`. A brand-new
    /// IP is admitted into its own bucket only when there is a free slot or the
    /// least-recently-used bucket has fully replenished; otherwise it shares the
    /// bounded `overflow` bucket. A non-replenished active bucket is NEVER evicted
    /// to admit a new key.
    fn check_key(&self, ip: &IpAddr) -> Result<(), ()> {
        let key = normalize_key(*ip, self.ipv6_prefix);
        let now = Instant::now();
        let limiter = {
            let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(bucket) = map.get_mut(&key) {
                bucket.last_seen = now;
                bucket.limiter.clone()
            } else if map.len() < map.capacity() {
                // Free slot: track this key in its own bucket.
                let created = Arc::new(RateLimiter::direct(self.quota));
                map.insert(
                    key,
                    Bucket {
                        limiter: created.clone(),
                        last_seen: now,
                    },
                );
                created
            } else {
                // At capacity. `LruCache` iterates least-recently-used first, so
                // the front entry has the greatest idle time. Only if IT has
                // fully replenished is any eviction safe.
                let lru_replenished = map
                    .iter()
                    .next()
                    .map(|(_, b)| now.duration_since(b.last_seen) >= self.refill_full)
                    .unwrap_or(false);
                if lru_replenished {
                    // Evict the fully-replenished LRU bucket (no enforcement
                    // state lost) and admit the new key. `insert` drops the LRU
                    // front once we exceed capacity.
                    let created = Arc::new(RateLimiter::direct(self.quota));
                    map.insert(
                        key,
                        Bucket {
                            limiter: created.clone(),
                            last_seen: now,
                        },
                    );
                    created
                } else {
                    // No replenished slot: throttle collectively via the shared
                    // overflow bucket. Never reset an active victim's bucket.
                    self.overflow.clone()
                }
            }
        };
        limiter.check().map_err(|_| ())
    }

    /// Number of per-IP buckets currently tracked (excludes the shared overflow
    /// bucket). Bounded by `max_tracked_keys`.
    fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// Full-replenishment idle duration for a `rps`/`burst` token bucket: filling
/// `burst` cells at `rps` cells/second takes `burst / rps` seconds. A bucket idle
/// at least this long is guaranteed back to full burst regardless of prior state.
fn full_replenish_duration(rps: NonZeroU32, burst: NonZeroU32) -> Duration {
    Duration::from_secs_f64(burst.get() as f64 / rps.get() as f64)
}

type KeyedLimiter = BoundedKeyedLimiter;

/// Rate limiting middleware using token bucket algorithm (Governor)
#[derive(Clone)]
pub struct RateLimitMiddleware {
    limiter: Option<Arc<KeyedLimiter>>,
    /// The limit counted in Redis, when the engine runs as several copies. The
    /// local `limiter` stays: it is what is enforced while Redis cannot be
    /// reached.
    shared: Option<Arc<SharedLimiter>>,
    /// Peer IPs trusted to set `X-Forwarded-For` (see [`crate::middleware::client_ip::resolve_client_ip`]).
    trusted_proxies: Arc<Vec<String>>,
}

/// GCRA, the algorithm behind governor's token bucket, run atomically in
/// Redis and on Redis's own clock, so every copy of the engine reads one
/// budget and no two copies' clocks need to agree. The key holds the
/// "theoretical arrival time" in microseconds and expires when it would be
/// back in the past, so an idle client costs nothing.
///
/// A burst of `burst` requests is allowed at once, then one per `emission`
/// microseconds — the same quota `Quota::per_second(rps).allow_burst(burst)`
/// gives the in-memory limiter.
const GCRA: &str = r#"
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000000 + tonumber(t[2])
local emission = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local tat = tonumber(redis.call('GET', KEYS[1]) or now)
if tat < now then tat = now end
local new_tat = tat + emission
if new_tat - now > burst * emission then
  return 0
end
redis.call('SET', KEYS[1], string.format('%.0f', new_tat), 'PX', math.ceil((new_tat - now) / 1000))
return 1
"#;

/// How long one check waits on Redis before the copy decides on its own.
const SHARED_LIMIT_TIMEOUT: Duration = Duration::from_millis(250);
/// How long a worker may take to open its connection (and load the script),
/// once. Longer than a check: a connection opened on a busy host is not a Redis
/// that is down, and giving up on it quietly turned every new worker into one
/// that counted alone.
const SHARED_CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// After Redis fails once, how long every check skips it and the copy decides
/// alone. Without this pause, a Redis that is stopped (its name no longer
/// resolves, its address no longer answers) made every request wait out the
/// connect timeout: measured on 2026-11-07, thirty requests took 30.5 s.
const SHARED_RETRY_AFTER: Duration = Duration::from_secs(5);

thread_local! {
    /// One connection per worker (actix runs each on its own runtime), keyed by
    /// URL so two limiters in one process never share the wrong one. Dropped
    /// on error, so the next request reconnects.
    static SHARED_CONNECTIONS: std::cell::RefCell<std::collections::HashMap<String, redis::aio::MultiplexedConnection>> =
        std::cell::RefCell::new(std::collections::HashMap::new());
}

/// The rate limit every copy of the engine counts against, in Redis.
pub(crate) struct SharedLimiter {
    url: String,
    client: redis::Client,
    script: redis::Script,
    key_prefix: String,
    emission_us: u64,
    burst: u32,
    ipv6_prefix: u8,
    /// When the last "Redis unreachable" warning was written, so an outage
    /// logs a line every few seconds rather than one per request.
    last_warning: Mutex<Option<Instant>>,
    /// Until when Redis is not asked, after it last failed (see
    /// [`SHARED_RETRY_AFTER`]). Shared by every worker of the process.
    skip_until: Mutex<Option<Instant>>,
}

impl SharedLimiter {
    /// The same quota as the in-memory limiter, counted in Redis.
    fn new(
        redis: &sawabona_core::config::RedisConfig,
        quota: &Quota,
        ipv6_prefix: u8,
    ) -> Result<Self, redis::RedisError> {
        Ok(Self {
            url: redis.url.clone(),
            client: redis::Client::open(redis.url.as_str())?,
            script: redis::Script::new(GCRA),
            key_prefix: format!("{}:rate", redis.key_prefix),
            emission_us: (quota.replenish_interval().as_micros() as u64).max(1),
            burst: quota.burst_size().get(),
            ipv6_prefix,
            last_warning: Mutex::new(None),
            skip_until: Mutex::new(None),
        })
    }

    /// This worker's connection, opened (and the script loaded) on first use.
    async fn connection(&self) -> Result<redis::aio::MultiplexedConnection, String> {
        if let Some(conn) = SHARED_CONNECTIONS.with(|c| c.borrow().get(&self.url).cloned()) {
            return Ok(conn);
        }
        let open = async {
            let mut conn = self.client.get_multiplexed_async_connection().await?;
            // Loaded now, inside the connect budget, so the first check is one
            // round trip like every other.
            redis::cmd("SCRIPT")
                .arg("LOAD")
                .arg(GCRA)
                .query_async::<String>(&mut conn)
                .await?;
            Ok::<_, redis::RedisError>(conn)
        };
        let conn = tokio::time::timeout(SHARED_CONNECT_TIMEOUT, open)
            .await
            .map_err(|_| "no connection within 1 s".to_string())?
            .map_err(|e| e.to_string())?;
        SHARED_CONNECTIONS.with(|c| c.borrow_mut().insert(self.url.clone(), conn.clone()));
        Ok(conn)
    }

    /// Whether `ip` may make one more request. `Err` says why Redis could not
    /// decide, and the caller falls back to the local limit.
    async fn check(&self, ip: IpAddr) -> Result<bool, String> {
        let skipping = self
            .skip_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|until| Instant::now() < until);
        if skipping {
            return Err("failed moments ago; retried shortly".to_string());
        }
        let allowed = self.ask_redis(ip).await;
        if allowed.is_err() {
            *self.skip_until.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(Instant::now() + SHARED_RETRY_AFTER);
        }
        allowed
    }

    /// One round trip to Redis, within the timeouts above.
    async fn ask_redis(&self, ip: IpAddr) -> Result<bool, String> {
        let key = format!(
            "{}:{}",
            self.key_prefix,
            normalize_key(ip, self.ipv6_prefix)
        );
        let mut conn = self.connection().await?;
        let mut invocation = self.script.key(key);
        invocation.arg(self.emission_us).arg(self.burst);
        let invocation = invocation.invoke_async::<i64>(&mut conn);
        let allowed = match tokio::time::timeout(SHARED_LIMIT_TIMEOUT, invocation).await {
            Ok(Ok(v)) => Ok(v == 1),
            Ok(Err(e)) => Err(e.to_string()),
            Err(_) => Err("no answer within 250 ms".to_string()),
        };
        if allowed.is_err() {
            // Reconnect next time rather than keep a connection that failed.
            SHARED_CONNECTIONS.with(|c| c.borrow_mut().remove(&self.url));
        }
        allowed
    }

    fn warn_unreachable(&self, why: &str) {
        let mut last = self.last_warning.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(10)) {
            *last = Some(Instant::now());
            warn!(
                "Shared rate limit unavailable ({why}); this copy enforces its own limit \
                 until Redis answers again"
            );
        }
    }
}

/// The one limiter every worker of a process uses.
///
/// **Why this exists.** actix builds the `App` once per worker, and the limiter
/// used to be built inside it: eight workers, eight independent sets of
/// buckets, and a client spreading its requests across connections got eight
/// times the configured rate. Measured on 2026-11-05 behind nginx: with
/// `burst_size = 5`, the first 429 came after exactly 40 requests.
///
/// Built on first use rather than when `AppState` is made, so it reads the
/// configuration the router is actually built with — a caller that adjusts
/// `state.config` before serving still gets what it configured.
#[derive(Clone, Default)]
pub struct SharedRateLimiter(Arc<std::sync::OnceLock<RateLimitMiddleware>>);

impl SharedRateLimiter {
    /// The process-wide limiter, built from `config` the first time.
    pub fn get_or_init(
        &self,
        config: &RateLimitConfig,
        trusted_proxies: &[String],
        redis: Option<&sawabona_core::config::RedisConfig>,
    ) -> RateLimitMiddleware {
        self.0
            .get_or_init(|| {
                RateLimitMiddleware::from_config(config, trusted_proxies).with_shared(redis)
            })
            .clone()
    }
}

impl RateLimitMiddleware {
    /// Create a new rate limiter from configuration.
    ///
    /// `trusted_proxies` are the direct-peer IPs allowed to set forwarding
    /// headers; only then is `X-Forwarded-For` honoured when picking the
    /// rate-limit key, so a direct client cannot spoof its IP for a fresh
    /// bucket. Pass `&config.security.trusted_proxies`.
    pub fn from_config(config: &RateLimitConfig, trusted_proxies: &[String]) -> Self {
        let trusted = Arc::new(trusted_proxies.to_vec());
        if !config.enabled {
            debug!("Rate limiting is disabled");
            return RateLimitMiddleware {
                limiter: None,
                shared: None,
                trusted_proxies: trusted,
            };
        }

        let rps =
            NonZeroU32::new(config.requests_per_second).unwrap_or(NonZeroU32::new(100).unwrap());
        let burst = NonZeroU32::new(config.burst_size).unwrap_or(NonZeroU32::new(50).unwrap());

        let quota = Quota::per_second(rps).allow_burst(burst);
        // Hard-capped per-IP store: `max_tracked_keys` is enforced structurally —
        // a new key is admitted into its own bucket only when a slot is free or
        // the LRU bucket has FULLY REPLENISHED, so a cardinality flood can neither
        // grow the store past the cap (C13) nor reset an active victim's bucket by
        // eviction (C9). Overflow keys share one bounded bucket. No background
        // reaper is needed — the bound is a structural invariant.
        let refill_full = full_replenish_duration(rps, burst);
        let ipv6_prefix = resolve_ipv6_prefix();
        let limiter = Arc::new(BoundedKeyedLimiter::new(
            quota,
            config.max_tracked_keys,
            refill_full,
            ipv6_prefix,
        ));

        debug!(
            "Rate limiting enabled: {} req/s, burst {}, max_tracked_keys {}, refill_full {:?}, ipv6_prefix /{}",
            config.requests_per_second, config.burst_size, config.max_tracked_keys, refill_full, ipv6_prefix
        );

        RateLimitMiddleware {
            limiter: Some(limiter),
            shared: None,
            trusted_proxies: trusted,
        }
    }

    /// Count the limit in Redis too, so every copy of the engine shares one
    /// budget per client. Nothing changes without a Redis, nor when rate
    /// limiting is off; a URL that cannot even be parsed keeps the local limit
    /// and says so.
    pub fn with_shared(mut self, redis: Option<&sawabona_core::config::RedisConfig>) -> Self {
        let (Some(redis), Some(local)) = (redis, self.limiter.as_ref()) else {
            return self;
        };
        match SharedLimiter::new(redis, &local.quota, local.ipv6_prefix) {
            Ok(shared) => {
                tracing::info!(
                    "Rate limit: shared through Redis at {} (every copy counts against one budget)",
                    sawabona_core::config::redact_url(&redis.url)
                );
                self.shared = Some(Arc::new(shared));
            }
            Err(e) => warn!("Rate limit: Redis URL refused ({e}); each copy keeps its own limit"),
        }
        self
    }

    /// Current number of tracked per-IP buckets, or `None` when rate limiting
    /// is disabled. Exposed for metrics/observability (C13).
    pub fn bucket_count(&self) -> Option<usize> {
        self.limiter.as_ref().map(|l| l.len())
    }
}

impl<S, B> Transform<S, ServiceRequest> for RateLimitMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type InitError = ();
    type Transform = RateLimitMiddlewareService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(RateLimitMiddlewareService {
            service: std::rc::Rc::new(service),
            limiter: self.limiter.clone(),
            shared: self.shared.clone(),
            trusted_proxies: self.trusted_proxies.clone(),
        }))
    }
}

pub struct RateLimitMiddlewareService<S> {
    service: std::rc::Rc<S>,
    limiter: Option<Arc<KeyedLimiter>>,
    shared: Option<Arc<SharedLimiter>>,
    trusted_proxies: Arc<Vec<String>>,
}

/// Extract the client IP used as the rate-limit key.
///
/// Delegates to [`crate::middleware::client_ip::client_ip_of`]: `X-Forwarded-For` is honoured only when
/// the direct peer is a configured trusted proxy, so a direct client cannot
/// spoof its IP to obtain a fresh token bucket.
fn extract_client_ip(req: &ServiceRequest, trusted_proxies: &[String]) -> IpAddr {
    crate::middleware::client_ip::client_ip_of(req.request(), trusted_proxies)
}

#[cfg(test)]
impl RateLimitMiddleware {
    /// Check if limiter is enabled (for testing)
    pub fn is_enabled(&self) -> bool {
        self.limiter.is_some()
    }
}

fn too_many_requests<R>(client_ip: IpAddr) -> Result<R, Error> {
    warn!("Rate limit exceeded for IP: {}", client_ip);
    let error = ApiError::RateLimited("Too many requests. Please try again later.".to_string());
    let response = error.error_response();
    Err(actix_web::error::InternalError::from_response(error, response).into())
}

impl<S, B> Service<ServiceRequest> for RateLimitMiddlewareService<S>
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
        // Skip rate limiting for health check
        if req.path() == "/health" {
            let fut = self.service.call(req);
            return Box::pin(fut);
        }

        // If rate limiting is disabled, pass through
        let Some(limiter) = self.limiter.clone() else {
            let fut = self.service.call(req);
            return Box::pin(fut);
        };

        let client_ip = extract_client_ip(&req, &self.trusted_proxies);

        // One copy: the in-memory limiter decides, synchronously.
        let Some(shared) = self.shared.clone() else {
            return match limiter.check_key(&client_ip) {
                Ok(()) => Box::pin(self.service.call(req)),
                Err(()) => Box::pin(async move { too_many_requests(client_ip) }),
            };
        };

        // Several copies: Redis decides, so they share one budget. If it does
        // not answer in time this copy falls back to its own limit — the
        // engine stays up, and stays limited, through a Redis outage.
        let service = self.service.clone();
        Box::pin(async move {
            let allowed = match shared.check(client_ip).await {
                Ok(allowed) => allowed,
                Err(why) => {
                    shared.warn_unreachable(&why);
                    limiter.check_key(&client_ip).is_ok()
                }
            };
            if allowed {
                service.call(req).await
            } else {
                too_many_requests(client_ip)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rate_limit_disabled() {
        let config = RateLimitConfig {
            enabled: false,
            requests_per_second: 100,
            burst_size: 50,
            max_tracked_keys: 100_000,
        };
        let middleware = RateLimitMiddleware::from_config(&config, &[]);
        assert!(!middleware.is_enabled());
    }

    #[test]
    fn test_rate_limit_enabled() {
        let config = RateLimitConfig {
            enabled: true,
            requests_per_second: 100,
            burst_size: 50,
            max_tracked_keys: 100_000,
        };
        let middleware = RateLimitMiddleware::from_config(&config, &[]);
        assert!(middleware.is_enabled());
    }

    #[test]
    fn test_rate_limit_zero_values_use_defaults() {
        // Zero values should be replaced by NonZeroU32 defaults
        let config = RateLimitConfig {
            enabled: true,
            requests_per_second: 0,
            burst_size: 0,
            max_tracked_keys: 100_000,
        };
        let middleware = RateLimitMiddleware::from_config(&config, &[]);
        assert!(middleware.is_enabled());
    }

    // ---- extract_client_ip (actix wiring) ----

    use actix_web::test::TestRequest;
    use std::net::{Ipv4Addr, SocketAddr};

    fn peer(a: u8, b: u8, c: u8, d: u8) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(a, b, c, d)), 40000)
    }

    #[test]
    fn extract_ip_direct_client_ignores_spoofed_xff() {
        // No trusted proxies: a direct client's forged XFF is ignored, so the
        // rate-limit key stays pinned to its real peer address.
        let req = TestRequest::default()
            .peer_addr(peer(203, 0, 113, 5))
            .insert_header(("X-Forwarded-For", "1.2.3.4"))
            .to_srv_request();
        assert_eq!(
            extract_client_ip(&req, &[]),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5))
        );
    }

    #[test]
    fn extract_ip_trusted_proxy_uses_forwarded_client() {
        let trusted = vec!["10.0.0.1".to_string()];
        let req = TestRequest::default()
            .peer_addr(peer(10, 0, 0, 1))
            .insert_header(("X-Forwarded-For", "203.0.113.7"))
            .to_srv_request();
        assert_eq!(
            extract_client_ip(&req, &trusted),
            IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))
        );
    }

    #[test]
    fn extract_ip_trusted_proxy_malformed_chain_falls_back_to_peer() {
        let trusted = vec!["10.0.0.1".to_string()];
        let req = TestRequest::default()
            .peer_addr(peer(10, 0, 0, 1))
            .insert_header(("X-Forwarded-For", "garbage, values"))
            .to_srv_request();
        assert_eq!(
            extract_client_ip(&req, &trusted),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    // ---- C13: keyed store enforces a HARD cap under sustained cardinality ----

    /// A sustained high-cardinality flood where EVERY entry stays recent (the
    /// attacker keeps touching fresh IPs) must never grow the store past the
    /// configured `max_tracked_keys` — the bound is enforced at insertion time
    /// (LRU eviction), not by a periodic reap of idle buckets.
    #[test]
    fn hard_cap_never_exceeded_even_when_all_entries_recent() {
        let rps = NonZeroU32::new(100).unwrap();
        let burst = NonZeroU32::new(50).unwrap();
        let quota = Quota::per_second(rps).allow_burst(burst);
        let max_keys = 500usize;
        let limiter = BoundedKeyedLimiter::new(
            quota,
            max_keys,
            full_replenish_duration(rps, burst),
            DEFAULT_IPV6_AGGREGATION_PREFIX,
        );

        // 50_000 distinct IPs, each hit once, back-to-back (all "recent"). With
        // a soft cap that only compacts, the store would grow to 50_000.
        for i in 0..50_000u32 {
            let ip: IpAddr = IpAddr::V4(Ipv4Addr::from(i.to_be_bytes()));
            let _ = limiter.check_key(&ip);
            assert!(
                limiter.len() <= max_keys,
                "hard cap {} breached mid-flood: len={}",
                max_keys,
                limiter.len(),
            );
        }
        assert_eq!(limiter.len(), max_keys, "store settles exactly at the cap");
    }

    /// A single IP within its burst is allowed, and its bucket is reused (one
    /// tracked key), not recreated per request.
    #[test]
    fn same_ip_reuses_one_bucket() {
        let rps = NonZeroU32::new(1000).unwrap();
        let burst = NonZeroU32::new(1000).unwrap();
        let quota = Quota::per_second(rps).allow_burst(burst);
        let limiter = BoundedKeyedLimiter::new(
            quota,
            100,
            full_replenish_duration(rps, burst),
            DEFAULT_IPV6_AGGREGATION_PREFIX,
        );
        let ip: IpAddr = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        for _ in 0..50 {
            assert!(limiter.check_key(&ip).is_ok());
        }
        assert_eq!(limiter.len(), 1, "one IP → one tracked bucket");
    }

    // ---- C9: a cardinality flood must NOT reset an active victim's bucket ----

    fn v4(i: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::from(i.to_be_bytes()))
    }

    /// The core C9 property. An attacker rotates far more than `max_tracked_keys`
    /// distinct addresses, then the victims are revisited. Because the flood's
    /// buckets have not replenished (the test runs in well under `refill_full`),
    /// admission must NOT evict the victims — the newcomers fall into the shared,
    /// itself-limited overflow bucket. On revisit each victim's prior consumption
    /// is STILL enforced (no fresh burst), and memory stays bounded throughout.
    #[test]
    fn rotating_flood_never_grants_evicted_victim_a_fresh_burst() {
        // Small burst so a victim is trivially exhausted; `refill_full` = 2s, far
        // longer than this synchronous test takes, so nothing replenishes.
        let rps = NonZeroU32::new(1).unwrap();
        let burst = NonZeroU32::new(2).unwrap();
        let quota = Quota::per_second(rps).allow_burst(burst);
        let max_keys = 3usize;
        let limiter = BoundedKeyedLimiter::new(
            quota,
            max_keys,
            full_replenish_duration(rps, burst), // 2s
            DEFAULT_IPV6_AGGREGATION_PREFIX,
        );

        // Victim A drains its burst, then is over the limit.
        let victim = v4(0xAAAA_0001);
        assert!(limiter.check_key(&victim).is_ok(), "A burst 1");
        assert!(limiter.check_key(&victim).is_ok(), "A burst 2");
        assert!(limiter.check_key(&victim).is_err(), "A now exhausted");

        // Fill the remaining capacity with two more active clients.
        let b = v4(0xBBBB_0001);
        let c = v4(0xCCCC_0001);
        assert!(limiter.check_key(&b).is_ok());
        assert!(limiter.check_key(&c).is_ok());
        assert_eq!(limiter.len(), max_keys, "store at capacity with A,B,C");

        // Flood: thousands of fresh addresses, none of which may evict A/B/C.
        let mut overflow_allowed = 0usize;
        for i in 0..5_000u32 {
            if limiter.check_key(&v4(0x1000_0000 + i)).is_ok() {
                overflow_allowed += 1;
            }
            assert!(
                limiter.len() <= max_keys,
                "memory bound breached mid-flood: len={}",
                limiter.len()
            );
        }
        assert_eq!(limiter.len(), max_keys, "flood never grew the store");

        // The overflow bucket is itself limited: the whole flood shares one
        // bucket, so at most a single burst of requests could have been admitted
        // (not thousands). This is the collective throttle that replaces per-key
        // bucket resets.
        assert!(
            overflow_allowed <= burst.get() as usize,
            "overflow admitted {overflow_allowed}, expected <= burst {}",
            burst.get()
        );

        // The decisive assertion: revisiting the victim must NOT hand out a fresh
        // burst — its exhausted bucket survived the flood.
        assert!(
            limiter.check_key(&victim).is_err(),
            "victim's bucket was reset by the flood — rate limit bypassed"
        );
    }

    /// The dual property: a bucket that HAS fully replenished is a fair eviction
    /// target, so admission is never permanently blocked once buckets go idle.
    #[test]
    fn replenished_lru_is_evicted_to_admit_new_key() {
        // Fast refill (burst/rps = 1ms) so a short sleep guarantees replenishment.
        let rps = NonZeroU32::new(1000).unwrap();
        let burst = NonZeroU32::new(1).unwrap();
        let quota = Quota::per_second(rps).allow_burst(burst);
        let limiter = BoundedKeyedLimiter::new(
            quota,
            1,                                   // capacity of exactly one bucket
            full_replenish_duration(rps, burst), // 1ms
            DEFAULT_IPV6_AGGREGATION_PREFIX,
        );

        let a = v4(0xAAAA_0002);
        assert!(limiter.check_key(&a).is_ok());
        assert_eq!(limiter.len(), 1);

        // Let A fully replenish (idle >= 1ms), then a NEW key at capacity should
        // evict the replenished A rather than being shunted to overflow forever.
        std::thread::sleep(Duration::from_millis(25));
        let b = v4(0xBBBB_0002);
        assert!(
            limiter.check_key(&b).is_ok(),
            "new key admitted its own bucket"
        );
        assert_eq!(limiter.len(), 1, "replenished LRU evicted, cap preserved");
    }

    /// IPv6 keys collapse to their /64 network, so an attacker cannot mint
    /// unbounded distinct keys by walking a single allocation.
    #[test]
    fn ipv6_addresses_aggregate_to_prefix() {
        use std::net::Ipv6Addr;
        // Two addresses in the same /64 differing only in the host bits.
        let a = IpAddr::V6("2001:db8:abcd:1::1".parse::<Ipv6Addr>().unwrap());
        let b = IpAddr::V6("2001:db8:abcd:1::ffff".parse::<Ipv6Addr>().unwrap());
        assert_eq!(
            normalize_key(a, 64),
            normalize_key(b, 64),
            "same /64 must collapse to one key"
        );
        // A different /64 stays distinct.
        let c = IpAddr::V6("2001:db8:abcd:2::1".parse::<Ipv6Addr>().unwrap());
        assert_ne!(normalize_key(a, 64), normalize_key(c, 64));
        // IPv4 is untouched.
        let v4a = v4(0x0102_0304);
        assert_eq!(normalize_key(v4a, 64), v4a);
    }
}
