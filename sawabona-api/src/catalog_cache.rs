//! Process-level cache for signed catalog snapshots.
//!
//! Building a snapshot means loading **every** plan for a product and
//! recomputing an Ed25519 signature over the serialized payload. That is pure
//! work of the current catalog state — identical inputs yield identical bytes —
//! so re-doing it on every read (and on a concurrent fleet of gateway boots,
//! all fetching the same product) is wasted CPU. This cache stores the
//! already-signed, already-serialized response body keyed by product slug,
//! tagged with the catalog *revision* it was built from.
//!
//! ## Invalidation is revision-driven, not manual
//!
//! The revision is derived from committed database state — `(plan_count,
//! max(plans.updated_at), product.updated_at)` — so it changes the instant any
//! plan/product mutation commits (every mutating handler bumps `updated_at`
//! before returning, and plan create/delete changes the count). A read compares
//! the cache entry's revision against the freshly-computed one and rebuilds on
//! any mismatch. This is strictly more robust than bumping a counter inside each
//! mutation handler: a newly-added write path *cannot* forget to invalidate,
//! because the revision is a function of the data itself, not of remembering to
//! call `invalidate()`.
//!
//! The entry also carries a strong `ETag` (sha256 of the signed bytes) so the
//! endpoint can answer `If-None-Match` with `304 Not Modified` and no body.
//!
//! ## Coalesced cold misses (single-flight)
//!
//! Building a snapshot loads every plan and recomputes an Ed25519 signature.
//! On a cold cache a fleet of gateways booting at once would *each* run that
//! load+sign for the *same* `(product, revision)` — a redundant load/sign
//! storm. [`CatalogSnapshotCache::get_or_build`] coalesces them: exactly one
//! caller (the *leader*) runs the build while every concurrent peer for the
//! same key AWAITS its result, then all read the freshly-cached bytes. The
//! build runs OUTSIDE every lock (only the leader-election bookkeeping is
//! locked), so one product's slow build never blocks another product's miss or
//! a plain cache read. The leader publishes under the revision it was called
//! with; a mutation that commits mid-build merely advances the revision, so the
//! next reader computes a new key, misses, and rebuilds — the stale entry is
//! never served (revision-driven invalidation, unchanged).

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use hashlink::LruCache;
use tokio::sync::OnceCell;

/// Default maximum number of distinct product snapshots retained. Override with
/// [`MAX_ENTRIES_ENV`].
const DEFAULT_MAX_ENTRIES: usize = 1024;
/// Default maximum total retained snapshot-body bytes (64 MiB). Override with
/// [`MAX_BYTES_ENV`].
const DEFAULT_MAX_BYTES: usize = 64 * 1024 * 1024;
/// Env override for [`DEFAULT_MAX_ENTRIES`].
const MAX_ENTRIES_ENV: &str = "SAWABONA_CATALOG_CACHE_MAX_ENTRIES";
/// Env override for [`DEFAULT_MAX_BYTES`].
const MAX_BYTES_ENV: &str = "SAWABONA_CATALOG_CACHE_MAX_BYTES";

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default)
}

/// Recover a product slug from a `flight_key` (`slug\0revision`).
fn product_from_flight_key(key: &str) -> Option<String> {
    key.split('\u{0}').next().map(str::to_owned)
}

/// LRU-ordered, entry- AND byte-bounded store of signed snapshots.
///
/// `LruCache` is created unbounded because eviction is managed here so it can
/// (a) honour a *byte* budget, not just an entry count, and (b) skip entries
/// with a live single-flight cell. `retained_bytes` mirrors the summed
/// `body.len()` of every held snapshot.
#[derive(Debug)]
struct CatalogLruStore {
    map: LruCache<String, Arc<CachedSnapshot>>,
    retained_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl CatalogLruStore {
    fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            // Unbounded: eviction is driven by `insert` below (byte- and
            // protection-aware), never by `LruCache`'s blind capacity evict.
            map: LruCache::new_unbounded(),
            retained_bytes: 0,
            max_entries: max_entries.max(1),
            max_bytes: max_bytes.max(1),
        }
    }

    /// Insert/replace `slug`, then evict least-recently-used entries that are NOT
    /// in `protected` until both the entry and byte bounds hold. Returns the
    /// number of entries evicted.
    ///
    /// A body larger than the whole byte budget can never be cached without
    /// breaching the bound, so it is dropped (along with any stale entry for the
    /// same slug) WITHOUT disturbing other entries. Entries whose product has a
    /// live single-flight cell are never evicted; if only such entries remain the
    /// bound may be transiently exceeded (by the number of concurrent builds) and
    /// re-tightens as they retire.
    fn insert(
        &mut self,
        slug: String,
        snapshot: Arc<CachedSnapshot>,
        protected: &HashSet<String>,
    ) -> u64 {
        let new_bytes = snapshot.body.len();

        if new_bytes > self.max_bytes {
            // Too large to ever fit the budget: refuse to retain it, and drop any
            // now-stale entry for this slug. Other entries are left untouched.
            if let Some(old) = self.map.remove(&slug) {
                self.retained_bytes = self.retained_bytes.saturating_sub(old.body.len());
            }
            return 0;
        }

        if let Some(old) = self.map.insert(slug, snapshot) {
            self.retained_bytes = self.retained_bytes.saturating_sub(old.body.len());
        }
        self.retained_bytes = self.retained_bytes.saturating_add(new_bytes);

        let mut evicted = 0u64;
        while self.map.len() > self.max_entries || self.retained_bytes > self.max_bytes {
            // `LruCache::iter` yields least-recently-used first; pick the first
            // evictable (non-protected) key.
            let victim = self
                .map
                .iter()
                .find(|(k, _)| !protected.contains(*k))
                .map(|(k, _)| k.clone());
            match victim {
                Some(key) => {
                    if let Some(removed) = self.map.remove(&key) {
                        self.retained_bytes =
                            self.retained_bytes.saturating_sub(removed.body.len());
                        evicted += 1;
                    }
                }
                // Every remaining entry backs a live build — never evict those.
                None => break,
            }
        }
        evicted
    }
}

/// A fully materialized, signed + serialized snapshot response for one product.
#[derive(Debug, Clone)]
pub struct CachedSnapshot {
    /// Strong ETag: `"<sha256-hex-of-body>"` (quoted, per RFC 7232).
    pub etag: String,
    /// The serialized `SignedSnapshot` JSON — the exact bytes returned to
    /// clients, so a cache hit is a straight body copy with no re-serialization.
    pub body: Vec<u8>,
    /// The catalog revision these bytes were built from. A read is a cache hit
    /// only when the freshly-computed revision equals this.
    pub revision: String,
}

/// Separator for `(product, revision)` in-flight keys. A NUL byte cannot appear
/// in a product slug or in the `count:micros:micros` revision, so the composite
/// key is unambiguous.
fn flight_key(product_slug: &str, revision: &str) -> String {
    format!("{product_slug}\u{0}{revision}")
}

/// Slug-keyed cache of signed catalog snapshots with hit/miss counters.
///
/// `inner` is entry- AND byte-bounded (see [`CatalogLruStore`]): a fully
/// materialized signed body per product is retained, so an unbounded map would
/// grow with the product catalogue. Bounds come from the environment
/// ([`MAX_ENTRIES_ENV`] / [`MAX_BYTES_ENV`]); on overflow the least-recently-used
/// INACTIVE entries are evicted — never one whose product has a live
/// single-flight build. Metrics: [`Self::entry_count`], [`Self::retained_bytes`],
/// [`Self::evictions`].
///
/// `in_flight` is the single-flight coordination map: a `(product, revision)`
/// key maps to a [`OnceCell`] that exactly one caller initializes (by running
/// the build) while concurrent peers await it. Only the small get-or-create /
/// retire bookkeeping is locked; the build itself runs with no lock held (see
/// [`CatalogSnapshotCache::get_or_build`]).
#[derive(Debug)]
pub struct CatalogSnapshotCache {
    inner: Mutex<CatalogLruStore>,
    in_flight: Mutex<HashMap<String, Arc<OnceCell<Arc<CachedSnapshot>>>>>,
    hits: AtomicU64,
    misses: AtomicU64,
    builds: AtomicU64,
    evictions: AtomicU64,
}

impl Default for CatalogSnapshotCache {
    fn default() -> Self {
        Self::new()
    }
}

impl CatalogSnapshotCache {
    /// Build a cache whose entry/byte bounds come from the environment
    /// ([`MAX_ENTRIES_ENV`] / [`MAX_BYTES_ENV`]), falling back to
    /// [`DEFAULT_MAX_ENTRIES`] / [`DEFAULT_MAX_BYTES`].
    pub fn new() -> Self {
        Self::with_limits(
            env_usize(MAX_ENTRIES_ENV, DEFAULT_MAX_ENTRIES),
            env_usize(MAX_BYTES_ENV, DEFAULT_MAX_BYTES),
        )
    }

    /// Build a cache with explicit bounds (test / call-site override).
    pub fn with_limits(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(CatalogLruStore::with_limits(max_entries, max_bytes)),
            in_flight: Mutex::new(HashMap::new()),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            builds: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    /// Look up the cached snapshot for `(product_slug, revision)` without
    /// touching the hit/miss counters. A revision mismatch (or absent entry) is
    /// `None`. A hit refreshes the entry's LRU recency (it is actively wanted).
    /// Used internally by [`Self::get_or_build`] for its under-lock re-checks so a
    /// single logical request is not double-counted.
    fn lookup(&self, product_slug: &str, revision: &str) -> Option<Arc<CachedSnapshot>> {
        let mut store = self.inner.lock().expect("catalog cache poisoned");
        match store.map.get(product_slug) {
            Some(entry) if entry.revision == revision => Some(entry.clone()),
            _ => None,
        }
    }

    /// Return the cached snapshot for `product_slug` **iff** it was built from
    /// `revision`. A revision mismatch (or absent entry) is a miss. Hit/miss
    /// counters are updated for observability.
    pub fn get(&self, product_slug: &str, revision: &str) -> Option<Arc<CachedSnapshot>> {
        match self.lookup(product_slug, revision) {
            Some(entry) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                Some(entry)
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                None
            }
        }
    }

    /// Return the signed snapshot for `(product_slug, revision)`, coalescing
    /// concurrent cold misses into a single build.
    ///
    /// Exactly one caller (the *leader*) runs `build`; every concurrent peer for
    /// the same key AWAITS the leader's result and then reads the freshly-cached
    /// bytes. `build` runs OUTSIDE every lock, so one product's slow load+sign
    /// never blocks another product's miss or a plain cache read.
    ///
    /// Returns `(snapshot, built)` where `built == true` **only** for the single
    /// leader that actually ran `build`; callers use it to report
    /// `X-Catalog-Cache: miss` (leader) vs `hit` (waiter / warm cache).
    ///
    /// On a build error the leader clears its in-flight slot and wakes the
    /// waiters; because nothing was published, one waiter re-contends for
    /// leadership and retries — the error is not cached.
    pub async fn get_or_build<F, Fut, E>(
        &self,
        product_slug: &str,
        revision: &str,
        build: F,
    ) -> Result<(Arc<CachedSnapshot>, bool), E>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<Arc<CachedSnapshot>, E>>,
    {
        // Warm path: already cached at this exact revision.
        if let Some(hit) = self.get(product_slug, revision) {
            return Ok((hit, false));
        }

        let key = flight_key(product_slug, revision);

        // Get or create the per-key single-flight cell. The lock guards only
        // this bookkeeping — it is released before the (slow) build runs. A
        // re-check under the lock covers a leader that published between our
        // warm-path miss and acquiring the lock.
        let cell = {
            let mut flights = self.in_flight.lock().expect("in-flight map poisoned");
            if let Some(hit) = self.lookup(product_slug, revision) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok((hit, false));
            }
            flights
                .entry(key.clone())
                .or_insert_with(|| Arc::new(OnceCell::new()))
                .clone()
        };

        // Single-flight: exactly one caller's `build` initializes the cell while
        // every concurrent peer for this key AWAITS the same result. `build`
        // runs with no lock held. `i_built` records whether *our* closure was
        // the one that ran (the leader) — used both for the `X-Catalog-Cache`
        // status and to publish/retire exactly once. If an init errors, the
        // cell stays empty and the next caller retries (the error is not cached).
        let i_built = AtomicBool::new(false);
        let result = cell
            .get_or_try_init(|| {
                i_built.store(true, Ordering::Relaxed);
                build()
            })
            .await;

        // Leader lifecycle: the caller whose closure ran OWNS this cell and must
        // retire it from the in-flight map on EVERY exit path — success AND
        // failure — or a failed build leaks its (never-published) cell forever
        // (a distinct revision key that fails once and is never retried would
        // otherwise pin an empty `OnceCell` for the process lifetime). Retire
        // only if the map still points at OUR Arc: a newer flight may have
        // replaced it under the same key (e.g. after a prior failure freed the
        // slot), and we must never delete someone else's live cell.
        if i_built.load(Ordering::Relaxed) {
            if let Ok(snapshot) = &result {
                // Publish to the shared cache so later readers hit `inner`
                // directly. Peers already resolved from their cloned
                // `Arc<OnceCell>`, so retiring the map entry below is safe.
                self.builds.fetch_add(1, Ordering::Relaxed);
                self.put(product_slug.to_string(), Arc::clone(snapshot));
            }
            // else: build errored — nothing published, the error is not cached.

            let mut flights = self.in_flight.lock().expect("in-flight map poisoned");
            if let Some(existing) = flights.get(&key) {
                if Arc::ptr_eq(existing, &cell) {
                    flights.remove(&key);
                }
            }
        }

        let snapshot = result?.clone();
        Ok((snapshot, i_built.load(Ordering::Relaxed)))
    }

    /// Like [`Self::get_or_build`], but guards against a catalog revision that
    /// advances WHILE the (slow) build runs.
    ///
    /// The plain single-flight publishes under the revision it was *called* with.
    /// If a plan/product mutation commits mid-build, the built snapshot reflects
    /// post-mutation data yet would be labelled with the pre-mutation revision —
    /// a stale label that a peer could then serve. This method re-reads the
    /// authoritative revision AFTER each build; if it advanced, the just-built
    /// snapshot is DISCARDED and the build retried under the new revision, up to
    /// `max_retries` extra attempts. The build closure is invoked with the
    /// revision it must stamp, so the published bytes and their revision label
    /// always agree.
    ///
    /// `read_revision` returns the authoritative revision from committed state;
    /// `build` produces the signed snapshot for a given revision (it must set
    /// `CachedSnapshot::revision` to the value it is handed). Returns
    /// `(snapshot, revision, built)` where `built` is `true` only for the caller
    /// whose final build actually ran.
    pub async fn get_or_build_revalidated<RF, RFut, BF, BFut, E>(
        &self,
        product_slug: &str,
        max_retries: usize,
        read_revision: RF,
        build: BF,
    ) -> Result<(Arc<CachedSnapshot>, String, bool), E>
    where
        RF: Fn() -> RFut,
        RFut: Future<Output = Result<String, E>>,
        BF: Fn(String) -> BFut,
        BFut: Future<Output = Result<Arc<CachedSnapshot>, E>>,
    {
        let mut revision = read_revision().await?;
        let mut attempt = 0usize;
        loop {
            let rev_for_build = revision.clone();
            let (snapshot, built) = self
                .get_or_build(product_slug, &revision, || build(rev_for_build))
                .await?;

            // Bounded: on the final allowed attempt accept whatever we built
            // (at most one racing window remains — the standard bounded-retry
            // compromise) rather than spin forever under a continuous writer.
            if attempt >= max_retries {
                return Ok((snapshot, revision, built));
            }

            let fresh = read_revision().await?;
            if fresh == revision {
                // The revision held steady across the build — the snapshot's
                // label matches committed state. Serve it.
                return Ok((snapshot, revision, built));
            }

            // A mutation advanced the revision mid-build: the snapshot we just
            // built/served-from-cache may be stale. Discard and retry under the
            // new revision so the published bytes and their label agree.
            revision = fresh;
            attempt += 1;
        }
    }

    /// Insert (or replace) the cached snapshot for `product_slug`, enforcing the
    /// entry and byte bounds by evicting least-recently-used INACTIVE entries.
    ///
    /// Entries whose product currently has a live single-flight cell are never
    /// evicted (an in-flight build's entry must not be pulled out from under it),
    /// so the protected set is read from `in_flight`. Lock order is
    /// `in_flight` → `inner`, matching [`Self::get_or_build`], so no deadlock.
    pub fn put(&self, product_slug: String, snapshot: Arc<CachedSnapshot>) {
        // Snapshot the set of products with a live build, holding `in_flight`
        // across the eviction so a cell cannot appear mid-eviction and have its
        // entry evicted.
        let flights = self.in_flight.lock().expect("in-flight map poisoned");
        let protected: HashSet<String> = flights
            .keys()
            .filter_map(|k| product_from_flight_key(k))
            .collect();
        let evicted = {
            let mut store = self.inner.lock().expect("catalog cache poisoned");
            store.insert(product_slug, snapshot, &protected)
        };
        drop(flights);
        if evicted > 0 {
            self.evictions.fetch_add(evicted, Ordering::Relaxed);
        }
    }

    /// Drop the cached entry for `product_slug` (used defensively after a
    /// product deletion; revision drift already covers plan/product updates).
    pub fn invalidate(&self, product_slug: &str) {
        let mut store = self.inner.lock().expect("catalog cache poisoned");
        if let Some(removed) = store.map.remove(product_slug) {
            store.retained_bytes = store.retained_bytes.saturating_sub(removed.body.len());
        }
    }

    /// Number of in-flight single-flight cells currently tracked. Steady-state
    /// this is 0 (or the count of builds genuinely running right now):
    /// every build — success OR failure — retires its cell, so a growing value
    /// would signal a cell leak. Observability / test hook.
    pub fn in_flight_len(&self) -> usize {
        self.in_flight.lock().expect("in-flight map poisoned").len()
    }

    /// Cumulative cache hits since process start (observability).
    pub fn hits(&self) -> u64 {
        self.hits.load(Ordering::Relaxed)
    }

    /// Cumulative cache misses (lookups that found no entry at the requested
    /// revision) since process start. Under single-flight this is **not** the
    /// build count — coalesced waiters miss the lookup but never build; see
    /// [`Self::builds`].
    pub fn misses(&self) -> u64 {
        self.misses.load(Ordering::Relaxed)
    }

    /// Cumulative snapshot builds (load-every-plan + sign) actually performed
    /// since process start. Concurrent cold misses for one `(product, revision)`
    /// collapse to a single build, so this is `<= misses()`.
    pub fn builds(&self) -> u64 {
        self.builds.load(Ordering::Relaxed)
    }

    /// Number of product snapshots currently retained (bounded by the configured
    /// entry limit). Observability / test hook.
    pub fn entry_count(&self) -> usize {
        self.inner.lock().expect("catalog cache poisoned").map.len()
    }

    /// Total retained snapshot-body bytes (bounded by the configured byte limit).
    /// Observability / test hook.
    pub fn retained_bytes(&self) -> usize {
        self.inner
            .lock()
            .expect("catalog cache poisoned")
            .retained_bytes
    }

    /// Cumulative entries evicted to keep the cache within its entry/byte bounds
    /// since process start (observability).
    pub fn evictions(&self) -> u64 {
        self.evictions.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(rev: &str) -> Arc<CachedSnapshot> {
        Arc::new(CachedSnapshot {
            etag: format!("\"{rev}\""),
            body: rev.as_bytes().to_vec(),
            revision: rev.to_string(),
        })
    }

    fn sized_entry(rev: &str, body_len: usize) -> Arc<CachedSnapshot> {
        Arc::new(CachedSnapshot {
            etag: format!("\"{rev}\""),
            body: vec![0u8; body_len],
            revision: rev.to_string(),
        })
    }

    #[test]
    fn miss_then_hit_then_revision_invalidates() {
        let cache = CatalogSnapshotCache::new();

        // Cold: miss.
        assert!(cache.get("prod", "r1").is_none());
        assert_eq!(cache.misses(), 1);
        assert_eq!(cache.hits(), 0);

        cache.put("prod".to_string(), entry("r1"));

        // Same revision: hit.
        let got = cache.get("prod", "r1").expect("hit");
        assert_eq!(got.revision, "r1");
        assert_eq!(cache.hits(), 1);

        // New revision (a mutation committed): miss, forcing a rebuild.
        assert!(cache.get("prod", "r2").is_none());
        assert_eq!(cache.misses(), 2);
    }

    #[test]
    fn explicit_invalidate_drops_entry() {
        let cache = CatalogSnapshotCache::new();
        cache.put("prod".to_string(), entry("r1"));
        assert!(cache.get("prod", "r1").is_some());
        cache.invalidate("prod");
        assert!(cache.get("prod", "r1").is_none());
    }

    // ---- C11: the snapshot cache is entry- AND byte-bounded ----

    /// Insert far more products (and some oversized bodies) than the bounds
    /// permit; the retained entry count and byte total must NEVER exceed the
    /// configured limits, and oversized bodies must never be retained.
    #[test]
    fn bounds_never_exceeded_across_many_puts() {
        let max_entries = 8usize;
        let max_bytes = 1000usize;
        let cache = CatalogSnapshotCache::with_limits(max_entries, max_bytes);

        for i in 0..200u32 {
            // A body bigger than the whole budget is dropped outright; the rest
            // (150 B each) let ~6 fit under the 1000 B budget before the entry cap.
            let size = if i % 25 == 0 { 2_000 } else { 150 };
            cache.put(format!("prod-{i}"), sized_entry("r1", size));
            assert!(
                cache.entry_count() <= max_entries,
                "entry bound breached: {}",
                cache.entry_count()
            );
            assert!(
                cache.retained_bytes() <= max_bytes,
                "byte bound breached: {}",
                cache.retained_bytes()
            );
        }
        assert!(cache.evictions() > 0, "eviction metric never advanced");

        // An oversized body is never retained.
        cache.put("huge".to_string(), sized_entry("r1", max_bytes + 1));
        assert!(
            cache.get("huge", "r1").is_none(),
            "oversized body was retained"
        );
        assert!(cache.retained_bytes() <= max_bytes);
    }

    /// An entry whose product has a live single-flight cell is NEVER evicted,
    /// even under a flood that far exceeds the entry cap.
    #[test]
    fn in_flight_entry_is_never_evicted() {
        let cache = CatalogSnapshotCache::with_limits(2, 1_000_000);

        // Simulate a live build for "keepme" by planting its single-flight cell.
        {
            let mut flights = cache.in_flight.lock().unwrap();
            flights.insert(flight_key("keepme", "r1"), Arc::new(OnceCell::new()));
        }
        cache.put("keepme".to_string(), sized_entry("r1", 100));

        // Flood with other products to force repeated eviction (cap = 2 entries).
        for i in 0..50u32 {
            cache.put(format!("other-{i}"), sized_entry("r1", 100));
        }

        // "keepme" survives despite being the least-recently-used entry.
        assert!(
            cache.get("keepme", "r1").is_some(),
            "an in-flight entry was evicted out from under its build"
        );
        // Only the protected entry may push us past the cap.
        assert!(
            cache.entry_count() <= 2 + 1,
            "count {}",
            cache.entry_count()
        );
    }

    /// Eviction is least-recently-used ordered: touching an entry spares it.
    #[test]
    fn evicts_least_recently_used_first() {
        let cache = CatalogSnapshotCache::with_limits(3, 1_000_000);
        cache.put("a".to_string(), sized_entry("r1", 10));
        cache.put("b".to_string(), sized_entry("r1", 10));
        cache.put("c".to_string(), sized_entry("r1", 10));

        // Touch "a" → it becomes most-recently-used, so "b" is now the LRU.
        assert!(cache.get("a", "r1").is_some());

        // Inserting "d" overflows the entry cap; the LRU ("b") must be evicted.
        cache.put("d".to_string(), sized_entry("r1", 10));
        assert!(
            cache.get("b", "r1").is_none(),
            "LRU entry (b) should be evicted"
        );
        assert!(cache.get("a", "r1").is_some());
        assert!(cache.get("c", "r1").is_some());
        assert!(cache.get("d", "r1").is_some());
        assert_eq!(cache.entry_count(), 3);
    }

    /// Single-flight: many concurrent cold misses for the same key collapse to
    /// ONE build. Uses an injected `AtomicUsize` build counter — the definitive
    /// proof that peers coalesce onto the leader rather than each rebuilding.
    #[tokio::test(flavor = "current_thread")]
    async fn get_or_build_coalesces_concurrent_misses() {
        use std::collections::HashSet;
        use std::sync::atomic::AtomicUsize;
        use std::time::Duration;

        let cache = Arc::new(CatalogSnapshotCache::new());
        let builds = Arc::new(AtomicUsize::new(0));

        let mut set = tokio::task::JoinSet::new();
        for _ in 0..32 {
            let cache = cache.clone();
            let builds = builds.clone();
            set.spawn(async move {
                cache
                    .get_or_build::<_, _, ()>("prod", "r1", || async move {
                        builds.fetch_add(1, Ordering::SeqCst);
                        // Simulate the slow load+sign so peers pile up behind
                        // the leader (yields the current-thread runtime).
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        Ok(Arc::new(CachedSnapshot {
                            etag: "\"deadbeef\"".to_string(),
                            body: b"signed-body".to_vec(),
                            revision: "r1".to_string(),
                        }))
                    })
                    .await
                    .expect("build never errors")
            });
        }

        let mut leaders = 0usize;
        let mut etags = HashSet::new();
        let mut bodies = HashSet::new();
        while let Some(res) = set.join_next().await {
            let (snap, built) = res.expect("task panicked");
            etags.insert(snap.etag.clone());
            bodies.insert(snap.body.clone());
            if built {
                leaders += 1;
            }
        }

        assert_eq!(builds.load(Ordering::SeqCst), 1, "exactly one build ran");
        assert_eq!(cache.builds(), 1, "cache reports exactly one build");
        assert_eq!(leaders, 1, "exactly one caller reported `built`");
        assert_eq!(etags.len(), 1, "one ETag across all callers");
        assert_eq!(bodies.len(), 1, "one body across all callers");

        // After the leader published, a fresh call is a plain cache hit — the
        // build closure must never run again (it would panic if it did).
        let (_snap, built) = cache
            .get_or_build::<_, _, ()>("prod", "r1", || async {
                panic!("must not rebuild after the leader published");
            })
            .await
            .expect("warm read never errors");
        assert!(!built, "post-build read must be a cache hit, not a rebuild");
    }
}
