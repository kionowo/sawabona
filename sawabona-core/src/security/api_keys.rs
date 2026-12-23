//! API keys: generation, Argon2id hashing, and matching a presented key
//! against the configured ones.
//!
//! # Stored form
//!
//! A configured management key (`SAWABONA_API_KEYS__KEYS`, `__ADMIN_KEYS`,
//! `__TEST_KEYS`, `__READONLY_KEYS`, `__PRODUCT_KEYS`, `__SERVICE_KEYS`,
//! `key_tenants`, `SAWABONA_ADMIN_API_KEY`) is stored in one of two forms:
//!
//! * an **Argon2id PHC string** (`$argon2id$v=19$m=…,t=…,p=…$<salt>$<hash>`),
//!   produced by `sawabona key hash`. The deployment holds no copy of the key.
//!   Verified with [`ApiKeyManager::verify_key`].
//! * **plaintext**, the form every deployment used until 2026-12. Still
//!   accepted, compared in constant time, and announced at start-up by the
//!   variable that holds it (never by its value). With
//!   `SAWABONA_API_KEYS__REQUIRE_HASHED=true` the engine refuses to start
//!   while any plaintext key remains.
//!
//! Any value that starts with `$` is taken to be a hash, and one that does not
//! parse as Argon2id stops the start: a mangled hash must never fall back to a
//! plaintext comparison (a shell or compose file that ate the `$argon2id`
//! prefix would otherwise turn a hash into a "plaintext key" nobody holds).
//!
//! # Cost, and the cache
//!
//! Argon2id is deliberately slow: about 23 ms per verification with the
//! default parameters (m=19456 KiB, t=2, p=1) on one core of an i7-7700,
//! measured 2026-12-02. A request may consult several lists (the key itself,
//! then the admin, read-only, test, product and service lists), and a key that
//! matches nothing is compared with every stored hash. [`KeyMatcher`]
//! therefore remembers the outcome of each (presented key, stored hash) pair,
//! keyed by HMAC-SHA256 under a random key drawn when the process starts. The
//! cache holds no key and nothing that can be tested offline against one; it
//! lives and dies with the process. A key is paid for once per process and
//! stored hash (about 2 µs per lookup afterwards).
//!
//! What the cache cannot absorb is a caller presenting keys nobody holds: each
//! costs one verification per stored hash. The auth middleware therefore does
//! that work through [`KeyMatcher::verify_and_warm`]: on the blocking pool, not
//! the worker thread, and only a bounded number of requests at once (half the
//! cores, at most 8). A request waits up to five seconds for a slot, holding
//! no thread, then gets [`Busy`] (503). Keys that have authenticated once are
//! answered from the cache by [`KeyMatcher::quick`] and never need a slot.

use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, KeyInit, Mac};
use rand::Rng;
use sha2::Sha256;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use thiserror::Error;

/// API key errors
#[derive(Debug, Error)]
pub enum ApiKeyError {
    #[error("Failed to hash API key: {0}")]
    HashError(String),
    #[error("Invalid API key format")]
    InvalidFormat,
    #[error("API key verification failed")]
    VerificationFailed,
}

/// Result type for API key operations
pub type ApiKeyResult<T> = Result<T, ApiKeyError>;

/// The prefix of every hash [`ApiKeyManager::hash_key`] produces.
pub const ARGON2ID_PREFIX: &str = "$argon2id$";

/// The form a configured key is stored in. See the module documentation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoredKeyForm {
    /// An Argon2id PHC string.
    Argon2id,
    /// The key itself.
    Plaintext,
}

/// API key manager for secure key generation and verification
pub struct ApiKeyManager;

impl ApiKeyManager {
    /// Generate a new cryptographically secure API key
    /// Returns a 32-byte key encoded in base64
    pub fn generate_key() -> String {
        let mut rng = rand::thread_rng();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes);
        STANDARD.encode(bytes)
    }

    /// Hash an API key using Argon2id (version 0x13, the crate's default
    /// parameters: m=19456 KiB, t=2, p=1), as a PHC string.
    pub fn hash_key(key: &str) -> ApiKeyResult<String> {
        let salt = SaltString::generate(rand::thread_rng());
        let argon2 = Argon2::default();
        let password_hash = argon2
            .hash_password(key.as_bytes(), &salt)
            .map_err(|e| ApiKeyError::HashError(e.to_string()))?;
        Ok(password_hash.to_string())
    }

    /// Verify an API key against its hash
    pub fn verify_key(key: &str, hash: &str) -> ApiKeyResult<bool> {
        let parsed_hash = PasswordHash::new(hash).map_err(|_| ApiKeyError::InvalidFormat)?;
        let argon2 = Argon2::default();
        match argon2.verify_password(key.as_bytes(), &parsed_hash) {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }

    /// Extract API key from Authorization header
    /// Expected format: "ApiKey <key>"
    pub fn extract_from_header(header: &str) -> Option<String> {
        let parts: Vec<&str> = header.split_whitespace().collect();
        if parts.len() == 2 && parts[0] == "ApiKey" {
            Some(parts[1].to_string())
        } else {
            None
        }
    }

    /// The form a configured value is stored in.
    ///
    /// Anything that starts with `$` must be a complete Argon2id PHC string
    /// (algorithm `argon2id`, a salt and a hash); otherwise this is
    /// [`ApiKeyError::InvalidFormat`] and the caller refuses to start. The
    /// error carries nothing of the value.
    pub fn stored_form(value: &str) -> ApiKeyResult<StoredKeyForm> {
        if !value.starts_with('$') {
            return Ok(StoredKeyForm::Plaintext);
        }
        let parsed = PasswordHash::new(value).map_err(|_| ApiKeyError::InvalidFormat)?;
        if parsed.algorithm.as_str() != "argon2id" || parsed.salt.is_none() || parsed.hash.is_none()
        {
            return Err(ApiKeyError::InvalidFormat);
        }
        // The parameters must be ones argon2 accepts, or every verification
        // would fail at request time instead of here.
        argon2::Params::try_from(&parsed).map_err(|_| ApiKeyError::InvalidFormat)?;
        Ok(StoredKeyForm::Argon2id)
    }
}

/// Put back together the Argon2id hashes a comma-separated list split apart.
///
/// A PHC string carries its parameters as `m=19456,t=2,p=1`, and the key lists
/// are read from the environment split on commas
/// (`SAWABONA_API_KEYS__KEYS=a,b`). So `$argon2id$v=19$m=19456,t=2,p=1$s$h`
/// arrives as `["$argon2id$v=19$m=19456", "t=2", "p=1$s$h"]`. A fragment is
/// glued back onto the previous entry only while that entry is an Argon2 hash
/// still inside its parameter field (no salt yet) and the fragment looks like
/// a parameter (`name=`): a plaintext key next to a hash is never absorbed.
pub fn rejoin_hash_fragments(entries: Vec<String>) -> Vec<String> {
    fn inside_params(entry: &str) -> bool {
        let entry = entry.trim();
        if !entry.starts_with("$argon2") {
            return false;
        }
        // ["", "argon2id", "v=19", "m=…"] — the parameter field is the last one
        // until the salt arrives.
        let fields: Vec<&str> = entry.split('$').collect();
        fields.len() <= 4 && fields.last().is_some_and(|f| f.contains('='))
    }
    fn looks_like_param(fragment: &str) -> bool {
        let f = fragment.trim();
        match f.split_once('=') {
            Some((name, _)) => {
                !name.is_empty()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            }
            None => false,
        }
    }

    let mut out: Vec<String> = Vec::with_capacity(entries.len());
    for entry in entries {
        match out.last_mut() {
            Some(prev) if inside_params(prev) && looks_like_param(&entry) => {
                prev.push(',');
                prev.push_str(entry.trim());
            }
            _ => out.push(entry),
        }
    }
    out
}

type HmacSha256 = Hmac<Sha256>;

/// How many (presented key, stored hash) outcomes are remembered. Positive
/// outcomes are few (one per valid key and list entry); the cap is for the
/// negative ones a caller spraying random keys would otherwise grow forever.
const MAX_CACHED_OUTCOMES: usize = 4096;

/// No verification slot came free in time; the caller answers "busy, retry"
/// (503). See [`KeyMatcher::verify_and_warm`] and [`KeyMatcher::try_any`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy;

/// How long a request waits for a verification slot before it is told to
/// retry. Long enough to absorb every gateway arriving at once after a deploy;
/// a request waiting here holds no thread.
const SLOT_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Matches a presented key against configured entries, remembering Argon2id
/// outcomes for the life of the process. See the module documentation.
pub struct KeyMatcher {
    process_key: [u8; 32],
    outcomes: Mutex<HashMap<[u8; 32], bool>>,
    /// Slots for uncached Argon2id work on a key nobody has authenticated
    /// yet: what bounds the CPU a caller spraying made-up keys can take.
    slots: tokio::sync::Semaphore,
    slot_wait: std::time::Duration,
}

impl Default for KeyMatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyMatcher {
    /// A matcher with a fresh random cache key and an empty cache.
    pub fn new() -> Self {
        // Half the cores, at most 8, at least 1.
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        Self::with_capacity((cores / 2).clamp(1, 8))
    }

    /// A matcher allowing `slots` concurrent uncached verifications.
    pub fn with_capacity(slots: usize) -> Self {
        let mut process_key = [0u8; 32];
        rand::thread_rng().fill(&mut process_key);
        KeyMatcher {
            process_key,
            outcomes: Mutex::new(HashMap::new()),
            slots: tokio::sync::Semaphore::new(slots.max(1)),
            slot_wait: SLOT_WAIT,
        }
    }

    fn cached(&self, presented: &str, stored: &str) -> Option<bool> {
        let tag = self.keyed(&[b"argon2", presented.as_bytes(), stored.as_bytes()]);
        self.lock().get(&tag).copied()
    }

    /// Answer from what costs nothing: `Some(true)` when a plaintext entry
    /// matches or a cached outcome says so, `Some(false)` when every hashed
    /// entry is known not to match, `None` when Argon2id work remains — then
    /// call [`Self::verify_and_warm`].
    pub fn quick<'a, I>(&self, presented: &str, entries: I) -> Option<bool>
    where
        I: IntoIterator<Item = &'a String>,
    {
        let mut unknown = false;
        for stored in entries {
            if !stored.starts_with('$') {
                if self.matches(presented, stored) {
                    return Some(true);
                }
                continue;
            }
            match self.cached(presented, stored) {
                Some(true) => return Some(true),
                Some(false) => {}
                None => unknown = true,
            }
        }
        (!unknown).then_some(false)
    }

    /// Verify `presented` against `entries` off the async runtime, for a key
    /// nobody has authenticated yet — the auth middleware's slow path.
    ///
    /// Waits up to five seconds for one of a bounded number of slots (half
    /// the cores, at most 8), then runs Argon2id on the blocking pool. That
    /// bound is what stops a caller spraying made-up keys from turning ~23 ms
    /// per stored hash into all the CPU there is; a waiting request holds no
    /// worker thread. When the key is valid, the hashed entries of `warm` (the
    /// admin, read-only, test, product, service and tenant lists) are checked
    /// in the same slot, so the role lookups that follow are cache hits.
    pub async fn verify_and_warm(
        &'static self,
        presented: String,
        entries: Vec<String>,
        warm: Vec<String>,
    ) -> Result<bool, Busy> {
        let permit = tokio::time::timeout(self.slot_wait, self.slots.acquire())
            .await
            .map_err(|_| Busy)?
            .map_err(|_| Busy)?;
        let verified = tokio::task::spawn_blocking(move || {
            let ok = entries
                .iter()
                .any(|stored| self.matches(&presented, stored));
            if ok {
                for stored in warm.iter().filter(|s| s.starts_with('$')) {
                    self.matches(&presented, stored);
                }
            }
            ok
        })
        .await
        .map_err(|_| Busy)?;
        drop(permit);
        Ok(verified)
    }

    /// Whether `presented` matches any of `entries`, synchronously and without
    /// waiting: when Argon2id work remains and no slot is free, [`Busy`].
    /// For a synchronous path that may see a key nobody holds (the tenant
    /// middleware on routes the auth middleware leaves open).
    ///
    /// Lookups made after authentication (role, tenant, products) use
    /// [`Self::matches`], which never refuses: only a valid key reaches them.
    pub fn try_any<'a, I>(&self, presented: &str, entries: I) -> Result<bool, Busy>
    where
        I: IntoIterator<Item = &'a String>,
    {
        Ok(self.try_find(presented, entries)?.is_some())
    }

    /// [`Self::try_any`], returning the entry that matched.
    pub fn try_find<'a, I>(&self, presented: &str, entries: I) -> Result<Option<&'a str>, Busy>
    where
        I: IntoIterator<Item = &'a String>,
    {
        let mut uncached: Vec<&'a str> = Vec::new();
        for stored in entries {
            if !stored.starts_with('$') {
                if self.matches(presented, stored) {
                    return Ok(Some(stored.as_str()));
                }
                continue;
            }
            match self.cached(presented, stored) {
                Some(true) => return Ok(Some(stored.as_str())),
                Some(false) => {}
                None => uncached.push(stored.as_str()),
            }
        }
        if uncached.is_empty() {
            return Ok(None);
        }
        let _permit = self.slots.try_acquire().map_err(|_| Busy)?;
        Ok(uncached
            .into_iter()
            .find(|stored| self.matches(presented, stored)))
    }

    /// The process-wide matcher every key lookup uses.
    pub fn global() -> &'static KeyMatcher {
        static GLOBAL: OnceLock<KeyMatcher> = OnceLock::new();
        GLOBAL.get_or_init(KeyMatcher::new)
    }

    fn keyed(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut mac =
            <HmacSha256 as KeyInit>::new_from_slice(&self.process_key).expect("HMAC takes any key");
        for part in parts {
            // Length-prefixed, so ("ab", "c") and ("a", "bc") differ.
            mac.update(&(part.len() as u64).to_le_bytes());
            mac.update(part);
        }
        mac.finalize().into_bytes().into()
    }

    /// Whether `presented` is the key `stored` holds.
    ///
    /// * `stored` is an Argon2id hash: verified with
    ///   [`ApiKeyManager::verify_key`], the outcome cached.
    /// * `stored` is plaintext: both are passed through the keyed hash and the
    ///   digests compared in constant time, so neither the content nor the
    ///   length of the configured key shows in the timing.
    ///
    /// Never logs.
    pub fn matches(&self, presented: &str, stored: &str) -> bool {
        if stored.starts_with('$') {
            let tag = self.keyed(&[b"argon2", presented.as_bytes(), stored.as_bytes()]);
            if let Some(&known) = self.lock().get(&tag) {
                return known;
            }
            // A value that does not parse is refused at start-up; at request
            // time it simply matches nothing.
            let ok = ApiKeyManager::verify_key(presented, stored).unwrap_or(false);
            let mut outcomes = self.lock();
            if outcomes.len() >= MAX_CACHED_OUTCOMES {
                outcomes.retain(|_, ok| *ok);
                if outcomes.len() >= MAX_CACHED_OUTCOMES {
                    outcomes.clear();
                }
            }
            outcomes.insert(tag, ok);
            ok
        } else {
            let a = self.keyed(&[b"plain", presented.as_bytes()]);
            let b = self.keyed(&[b"plain", stored.as_bytes()]);
            a.iter()
                .zip(b.iter())
                .fold(0u8, |acc, (x, y)| acc | (x ^ y))
                == 0
        }
    }

    /// The first entry of `entries` that `presented` matches.
    pub fn find<'a, I>(&self, presented: &str, entries: I) -> Option<&'a str>
    where
        I: IntoIterator<Item = &'a String>,
    {
        entries
            .into_iter()
            .map(String::as_str)
            .find(|stored| self.matches(presented, stored))
    }

    /// Whether `presented` matches any entry of `entries`.
    pub fn any<'a, I>(&self, presented: &str, entries: I) -> bool
    where
        I: IntoIterator<Item = &'a String>,
    {
        self.find(presented, entries).is_some()
    }

    /// How many outcomes are cached (for tests and diagnostics).
    pub fn cached_outcomes(&self) -> usize {
        self.lock().len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<[u8; 32], bool>> {
        self.outcomes.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_key() {
        let key1 = ApiKeyManager::generate_key();
        let key2 = ApiKeyManager::generate_key();

        assert!(!key1.is_empty());
        assert!(!key2.is_empty());
        assert_ne!(key1, key2);
    }

    #[test]
    fn test_hash_and_verify() {
        let key = ApiKeyManager::generate_key();
        let hash = ApiKeyManager::hash_key(&key).expect("Failed to hash key");
        assert!(hash.starts_with(ARGON2ID_PREFIX));
        assert!(!hash.contains(&key));

        let is_valid = ApiKeyManager::verify_key(&key, &hash).expect("Failed to verify key");
        assert!(is_valid);

        let wrong_key = ApiKeyManager::generate_key();
        let is_invalid =
            ApiKeyManager::verify_key(&wrong_key, &hash).expect("Failed to verify key");
        assert!(!is_invalid);
    }

    #[test]
    fn test_extract_from_header() {
        let key = "test-api-key-123";
        let header = format!("ApiKey {}", key);
        let extracted = ApiKeyManager::extract_from_header(&header);

        assert_eq!(extracted, Some(key.to_string()));
    }

    #[test]
    fn test_extract_from_header_invalid() {
        let header = "Bearer token123";
        let extracted = ApiKeyManager::extract_from_header(header);
        assert_eq!(extracted, None);
    }

    #[test]
    fn stored_form_tells_hash_from_plaintext_and_refuses_a_broken_hash() {
        let hash = ApiKeyManager::hash_key("k").unwrap();
        assert_eq!(
            ApiKeyManager::stored_form(&hash).unwrap(),
            StoredKeyForm::Argon2id
        );
        assert_eq!(
            ApiKeyManager::stored_form("k-plain").unwrap(),
            StoredKeyForm::Plaintext
        );
        // A hash whose `$argon2id` prefix a shell ate, a truncated one, and
        // another algorithm: all refused, none treated as plaintext.
        let eaten = hash.trim_start_matches("$argon2id");
        assert!(ApiKeyManager::stored_form(eaten).is_err());
        assert!(ApiKeyManager::stored_form(&hash[..hash.len() / 2]).is_err());
        assert!(
            ApiKeyManager::stored_form("$argon2i$v=19$m=19456,t=2,p=1$c2FsdHNhbHQ$aGFzaA").is_err()
        );
        assert!(ApiKeyManager::stored_form("$").is_err());
    }

    #[test]
    fn rejoin_restores_hashes_split_on_commas_and_leaves_plaintext_alone() {
        let h1 = ApiKeyManager::hash_key("one").unwrap();
        let h2 = ApiKeyManager::hash_key("two").unwrap();
        // What `SAWABONA_API_KEYS__KEYS=<h1>,plain=,<h2>,abc` becomes once split.
        let joined = format!("{h1},m=plain,{h2},abc");
        let split: Vec<String> = joined.split(',').map(str::to_string).collect();
        assert!(split.len() > 4, "the parameters were split apart");
        let rejoined = rejoin_hash_fragments(split);
        assert_eq!(
            rejoined,
            vec![
                h1.clone(),
                "m=plain".to_string(),
                h2.clone(),
                "abc".to_string()
            ]
        );
        // Already whole (a TOML array): unchanged.
        assert_eq!(
            rejoin_hash_fragments(vec![h1.clone(), h2.clone()]),
            vec![h1, h2]
        );
        // A product-key entry carries the hash before the colon.
        let h3 = ApiKeyManager::hash_key("three").unwrap();
        let entry = format!("{h3}:acme-pro+acme-lite");
        let split: Vec<String> = entry.split(',').map(str::to_string).collect();
        assert_eq!(rejoin_hash_fragments(split), vec![entry]);
    }

    #[test]
    fn matcher_accepts_the_right_key_and_refuses_a_wrong_one() {
        let m = KeyMatcher::new();
        let hash = ApiKeyManager::hash_key("right-key").unwrap();
        assert!(m.matches("right-key", &hash));
        assert!(!m.matches("wrong-key", &hash));
        assert!(m.matches("plain-key", "plain-key"));
        assert!(!m.matches("plain-key", "plain-kez"));
        assert!(!m.matches("plain-key", "plain-key-longer"));
        // A presented value equal to the stored hash string is not the key.
        assert!(!m.matches(&hash, &hash));
    }

    #[test]
    fn matcher_pays_argon2_once_per_key_and_hash() {
        let m = KeyMatcher::new();
        let hash = ApiKeyManager::hash_key("cached-key").unwrap();
        assert_eq!(m.cached_outcomes(), 0);
        assert!(m.matches("cached-key", &hash));
        assert!(!m.matches("other-key", &hash));
        assert_eq!(m.cached_outcomes(), 2);
        // Served from the cache: no new entry, same answers.
        for _ in 0..50 {
            assert!(m.matches("cached-key", &hash));
            assert!(!m.matches("other-key", &hash));
        }
        assert_eq!(m.cached_outcomes(), 2);
        // Plaintext comparisons are never cached.
        assert!(m.matches("p", "p"));
        assert_eq!(m.cached_outcomes(), 2);
    }

    #[test]
    fn try_any_answers_busy_instead_of_queueing_unseen_keys() {
        let m = KeyMatcher::with_capacity(1);
        let hash = ApiKeyManager::hash_key("busy-key").unwrap();
        let entries = vec!["plain-entry".to_string(), hash.clone()];
        // Every slot taken by a request in progress.
        let held = m.slots.try_acquire().expect("one slot");
        assert_eq!(m.try_any("busy-key", &entries), Err(Busy));
        assert_eq!(m.try_any("unseen-key", &entries), Err(Busy));
        assert_eq!(m.quick("busy-key", &entries), None);
        // A plaintext match needs no slot.
        assert_eq!(m.try_any("plain-entry", &entries), Ok(true));
        assert_eq!(m.quick("plain-entry", &entries), Some(true));
        drop(held);
        // Free again: verified, then cached — and a cached key never needs a
        // slot, busy or not.
        assert_eq!(m.try_any("busy-key", &entries), Ok(true));
        assert_eq!(m.try_any("unseen-key", &entries), Ok(false));
        let _held = m.slots.try_acquire().expect("one slot");
        assert_eq!(m.try_any("busy-key", &entries), Ok(true));
        assert_eq!(m.try_any("unseen-key", &entries), Ok(false));
        assert_eq!(m.quick("busy-key", &entries), Some(true));
        assert_eq!(m.quick("unseen-key", &entries), Some(false));
    }

    #[tokio::test]
    async fn verify_and_warm_queues_then_verifies_off_the_runtime() {
        let m: &'static KeyMatcher = Box::leak(Box::new(KeyMatcher::with_capacity(1)));
        let key_hash = ApiKeyManager::hash_key("queued-key").unwrap();
        let admin_hash = ApiKeyManager::hash_key("queued-key").unwrap();
        let entries = vec![key_hash.clone()];
        // Ten requests for keys nobody has seen, one slot: they wait their
        // turn instead of being refused.
        let mut tasks = Vec::new();
        for i in 0..10 {
            let presented = if i % 2 == 0 {
                "queued-key".to_string()
            } else {
                format!("nobody-{i}")
            };
            let entries = entries.clone();
            let warm = vec![admin_hash.clone()];
            tasks.push(tokio::spawn(m.verify_and_warm(presented, entries, warm)));
        }
        let mut accepted = 0;
        for t in tasks {
            if t.await.unwrap().expect("no request was refused") {
                accepted += 1;
            }
        }
        assert_eq!(accepted, 5);
        // The admin list's hash was verified with the key: a cache hit now.
        assert_eq!(m.cached("queued-key", &admin_hash), Some(true));
        assert_eq!(m.quick("queued-key", &entries), Some(true));
    }

    #[tokio::test]
    async fn verify_and_warm_answers_busy_when_no_slot_comes_free() {
        let mut matcher = KeyMatcher::with_capacity(1);
        matcher.slot_wait = std::time::Duration::from_millis(50);
        let m: &'static KeyMatcher = Box::leak(Box::new(matcher));
        let _held = m.slots.try_acquire().expect("one slot");
        let hash = ApiKeyManager::hash_key("k").unwrap();
        let result = m.verify_and_warm("k".to_string(), vec![hash], vec![]).await;
        assert_eq!(result, Err(Busy));
    }

    /// Two matchers do not share cache keys: the tag is a keyed hash under a
    /// per-process random key, not a plain digest of the key.
    #[test]
    fn cache_tags_are_keyed_per_process() {
        let a = KeyMatcher::new();
        let b = KeyMatcher::new();
        let parts: [&[u8]; 2] = [b"argon2", b"same-key"];
        assert_ne!(a.keyed(&parts), b.keyed(&parts));
    }
}
