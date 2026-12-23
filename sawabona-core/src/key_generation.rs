//! License key generation following the Sawabona key format.
//!
//! Format (always 6 segments):
//!   `{prefix}_{tenant}_{product}_{env}_{random_hex}_{checksum}`
//!
//! The fixed `saw_` prefix leads every key, acting as a recognisable magic
//! prefix (similar to Stripe's `sk_live_`).  The format is always 6 parts —
//! no conditional omission.
//!
//! Components:
//! - **prefix**: product-family prefix (default `"saw"`)
//! - **tenant**: organisation/customer slug, charset `[a-z0-9-]`
//!   (default `"default-tenant"`, from `DEFAULT_TENANT_ID`)
//! - **product**: the product's own slug, as stored in `products.slug`
//!   (e.g. `"acme-pro"`, `"globex"`). Callers may pass a shorter label, but
//!   nothing derives one: an ad-hoc abbreviation like `"ap"` or `"gx"` has no
//!   canonical mapping anywhere, so a key minted by the seed and a key minted by
//!   a purchase would disagree on the same product.
//! - **env**: `"live"` or `"test"`
//! - **random_hex**: cryptographically-random hex (default 20 chars / 80-bit)
//! - **checksum**: first 4 hex chars of CRC-32 over the preceding parts (typo detection)

use rand::Rng;
use serde::{Deserialize, Serialize};

/// Minimum allowed key length (hex characters). Keys shorter than this
/// have an unacceptably small collision space, making accidental reissue
/// of a revoked key feasible.
pub const MIN_KEY_LENGTH: usize = 16;

/// Configuration for license key generation.
///
/// Env vars (via the `SAWABONA_` prefix + double-underscore nesting):
/// - `SAWABONA_LICENSE__PREFIX`            (default `"saw"`)
/// - `SAWABONA_LICENSE__KEY_LENGTH`        (default `20`, must be even, 16..=512)
/// - `SAWABONA_TENANCY__DEFAULT_TENANT`    (default `"default-tenant"`) — lives under
///   the top-level `tenancy` config table, not `license`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicenseKeyConfig {
    /// Product-family prefix that leads every key (e.g. `"saw"`).
    #[serde(default = "default_prefix")]
    pub prefix: String,

    /// Number of random hex characters in the key (must be even, 16..=512).
    #[serde(default = "default_key_length")]
    pub key_length: usize,

    /// Default tenant slug used when none is provided explicitly.
    #[serde(default = "default_tenant")]
    pub default_tenant: String,
}

fn default_prefix() -> String {
    "saw".to_string()
}

fn default_key_length() -> usize {
    20
}

fn default_tenant() -> String {
    crate::config::default_tenant_id()
}

impl Default for LicenseKeyConfig {
    fn default() -> Self {
        LicenseKeyConfig {
            prefix: default_prefix(),
            key_length: default_key_length(),
            default_tenant: default_tenant(),
        }
    }
}

/// Environment tag embedded in the license key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEnvironment {
    Live,
    Test,
}

impl KeyEnvironment {
    /// The literal used in the key's env segment — and, since the license row
    /// must agree with the key it stores, in `licenses.environment` too.
    /// Public so callers never re-spell "live"/"test" by hand.
    pub fn as_str(self) -> &'static str {
        match self {
            KeyEnvironment::Live => "live",
            KeyEnvironment::Test => "test",
        }
    }

    /// Read an environment back from its literal — the one a request was
    /// authenticated in, or the one a licence row stores. Anything but
    /// `"live"` or `"test"` is `None`: a key minted under a guessed
    /// environment is a key whose segment disagrees with its row.
    pub fn parse(literal: &str) -> Option<Self> {
        match literal {
            "live" => Some(KeyEnvironment::Live),
            "test" => Some(KeyEnvironment::Test),
            _ => None,
        }
    }
}

/// Generate a license key.
///
/// ```text
/// saw_default-tenant_acme-pro_live_a1b2c3d4e5f6a7b8c9d0_f0e1
/// ```
///
/// `key_length_override` allows callers to request a specific random-hex
/// length for this key only, without altering the global config.  When
/// `None`, `config.key_length` is used.
pub fn generate_license_key(
    config: &LicenseKeyConfig,
    product_slug: &str,
    environment: KeyEnvironment,
    tenant_slug: Option<&str>,
) -> String {
    generate_license_key_with_length(config, product_slug, environment, tenant_slug, None)
}

/// Like [`generate_license_key`] but accepts an optional per-call
/// `key_length` override for the random-hex segment.
pub fn generate_license_key_with_length(
    config: &LicenseKeyConfig,
    product_slug: &str,
    environment: KeyEnvironment,
    tenant_slug: Option<&str>,
    key_length_override: Option<usize>,
) -> String {
    let key_length = key_length_override.unwrap_or(config.key_length);

    // Enforce minimum key length at runtime regardless of config source.
    assert!(
        key_length >= MIN_KEY_LENGTH,
        "key_length ({}) must be >= MIN_KEY_LENGTH ({})",
        key_length,
        MIN_KEY_LENGTH,
    );

    let tenant = tenant_slug.unwrap_or(&config.default_tenant);
    let env_tag = environment.as_str();

    // Random hex part (cryptographically secure).
    let byte_count = key_length.div_ceil(2); // ceil
    let mut buf = vec![0u8; byte_count];
    rand::thread_rng().fill(&mut buf[..]);
    let random_hex: String =
        buf.iter().map(|b| format!("{b:02x}")).collect::<String>()[..key_length].to_string();

    // Always 6 segments: {prefix}_{tenant}_{product}_{env}_{random_hex}_{checksum}
    // Data string for checksum (everything before the checksum itself).
    let data = format!(
        "{}_{tenant}_{product_slug}_{env_tag}_{random_hex}",
        config.prefix
    );

    // CRC-32 checksum, first 4 hex chars.
    let crc = crc32(&data);
    let checksum = &format!("{crc:08x}")[..4];

    format!("{data}_{checksum}")
}

// ──────────────────────── CRC-32 (IEEE / ISO 3309) ────────────────────────

/// Compute IEEE CRC-32.
fn crc32(data: &str) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data.as_bytes() {
        crc ^= byte as u32;
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc ^ 0xFFFF_FFFF
}

/// Validate the checksum segment of a license key.
///
/// Returns `true` if the key has a valid CRC-32 suffix, or `false` if it looks
/// like a typo / corruption.
pub fn validate_checksum(key: &str) -> bool {
    // Split off the last `_xxxx` segment.
    if let Some(pos) = key.rfind('_') {
        let data = &key[..pos];
        let expected_checksum = &key[pos + 1..];
        if expected_checksum.len() != 4 {
            return false;
        }
        let crc = crc32(data);
        let actual = &format!("{crc:08x}")[..4];
        actual == expected_checksum
    } else {
        false
    }
}

// ──────────────────────── Tenant segment validation ───────────────────────

/// Maximum length of the tenant segment embedded in a license key.
///
/// Sized for the longest slug the gateways actually mint: the hosted service
/// disambiguates same-named ISVs as `{name[..32]}-{8 hex}`, i.e. up to 41
/// characters. Note this is LONGER than a UUID (36) — the length limit is
/// therefore not what keeps identifiers out of keys, [`looks_like_uuid`] is.
/// Leaning on the length would have been a coincidence, and coincidences stop
/// holding the moment someone widens the cap.
pub const MAX_TENANT_SLUG_LEN: usize = 48;

/// True when `s` is a well-formed tenant slug for the key's tenant segment.
///
/// Charset is `[a-z0-9-]`, length 1..=[`MAX_TENANT_SLUG_LEN`], with no leading
/// or trailing dash. Internal doubled dashes are tolerated: a gateway
/// slugifying "Acme -- Corp" produces them, and they are harmless here.
///
/// The underscore is rejected on purpose. The key format is exactly six
/// underscore-separated segments, so a slug carrying one would silently shift
/// every later segment — the checksum would still validate, and the corruption
/// would only surface far downstream.
///
/// A hyphenated UUID is rejected outright: it is charset-legal, so nothing
/// else would stop a tenant id from being embedded as a customer-facing label.
pub fn is_valid_tenant_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_TENANT_SLUG_LEN
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !looks_like_uuid(s)
}

/// Longest short code accepted for the product segment of a key.
///
/// Deliberately small. The whole point of the short code is that a person can
/// read the key off an email and retype it; a 12-character "short" code is the
/// slug again with extra steps.
pub const MAX_KEY_SLUG_LEN: usize = 8;

/// True when `s` may be used as the product segment of a licence key.
///
/// The rules are the tenant slug's, minus the UUID check (a product code is
/// never mistaken for an id) and with a much shorter cap. **The underscore is
/// what actually matters**: the key format is exactly six underscore-separated
/// segments, so a code containing one silently produces a seven-segment key
/// that no parser accepts — including our own validation endpoint. The charset
/// forbids it rather than leaving that to a caller's discipline.
pub fn is_valid_key_slug(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_KEY_SLUG_LEN
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The longest valid key code that can be made out of `slug`.
///
/// **One rule, three writers.** A product's key code was derived in three
/// places — `Product::new` took 16 characters of the slug, the migration
/// backfilled `LEFT(slug, 16)`, and the API refused anything over
/// [`MAX_KEY_SLUG_LEN`]. Two of the three therefore wrote values the third
/// would not accept: on 2026-08-24, 680 of 741 product rows held a code the
/// API refuses to create. Every writer calls this now, so there is one answer.
///
/// The result always satisfies [`is_valid_key_slug`]:
///
/// * anything outside `[a-z0-9-]` is dropped (uppercase is lowered first) —
///   an UNDERSCORE especially, because it would add a segment to every key the
///   product mints and shift the environment out of position;
/// * truncated to [`MAX_KEY_SLUG_LEN`];
/// * no leading or trailing hyphen, including one exposed by the truncation.
///
/// **Not unique, and does not need to be.** Nothing keys on this value; it is
/// the segment a customer reads off their licence. Two products may share one.
/// A slug with nothing usable in it yields `"prod"` rather than an empty
/// string, because the column is NOT NULL and an empty segment would collapse
/// two underscores into a shape no parser expects.
pub fn derive_key_slug(slug: &str) -> String {
    let kept: String = slug
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-')
        .collect();
    let trimmed: String = kept.chars().take(MAX_KEY_SLUG_LEN).collect();
    let trimmed = trimmed.trim_matches('-').to_string();
    if trimmed.is_empty() {
        "prod".to_string()
    } else {
        trimmed
    }
}

/// True when `s` has the shape of a hyphenated UUID (8-4-4-4-12 hex).
///
/// Used only to tell a caller *why* its tenant value was refused. Passing a
/// tenant **id** where a tenant **slug** is expected is the specific mistake
/// this module exists to catch: both are `String`, both survive the 6-segment
/// format (a UUID's separators are dashes, not underscores), so nothing else
/// in the pipeline notices. The result is a customer-facing key that embeds
/// the tenant's internal primary key.
pub fn looks_like_uuid(s: &str) -> bool {
    let groups = [8usize, 4, 4, 4, 12];
    let mut parts = s.split('-');
    for want in groups {
        match parts.next() {
            Some(p) if p.len() == want && p.bytes().all(|b| b.is_ascii_hexdigit()) => {}
            _ => return false,
        }
    }
    parts.next().is_none()
}

// ───────────────────────────── Tests ──────────────────────────────────────

#[cfg(test)]
mod tests {
    #[test]
    fn a_key_slug_may_not_contain_an_underscore() {
        // The one rule with teeth. A key is six underscore-separated segments;
        // `my_app` makes it seven, and the resulting key fails validation at the
        // customer, long after the product was created.
        assert!(!is_valid_key_slug("my_app"));
        assert!(!is_valid_key_slug("_jag"));
    }

    #[test]
    fn a_key_slug_is_short_lowercase_and_not_padded_with_hyphens() {
        for good in ["wid", "lit", "giz", "pim", "z3lo", "a-b"] {
            assert!(is_valid_key_slug(good), "{good} should be accepted");
        }
        for bad in ["", "WID", "wid ", "-wid", "wid-", "toolongcode"] {
            assert!(!is_valid_key_slug(bad), "{bad} should be refused");
        }
    }

    #[test]
    fn a_key_built_from_a_short_slug_still_has_six_segments() {
        // What the short code is FOR: the product segment shrinks, the format
        // does not move.
        let cfg = LicenseKeyConfig::default();
        let key = generate_license_key(&cfg, "wid", KeyEnvironment::Live, Some("acme"));
        assert_eq!(key.split('_').count(), 6, "key was {key}");
        assert!(key.contains("_wid_"), "key was {key}");
    }

    use super::*;

    #[test]
    fn generated_key_has_correct_format_different_product() {
        let cfg = LicenseKeyConfig::default();
        let key = generate_license_key(&cfg, "wid", KeyEnvironment::Live, None);
        // saw_default-tenant_wid_live_{20 hex}_{4 hex}
        let parts: Vec<&str> = key.split('_').collect();
        assert_eq!(parts.len(), 6, "key = {key}");
        assert_eq!(parts[0], "saw");
        assert_eq!(parts[1], crate::config::default_tenant_id());
        assert_eq!(parts[2], "wid");
        assert_eq!(parts[3], "live");
        assert_eq!(parts[4].len(), 20);
        assert_eq!(parts[5].len(), 4);
    }

    #[test]
    fn generated_key_has_correct_format_same_product() {
        let cfg = LicenseKeyConfig::default();
        let key = generate_license_key(&cfg, "saw", KeyEnvironment::Live, None);
        // saw_default-tenant_saw_live_{20 hex}_{4 hex} — always 6 parts
        let parts: Vec<&str> = key.split('_').collect();
        assert_eq!(parts.len(), 6, "key = {key}");
        assert_eq!(parts[0], "saw");
        assert_eq!(parts[1], crate::config::default_tenant_id());
        assert_eq!(parts[2], "saw");
        assert_eq!(parts[3], "live");
        assert_eq!(parts[4].len(), 20);
        assert_eq!(parts[5].len(), 4);
    }

    #[test]
    fn custom_tenant_appears_in_key() {
        let cfg = LicenseKeyConfig::default();
        let key = generate_license_key(&cfg, "giz", KeyEnvironment::Test, Some("acme"));
        assert!(key.starts_with("saw_acme_giz_test_"), "key = {key}");
    }

    #[test]
    fn checksum_validates() {
        let cfg = LicenseKeyConfig::default();
        let key = generate_license_key(&cfg, "wid", KeyEnvironment::Live, None);
        assert!(validate_checksum(&key), "key = {key}");
    }

    #[test]
    fn corrupted_key_fails_checksum() {
        let cfg = LicenseKeyConfig::default();
        let key = generate_license_key(&cfg, "wid", KeyEnvironment::Live, None);
        // Flip a character in the random segment.
        let mut corrupted = key.clone().into_bytes();
        let idx = key.find('_').unwrap() + 5; // somewhere in the middle
        corrupted[idx] ^= 0x01;
        let corrupted = String::from_utf8(corrupted).unwrap();
        assert!(!validate_checksum(&corrupted), "corrupted = {corrupted}");
    }

    #[test]
    fn crc32_matches_python_binascii() {
        // Python: binascii.crc32(b"hello") & 0xFFFFFFFF == 907060870
        assert_eq!(crc32("hello"), 907060870);
    }

    #[test]
    fn key_length_configurable() {
        let cfg = LicenseKeyConfig {
            key_length: 32,
            ..Default::default()
        };
        let key = generate_license_key(&cfg, "wid", KeyEnvironment::Live, None);
        let parts: Vec<&str> = key.split('_').collect();
        assert_eq!(parts[4].len(), 32, "key = {key}");
    }

    #[test]
    #[should_panic(expected = "key_length (8) must be >= MIN_KEY_LENGTH (16)")]
    fn key_length_below_minimum_panics() {
        let cfg = LicenseKeyConfig {
            key_length: 8,
            ..Default::default()
        };
        generate_license_key(&cfg, "wid", KeyEnvironment::Live, None);
    }

    #[test]
    fn default_key_length_is_20() {
        assert_eq!(LicenseKeyConfig::default().key_length, 20);
    }

    // ── tenant segment ────────────────────────────────────────────────────

    #[test]
    fn accepts_ordinary_tenant_slugs() {
        for s in [
            "acme",
            "acme-corp",
            "a",
            "tenant42",
            "x9-y8-z7",
            "acme--corp",
        ] {
            assert!(is_valid_tenant_slug(s), "{s} should be a valid slug");
        }
    }

    #[test]
    fn accepts_the_longest_slug_the_gateways_mint() {
        // The hosted service: `{name[..32]}-{8 hex}` for same-name disambiguation.
        let longest = format!("{}-{}", "a".repeat(32), "deadbeef");
        assert_eq!(longest.len(), 41);
        assert!(
            is_valid_tenant_slug(&longest),
            "the cap must not reject slugs the gateways already produce"
        );
    }

    #[test]
    fn rejects_slugs_that_would_corrupt_the_segment_count() {
        // An underscore silently shifts every later segment while the
        // checksum still validates — the worst kind of failure.
        assert!(!is_valid_tenant_slug("acme_corp"));
        assert!(!is_valid_tenant_slug(""));
        assert!(!is_valid_tenant_slug("-acme"));
        assert!(!is_valid_tenant_slug("acme-"));
        assert!(!is_valid_tenant_slug("ACME"), "uppercase is not canonical");
        assert!(!is_valid_tenant_slug(&"a".repeat(MAX_TENANT_SLUG_LEN + 1)));
    }

    #[test]
    fn a_tenant_uuid_is_not_a_tenant_slug() {
        // The exact confusion this validation exists for: a gateway used to
        // send its tenant UUID in the checkout's `tenant` field, so the minted
        // key read `saw_550e8400-…-446655440000_wid_live_…` — 79 characters
        // that leak the tenant's primary key to the customer.
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        assert!(looks_like_uuid(uuid));
        assert!(
            uuid.len() <= MAX_TENANT_SLUG_LEN,
            "a UUID is short enough to fit — so only the shape check can reject it"
        );
        assert!(
            !is_valid_tenant_slug(uuid),
            "a tenant id must never pass as a tenant slug"
        );
    }

    #[test]
    fn looks_like_uuid_is_shape_only() {
        assert!(looks_like_uuid("00000000-0000-0000-0000-000000000000"));
        assert!(!looks_like_uuid("acme"));
        assert!(
            !looks_like_uuid("550e8400-e29b-41d4-a716"),
            "too few groups"
        );
        assert!(
            !looks_like_uuid("550e8400-e29b-41d4-a716-446655440000-extra"),
            "trailing group"
        );
        assert!(
            !looks_like_uuid("550e8400e29b41d4a716446655440000"),
            "unhyphenated form is not what lands in a key"
        );
    }

    #[test]
    fn a_valid_slug_keeps_the_six_segment_format() {
        let cfg = LicenseKeyConfig::default();
        let key = generate_license_key(&cfg, "wid", KeyEnvironment::Live, Some("acme-corp"));
        let parts: Vec<&str> = key.split('_').collect();
        assert_eq!(parts.len(), 6, "key = {key}");
        assert_eq!(parts[1], "acme-corp", "key = {key}");
        assert!(validate_checksum(&key), "key = {key}");
    }

    #[test]
    fn the_chain_placeholder_is_a_legal_tenant_segment() {
        // `default_tenant` split a key into seven fields; `default-tenant` is
        // the readable form that still parses (2026-08-05).
        let placeholder = crate::config::default_tenant_id();
        assert!(is_valid_tenant_slug(&placeholder), "slug = {placeholder}");
        let key = generate_license_key(
            &LicenseKeyConfig::default(),
            "wid",
            KeyEnvironment::Live,
            None,
        );
        assert_eq!(key.split('_').count(), 6, "key = {key}");
        assert_eq!(key.split('_').nth(1).unwrap(), placeholder, "key = {key}");
    }
}
