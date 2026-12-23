//! How the engine reads its API keys from the environment, now that a key may
//! be stored as its Argon2id hash.
//!
//! Production held its management keys in plaintext platform variables until
//! 2026-12. Each entry may now be a PHC string (`sawabona key hash`); a
//! plaintext entry is still accepted with a warning that names the variable,
//! and `SAWABONA_API_KEYS__REQUIRE_HASHED=true` refuses it. Every test here
//! also checks the one thing that must never happen: a key in the log.

use sawabona_core::config::Config;
use sawabona_core::security::{ApiKeyManager, KeyMatcher};
use serial_test::serial;
use std::io::Write;
use std::sync::{Arc, Mutex};

const VARS: &[&str] = &[
    "SAWABONA_API_KEYS__KEYS",
    "SAWABONA_API_KEYS__ADMIN_KEYS",
    "SAWABONA_API_KEYS__TEST_KEYS",
    "SAWABONA_API_KEYS__READONLY_KEYS",
    "SAWABONA_API_KEYS__PRODUCT_KEYS",
    "SAWABONA_API_KEYS__SERVICE_KEYS",
    "SAWABONA_API_KEYS__REQUIRE_HASHED",
    "SAWABONA_ADMIN_API_KEY",
];

const ADMIN: &str = "sk_admin_env_test_4b1d0c2e9f8a7b6c5d4e3f2a";
const GATEWAY: &str = "sk_gateway_env_test_0a9b8c7d6e5f4a3b2c1d0e9f";
const PLAIN: &str = "sk_plain_env_test_77aa66bb55cc44dd33ee22ff";

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Load the configuration with `vars` set, capturing everything logged.
fn load(vars: &[(&str, String)]) -> (sawabona_core::Result<Config>, String) {
    std::env::set_current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/..")).ok();
    for v in VARS {
        std::env::remove_var(v);
    }
    std::env::set_var("ENVIRONMENT", "development");
    for (k, v) in vars {
        std::env::set_var(k, v);
    }
    let sink = Captured::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let result = tracing::subscriber::with_default(subscriber, Config::from_env);
    for v in VARS {
        std::env::remove_var(v);
    }
    let log = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    (result, log)
}

fn assert_no_key_in(text: &str) {
    for key in [ADMIN, GATEWAY, PLAIN] {
        assert!(!text.contains(key), "a key appears in: {text}");
    }
}

#[test]
#[serial]
fn hashed_keys_survive_the_comma_separated_environment_lists() {
    let admin_hash = ApiKeyManager::hash_key(ADMIN).unwrap();
    let gateway_hash = ApiKeyManager::hash_key(GATEWAY).unwrap();
    // Two hashes and a plaintext key in one list: the hashes' own commas
    // (m=…,t=…,p=…) must not split them.
    let (cfg, log) = load(&[
        (
            "SAWABONA_API_KEYS__KEYS",
            format!("{admin_hash},{PLAIN},{gateway_hash}"),
        ),
        ("SAWABONA_API_KEYS__ADMIN_KEYS", admin_hash.clone()),
        (
            "SAWABONA_API_KEYS__PRODUCT_KEYS",
            format!("{gateway_hash}:acme-pro+acme-lite"),
        ),
    ]);
    let cfg = cfg.expect("hashed keys load");
    let keys = &cfg.api_keys;
    assert!(keys.keys.contains(&admin_hash), "{:?}", keys.keys);
    assert!(keys.keys.contains(&gateway_hash));
    assert!(keys.keys.contains(&PLAIN.to_string()));
    assert_eq!(
        keys.product_keys,
        vec![format!("{gateway_hash}:acme-pro+acme-lite")]
    );

    let m = KeyMatcher::global();
    assert!(m.any(ADMIN, &keys.keys), "hashed admin key accepted");
    assert!(m.any(GATEWAY, &keys.keys), "hashed gateway key accepted");
    assert!(m.any(PLAIN, &keys.keys), "plaintext key still accepted");
    assert!(!m.any("sk_wrong_key", &keys.keys), "wrong key refused");
    assert!(keys.is_admin(ADMIN));
    assert!(!keys.is_admin(GATEWAY));
    assert_eq!(keys.products_for(GATEWAY), vec!["acme-pro", "acme-lite"]);
    assert!(keys.is_service_key(GATEWAY));

    // One plaintext entry, in KEYS: queued by name, and only KEYS.
    let warnings = cfg.startup_warnings.join("\n");
    assert!(
        warnings.contains("SAWABONA_API_KEYS__KEYS holds 1 plaintext API key"),
        "{warnings}"
    );
    assert!(
        !warnings.contains("SAWABONA_API_KEYS__ADMIN_KEYS holds"),
        "{warnings}"
    );
    assert_no_key_in(&warnings);
    assert_no_key_in(&log);
}

#[test]
#[serial]
fn a_plaintext_key_is_accepted_with_a_warning_that_names_the_variable() {
    let (cfg, log) = load(&[
        ("SAWABONA_API_KEYS__KEYS", PLAIN.to_string()),
        ("SAWABONA_API_KEYS__ADMIN_KEYS", ADMIN.to_string()),
        ("SAWABONA_ADMIN_API_KEY", GATEWAY.to_string()),
    ]);
    let cfg = cfg.expect("plaintext keys are still accepted during the transition");
    assert!(KeyMatcher::global().any(PLAIN, &cfg.api_keys.keys));
    assert!(cfg.api_keys.is_admin(ADMIN));
    assert!(cfg.api_keys.is_admin(GATEWAY));
    let warnings = cfg.startup_warnings.join("\n");
    for var in [
        "SAWABONA_API_KEYS__KEYS",
        "SAWABONA_API_KEYS__ADMIN_KEYS",
        "SAWABONA_ADMIN_API_KEY",
    ] {
        assert!(warnings.contains(var), "no warning names {var}: {warnings}");
    }
    assert_no_key_in(&warnings);
    assert_no_key_in(&log);
}

#[test]
#[serial]
fn strict_mode_refuses_any_plaintext_key_without_quoting_it() {
    let admin_hash = ApiKeyManager::hash_key(ADMIN).unwrap();
    let (cfg, log) = load(&[
        ("SAWABONA_API_KEYS__KEYS", admin_hash.clone()),
        ("SAWABONA_API_KEYS__ADMIN_KEYS", admin_hash),
        ("SAWABONA_API_KEYS__READONLY_KEYS", PLAIN.to_string()),
        ("SAWABONA_API_KEYS__REQUIRE_HASHED", "true".to_string()),
    ]);
    let err = cfg
        .expect_err("strict mode accepted a plaintext key")
        .to_string();
    assert!(err.contains("SAWABONA_API_KEYS__READONLY_KEYS"), "{err}");
    assert_no_key_in(&err);
    assert_no_key_in(&log);

    // The shorthand variable is held to the same rule.
    let admin_hash = ApiKeyManager::hash_key(ADMIN).unwrap();
    let (cfg, _) = load(&[
        ("SAWABONA_API_KEYS__KEYS", admin_hash.clone()),
        ("SAWABONA_API_KEYS__ADMIN_KEYS", admin_hash),
        ("SAWABONA_ADMIN_API_KEY", PLAIN.to_string()),
        ("SAWABONA_API_KEYS__REQUIRE_HASHED", "true".to_string()),
    ]);
    let err = cfg
        .expect_err("strict mode accepted a plaintext SAWABONA_ADMIN_API_KEY")
        .to_string();
    assert!(err.contains("SAWABONA_ADMIN_API_KEY"), "{err}");
    assert_no_key_in(&err);
}

#[test]
#[serial]
fn strict_mode_starts_when_every_key_is_hashed() {
    let admin_hash = ApiKeyManager::hash_key(ADMIN).unwrap();
    let gateway_hash = ApiKeyManager::hash_key(GATEWAY).unwrap();
    let (cfg, log) = load(&[
        (
            "SAWABONA_API_KEYS__KEYS",
            format!("{admin_hash},{gateway_hash}"),
        ),
        ("SAWABONA_API_KEYS__ADMIN_KEYS", admin_hash),
        (
            "SAWABONA_ADMIN_API_KEY",
            ApiKeyManager::hash_key(PLAIN).unwrap(),
        ),
        ("SAWABONA_API_KEYS__REQUIRE_HASHED", "true".to_string()),
    ]);
    let cfg = cfg.expect("all hashed: strict mode starts");
    assert!(cfg.api_keys.require_hashed);
    assert!(cfg.api_keys.is_admin(ADMIN));
    assert!(
        cfg.api_keys.is_admin(PLAIN),
        "the hashed shorthand is an admin key"
    );
    assert!(!cfg.api_keys.is_admin(GATEWAY));
    assert!(!log.contains("plaintext"), "{log}");
    assert_no_key_in(&log);
}

#[test]
#[serial]
fn a_value_that_looks_like_a_hash_but_is_not_one_stops_the_start() {
    // What a compose file does to `$argon2id$…` when it expands `$argon2id`.
    let hash = ApiKeyManager::hash_key(ADMIN).unwrap();
    let mangled = hash.replacen("$argon2id", "", 1);
    let (cfg, log) = load(&[
        ("SAWABONA_API_KEYS__KEYS", mangled.clone()),
        ("SAWABONA_API_KEYS__ADMIN_KEYS", mangled.clone()),
    ]);
    let err = cfg.expect_err("a broken hash was accepted").to_string();
    assert!(err.contains("not a complete"), "{err}");
    assert!(err.contains("SAWABONA_API_KEYS__KEYS"), "{err}");
    assert!(!err.contains(&mangled));
    assert_no_key_in(&log);
}
