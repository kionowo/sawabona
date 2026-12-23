//! Can the engine hold one key per caller?
//!
//! Seven services shared one admin key on 2026-08-23 — the engine's own and
//! every gateway's. Separating them is only possible if a key LIST survives the
//! trip through the environment, and it did not: `config`'s environment source
//! had no list separator, so `SAWABONA_API_KEYS__KEYS=a,b` deserialised a
//! string into a `Vec<String>` and failed. `docs/GETTING-STARTED.md` documented
//! the form all the same.

#[test]
fn a_comma_separated_key_list_from_the_environment_is_parsed() {
    // The config file supplies the rest; only the keys come from here.
    std::env::set_current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/..")).ok();
    std::env::set_var("SAWABONA_API_KEYS__KEYS", "alpha,beta");
    std::env::set_var("SAWABONA_API_KEYS__ADMIN_KEYS", "alpha,beta");
    std::env::set_var("ENVIRONMENT", "development");

    let cfg = sawabona_core::config::Config::from_env().expect("config should load");

    assert!(
        cfg.api_keys.keys.contains(&"alpha".to_string()),
        "{:?}",
        cfg.api_keys.keys
    );
    assert!(
        cfg.api_keys.keys.contains(&"beta".to_string()),
        "{:?}",
        cfg.api_keys.keys
    );
    assert!(
        cfg.api_keys.admin_keys.contains(&"beta".to_string()),
        "{:?}",
        cfg.api_keys.admin_keys
    );
}
