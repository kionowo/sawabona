//! One setting, `SAWABONA_REDIS__URL`, decides whether the copies of the
//! engine share their state.
//!
//! It replaced `challenge.storage` on 2026-11-07. A deployment still naming
//! the old setting is refused rather than ignored: ignoring it would put
//! several copies back on per-copy memory, where a challenge issued by one is
//! unknown to the next.
//!
//! One test, run in order, because it sets process-wide variables and the
//! `_FILE` settings are read once per process.

#[test]
fn the_redis_setting_is_read_from_a_file_and_the_old_one_is_refused() {
    std::env::set_current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/..")).ok();
    std::env::set_var("ENVIRONMENT", "development");
    std::env::set_var(
        "SAWABONA_DATABASE__URL",
        "postgresql://u:p@localhost:5432/never-opened",
    );
    // The new name, as a file: how a deployment passes a URL with a password.
    let path = std::env::temp_dir().join(format!("sawabona-redis-url-{}", std::process::id()));
    std::fs::write(&path, "redis://:s3cret@redis:6379\n").unwrap();
    std::env::set_var("SAWABONA_REDIS__URL_FILE", &path);

    // The old name beside it: refused, naming the new one.
    std::env::set_var("SAWABONA_CHALLENGE__STORAGE__BACKEND", "redis");
    std::env::set_var("SAWABONA_CHALLENGE__STORAGE__URL", "redis://old:6379");
    let err = sawabona_core::config::Config::from_env()
        .expect_err("the old challenge.storage setting must refuse to start")
        .to_string();
    assert!(err.contains("SAWABONA_REDIS__URL"), "{err}");
    std::env::remove_var("SAWABONA_CHALLENGE__STORAGE__BACKEND");
    std::env::remove_var("SAWABONA_CHALLENGE__STORAGE__URL");

    // Without it, the file is the setting, trailing newline removed.
    let cfg = sawabona_core::config::Config::from_env().expect("config should load");
    let _ = std::fs::remove_file(&path);
    let redis = cfg.redis.expect("SAWABONA_REDIS__URL_FILE sets redis");
    assert_eq!(redis.url, "redis://:s3cret@redis:6379");
    assert_eq!(redis.key_prefix, "sawabona");
}
