//! Common test utilities for sawabona-api tests

// Each integration-test binary compiles this module in full but uses only the
// part it needs, so the rest is unused by construction — not a smell.
#![allow(dead_code)]

pub mod fixtures;
pub mod helpers;

/// The database these tests may write to, and the refusal that keeps them off
/// the one you work in.
///
/// Every test here resolves its connection string the same way:
///
/// ```ignore
/// let mut config = Config::from_env().unwrap_or_else(|_| Config::default());
/// if let Ok(url) = std::env::var("DATABASE_URL") { config.database.url = url; }
/// ```
///
/// Both branches used to land on the development database. `config/development.toml`
/// names `sawabona`, and `Config::default()` named it too — so a local `cargo test`
/// seeded rows into real data, and the sibling core tests, which TRUNCATE, emptied
/// it outright. CI never showed this: it sets `DATABASE_URL` to `sawabona_test`.
///
/// The name is the only signal available. A connection string cannot say whether
/// the data behind it matters, so the convention carries it: a database these
/// tests may use has "test" in its name.
pub fn assert_disposable(url: &str) {
    let name = url
        .rsplit('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    assert!(
        name.contains("test"),
        "refusing to run against database {name:?}: these tests write and delete \
         rows, so they only run against a database whose name says it is \
         disposable. Create one (`createdb sawabona_test`) and point \
         SAWABONA_DATABASE__URL or DATABASE_URL at it."
    );
}
