//! `sawabona key hash`, run as the binary an operator runs.
//!
//! The command exists so a key can be turned into its stored form without the
//! key landing anywhere else: not on standard output, not on standard error,
//! not in a log. These run the real binary with the key piped in.

use std::io::Write;
use std::process::{Command, Stdio};

const KEY: &str = "sk_live_cli_pipe_test_9f8e7d6c5b4a39281706";

fn run(input: &[u8]) -> (bool, String, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sawabona"))
        .args(["key", "hash"])
        // Whatever the developer's shell holds, the command must not need it:
        // no config is loaded and no database is reached.
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("RUST_LOG", "trace")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the sawabona binary runs");
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn prints_a_verifying_hash_and_never_the_key() {
    let (ok, stdout, stderr) = run(format!("{KEY}\n").as_bytes());
    assert!(ok, "key hash failed: {stderr}");
    let hash = stdout.trim_end();
    assert_eq!(stdout.lines().count(), 1, "one line, the hash");
    assert!(hash.starts_with("$argon2id$v=19$"), "not a PHC string");
    assert!(!stdout.contains(KEY), "the key was echoed on stdout");
    assert!(!stderr.contains(KEY), "the key was echoed on stderr");
    assert!(sawabona_core::security::ApiKeyManager::verify_key(KEY, hash).unwrap());
    // What the engine does with it: the hash, configured, admits the key.
    assert!(sawabona_core::security::KeyMatcher::new().matches(KEY, hash));
}

#[test]
fn refuses_empty_input_without_printing_anything_on_stdout() {
    let (ok, stdout, stderr) = run(b"");
    assert!(!ok);
    assert!(stdout.is_empty());
    assert!(stderr.contains("no key"), "{stderr}");
}

#[test]
fn refuses_two_keys_without_quoting_either() {
    let (ok, stdout, stderr) = run(format!("{KEY}\nsecond-{KEY}\n").as_bytes());
    assert!(!ok);
    assert!(stdout.is_empty());
    assert!(!stderr.contains(KEY));
}
