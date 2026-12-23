//! Settings that may come from a file.
//!
//! **Why.** A secret passed as an environment variable is readable by anyone
//! who can run `docker inspect` or `kubectl describe pod`, is inherited by
//! every child process, and lands in crash reports and support bundles that
//! dump the environment. Docker and Kubernetes secrets are mounted as files
//! instead; the engine has to be able to read them there.
//!
//! **The rule, one for every setting.** Any `SAWABONA_<NAME>` may instead be
//! given as `SAWABONA_<NAME>_FILE`, the path
//! of a file holding the value. The file's content is the value, with one
//! trailing newline removed (what `echo` and most editors add).
//!
//! **No ambiguity.** Setting both `SAWABONA_<NAME>` and `SAWABONA_<NAME>_FILE`
//! refuses to start, as does a `_FILE` that cannot be read: a deployment that
//! believes its secret comes from a file must not quietly run on a stale
//! variable, nor start with an empty one.
//!
//! The files are read once, by [`init`], when the configuration is loaded.

use std::collections::HashMap;
use std::sync::OnceLock;

/// The suffix that turns a setting into the path of the file holding it.
pub const FILE_SUFFIX: &str = "_FILE";

static FROM_FILES: OnceLock<Result<HashMap<String, String>, String>> = OnceLock::new();

/// Whether `name` is a setting this rule applies to.
fn is_setting(name: &str) -> bool {
    name.starts_with("SAWABONA_")
}

/// Read every `<SETTING>_FILE` once. Fails on a file that cannot be read, or
/// on a setting given both directly and by file.
fn load(env: &HashMap<String, String>) -> Result<HashMap<String, String>, String> {
    if env.contains_key("ENCRYPTION_KEY") || env.contains_key("ENCRYPTION_KEY_FILE") {
        return Err(
            "ENCRYPTION_KEY is no longer supported; set SAWABONA_ENCRYPTION_KEY instead."
                .to_string(),
        );
    }
    let mut values = HashMap::new();
    for (key, path) in env {
        let Some(name) = key.strip_suffix(FILE_SUFFIX) else {
            continue;
        };
        if !is_setting(name) {
            continue;
        }
        if env.contains_key(name) {
            return Err(format!(
                "{name} and {key} are both set. Set one: {key} names the file \
                 that holds {name}, and two sources for one secret is a \
                 deployment that does not know which it runs on."
            ));
        }
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("{key} names {path:?}, which cannot be read: {e}"))?;
        let value = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(&raw)
            .to_string();
        values.insert(name.to_string(), value);
    }
    Ok(values)
}

/// Read the `_FILE` settings. Called when the configuration is loaded; an
/// error stops the start. Later calls return the first result.
pub fn init() -> Result<(), String> {
    FROM_FILES
        .get_or_init(|| load(&std::env::vars().collect()))
        .as_ref()
        .map(|_| ())
        .map_err(Clone::clone)
}

/// `std::env::var`, for a setting that may also come from a file.
///
/// The file wins only because the variable cannot also be set (see [`init`]).
pub fn var(name: &str) -> Result<String, std::env::VarError> {
    if let Some(Ok(values)) = FROM_FILES.get() {
        if let Some(value) = values.get(name) {
            return Ok(value.clone());
        }
    }
    std::env::var(name)
}

/// The process environment as the configuration loader should see it: every
/// variable, with each `<SETTING>_FILE` replaced by `<SETTING>` and its value.
pub fn environment() -> Result<HashMap<String, String>, String> {
    init()?;
    let mut env: HashMap<String, String> = std::env::vars()
        .filter(|(k, _)| {
            !(k.ends_with(FILE_SUFFIX) && is_setting(&k[..k.len() - FILE_SUFFIX.len()]))
        })
        .collect();
    if let Some(Ok(values)) = FROM_FILES.get() {
        env.extend(values.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    Ok(env)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    /// A file holding `content`, removed when the guard drops.
    struct SecretFile(std::path::PathBuf);
    impl SecretFile {
        fn new(content: &str) -> Self {
            let path =
                std::env::temp_dir().join(format!("sawabona-secret-{}", uuid::Uuid::new_v4()));
            std::fs::write(&path, content).unwrap();
            Self(path)
        }
        fn path(&self) -> &str {
            self.0.to_str().unwrap()
        }
    }
    impl Drop for SecretFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn a_file_gives_its_content_without_the_trailing_newline() {
        let f = SecretFile::new("s3cr3t\n");
        let got = load(&env(&[("SAWABONA_JWT__SECRET_FILE", f.path())])).unwrap();
        assert_eq!(got["SAWABONA_JWT__SECRET"], "s3cr3t");
        // Only one newline goes: a value that ends in one keeps the rest.
        let f = SecretFile::new("a\n\n");
        let got = load(&env(&[("SAWABONA_X_FILE", f.path())])).unwrap();
        assert_eq!(got["SAWABONA_X"], "a\n");
    }

    #[test]
    fn both_the_variable_and_its_file_refuse_to_start() {
        let f = SecretFile::new("from-file");
        let err = load(&env(&[
            ("SAWABONA_ENCRYPTION_KEY", "from-env"),
            ("SAWABONA_ENCRYPTION_KEY_FILE", f.path()),
        ]))
        .unwrap_err();
        assert!(err.contains("both set"), "{err}");
    }

    #[test]
    fn an_unreadable_file_refuses_to_start() {
        let err = load(&env(&[(
            "SAWABONA_ADMIN_API_KEY_FILE",
            "/nonexistent/secret",
        )]))
        .unwrap_err();
        assert!(err.contains("cannot be read"), "{err}");
    }

    #[test]
    fn the_legacy_encryption_key_name_refuses_start_and_names_the_replacement() {
        for legacy in ["ENCRYPTION_KEY", "ENCRYPTION_KEY_FILE"] {
            let err = load(&env(&[(legacy, "legacy-value")])).unwrap_err();
            assert!(err.contains("SAWABONA_ENCRYPTION_KEY"), "{err}");
        }
    }

    #[test]
    fn a_variable_that_is_not_a_setting_is_left_alone() {
        // `HOME_FILE` or a tool's own `*_FILE` is not ours to read.
        let got = load(&env(&[("HOME_FILE", "/nonexistent")])).unwrap();
        assert!(got.is_empty());
    }
}
