//! Every setting the engine reads is written down.
//!
//! `docs/reference/ENV-VARS-REFERENCE.md` named about thirty settings on
//! 2026-10-13 while the engine read more than a hundred: whole sections
//! (retention, outgoing webhooks, app stores, rate limiting) and every
//! variable read straight from the environment — the encryption keys, the
//! payment-provider secrets, the grace periods — were missing. An operator
//! cannot set what nobody told them exists.
//!
//! Read out of the source rather than retyped, so the two cannot drift in the
//! direction that matters: a setting added to the engine and to no document.
//! Two sources are scanned:
//!
//! * every field of every section of `Config` declared in `config.rs`, as
//!   `SAWABONA_<SECTION>__<FIELD>` — or `<section>.<field>` for a setting that
//!   only a file can hold;
//! * every `"SAWABONA_…"` string literal in the engine's non-test source, which
//!   is how a variable read directly from the environment is named.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const DOC: &str = "../docs/reference/ENV-VARS-REFERENCE.md";

fn workspace() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("sawabona-core sits in the workspace")
        .to_path_buf()
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path:?} must be readable: {e}"))
}

/// The body of `pub struct <name> {`, up to its closing brace.
fn struct_body<'a>(src: &'a str, name: &str) -> Option<&'a str> {
    let start = src.find(&format!("pub struct {name} {{"))?;
    let body = &src[start..];
    let end = body.find("\n}")?;
    Some(&body[..end])
}

/// `(section, type)` for each field of `Config`.
fn sections(src: &str) -> Vec<(String, String)> {
    struct_body(src, "Config")
        .expect("`pub struct Config` moved out of config.rs; this test can no longer find it")
        .lines()
        .filter_map(|l| l.trim().strip_prefix("pub "))
        .filter_map(|l| l.split_once(':'))
        .map(|(f, t)| {
            (
                f.trim().to_string(),
                t.trim().trim_end_matches(',').to_string(),
            )
        })
        .collect()
}

/// Each configuration field as (environment form, file form).
fn config_fields() -> BTreeSet<(String, String)> {
    let src = read(&workspace().join("sawabona-core/src/config.rs"));
    let mut out = BTreeSet::new();
    for (section, ty) in sections(&src) {
        // A section whose type lives in another module is not scanned here.
        let Some(body) = struct_body(&src, &ty) else {
            continue;
        };
        for line in body.lines() {
            let Some(rest) = line.strip_prefix("    pub ") else {
                continue;
            };
            let Some((field, _)) = rest.split_once(':') else {
                continue;
            };
            let field = field.trim();
            out.insert((
                format!(
                    "SAWABONA_{}__{}",
                    section.to_uppercase(),
                    field.to_uppercase()
                ),
                format!("{section}.{field}"),
            ));
        }
    }
    assert!(
        out.len() > 40,
        "only {} configuration fields found; the scan is broken, not the page",
        out.len()
    );
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if path.is_dir() {
            if name != "tests" && name != "target" {
                rust_files(&path, out);
            }
        } else if name.ends_with(".rs") && !name.ends_with("_tests.rs") {
            out.push(path);
        }
    }
}

/// Every `"SAWABONA_…"` literal outside test code.
fn literals() -> BTreeSet<String> {
    let mut files = Vec::new();
    for dir in [
        "sawabona-core/src",
        "sawabona-api/src",
        "sawabona-cli/src",
        "sawabona-payments",
    ] {
        rust_files(&workspace().join(dir), &mut files);
    }
    let mut out = BTreeSet::new();
    for file in files {
        let text = read(&file);
        let code = text.split("#[cfg(test)]").next().unwrap_or("");
        for piece in code.split("\"SAWABONA_").skip(1) {
            let name: String = piece
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if piece[name.len()..].starts_with('"') {
                out.insert(format!("SAWABONA_{name}"));
            }
        }
    }
    assert!(
        out.len() > 20,
        "only {} literals found; the scan is broken, not the page",
        out.len()
    );
    out
}

#[test]
fn every_setting_the_engine_reads_is_on_the_reference_page() {
    let page = read(&workspace().join("sawabona-core").join(DOC));
    let mut missing: Vec<String> = config_fields()
        .into_iter()
        .filter(|(env, file)| !page.contains(env.as_str()) && !page.contains(file.as_str()))
        .map(|(env, _)| env)
        .collect();
    missing.extend(
        literals()
            .into_iter()
            .filter(|v| !page.contains(v.as_str())),
    );
    assert!(
        missing.is_empty(),
        "the engine reads these settings and docs/reference/ENV-VARS-REFERENCE.md \
         does not name them — add each with its default and what it does:\n  {}",
        missing.join("\n  ")
    );
}
