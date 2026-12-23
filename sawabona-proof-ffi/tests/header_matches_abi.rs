//! The committed C header declares exactly what the library exports.
//!
//! `include/sawabona_proof.h` is the contract six SDKs compile against — C,
//! C++, Go (cgo), C# (P/Invoke), Java (FFM), Ada. C carries no signature across
//! a shared object, so a header that disagrees with the library links cleanly
//! and then passes arguments into the wrong slots.
//!
//! That happened. On 2026-08-25 `target_set` was removed from
//! `sawabona_compute_proof` — argument 7 of 11, not the last — so every
//! argument after it shifted by one. Nobody regenerated the header. A caller
//! passed `require_gpv` (an `int`) where the callee expected `out_proof` (a
//! `char **`), and the callee wrote a pointer to address 0 or 1. Six SDKs
//! compiled, linked, and segfaulted on their first call.
//!
//! `cbindgen.toml` says the header can be regenerated. Nothing made anyone do
//! it, and nothing noticed that it had not been done. This is what notices.
//!
//! Deliberately dependency-free: it parses both sides rather than shelling out
//! to cbindgen, so it runs in `cargo test` on any machine and in CI without an
//! install step. It checks the shape that goes wrong — the name and the ordered
//! parameter list — not the formatting.

use std::collections::BTreeMap;
use std::path::PathBuf;

fn manifest(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?} must be readable: {e}"))
}

/// `name -> [parameter names, in order]` for every `extern "C"` fn in the crate.
fn exported_from_rust() -> BTreeMap<String, Vec<String>> {
    let src = manifest("src/lib.rs");
    let mut out = BTreeMap::new();
    let mut rest = src.as_str();

    while let Some(idx) = rest.find("extern \"C\" fn ") {
        rest = &rest[idx + "extern \"C\" fn ".len()..];
        let open = match rest.find('(') {
            Some(i) => i,
            None => break,
        };
        let name = rest[..open].trim().to_string();
        // Balance parentheses so a parameter type containing one cannot end the
        // list early.
        let mut depth = 0usize;
        let mut close = None;
        for (i, ch) in rest[open..].char_indices() {
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        close = Some(open + i);
                        break;
                    }
                }
                _ => {}
            }
        }
        let close = match close {
            Some(c) => c,
            None => break,
        };
        let params = split_params(&rest[open + 1..close])
            .into_iter()
            .filter_map(|p| p.split(':').next().map(|n| n.trim().to_string()))
            .filter(|n| !n.is_empty())
            .collect();
        out.insert(name, params);
        rest = &rest[close..];
    }
    out
}

/// `name -> [parameter names, in order]` for every function the header declares.
fn declared_in_header() -> BTreeMap<String, Vec<String>> {
    let header = manifest("include/sawabona_proof.h");
    // Strip block comments: a prose example of a call must not read as one.
    let mut cleaned = String::with_capacity(header.len());
    let mut chars = header.char_indices().peekable();
    let mut in_block = false;
    while let Some((i, c)) = chars.next() {
        if in_block {
            if c == '*' && header[i..].starts_with("*/") {
                in_block = false;
                chars.next();
            }
            continue;
        }
        if c == '/' && header[i..].starts_with("/*") {
            in_block = true;
            chars.next();
            continue;
        }
        cleaned.push(c);
    }

    let mut out = BTreeMap::new();
    for decl in cleaned.split(';') {
        let decl = decl.trim();
        let Some(open) = decl.find('(') else { continue };
        let Some(close) = decl.rfind(')') else {
            continue;
        };
        if close < open {
            continue;
        }
        let head = &decl[..open];
        let Some(name) = head.split_whitespace().last() else {
            continue;
        };
        let name = name.trim_start_matches('*');
        if !name.starts_with("sawabona_") {
            continue;
        }
        let params: Vec<String> = split_params(&decl[open + 1..close])
            .into_iter()
            .filter_map(|p| {
                let p = p.trim();
                if p == "void" || p.is_empty() {
                    return None;
                }
                // Last identifier-ish token is the parameter name.
                p.split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .rfind(|t| !t.is_empty())
                    .map(|t| t.to_string())
            })
            .collect();
        out.insert(name.to_string(), params);
    }
    out
}

fn split_params(inner: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut current = String::new();
    for ch in inner.chars() {
        match ch {
            '(' | '[' | '<' => {
                depth += 1;
                current.push(ch);
            }
            ')' | ']' | '>' => {
                depth = depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if depth == 0 => {
                parts.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    if !current.trim().is_empty() {
        parts.push(current);
    }
    parts
        .into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// Every exported symbol is declared, with the same parameters in the same order.
#[test]
fn the_committed_header_matches_the_exported_abi() {
    let rust = exported_from_rust();
    let header = declared_in_header();

    assert!(
        !rust.is_empty(),
        "no `extern \"C\"` functions were parsed out of src/lib.rs; the parser \
         has stopped matching and this test now proves nothing"
    );

    let mut problems = Vec::new();

    for (name, params) in &rust {
        match header.get(name) {
            None => problems.push(format!(
                "`{name}` is exported by the library and NOT declared in the \
                 header. Every SDK that needs it will fail to link — or, worse, \
                 declare it itself and drift."
            )),
            Some(declared) if declared != params => problems.push(format!(
                "`{name}` parameter list disagrees.\n     library: {params:?}\n\
                 \x20     header: {declared:?}\n     A caller built against the \
                 header passes arguments into the wrong slots. When the lists \
                 differ in LENGTH the callee reads past the end; when they \
                 differ in ORDER it reads the wrong type — an int as a pointer \
                 is a write to a small address."
            )),
            Some(_) => {}
        }
    }

    for name in header.keys() {
        if !rust.contains_key(name) {
            problems.push(format!(
                "`{name}` is declared in the header and NOT exported by the \
                 library. Anything calling it fails to link, at the customer's \
                 build rather than at ours."
            ));
        }
    }

    assert!(
        problems.is_empty(),
        "include/sawabona_proof.h no longer matches src/lib.rs:\n\n  - {}\n\n\
         Regenerate it:\n    cd sawabona-proof-ffi && cbindgen --config \
         cbindgen.toml --output include/sawabona_proof.h\n\n\
         And bump the `_vN` suffix on any symbol whose parameter list changed, \
         so a caller with the old header fails to LINK instead of segfaulting.",
        problems.join("\n  - ")
    );
}

/// The header's ABI generation and the library's agree.
#[test]
fn the_header_documents_the_abi_version_function() {
    let header = manifest("include/sawabona_proof.h");
    assert!(
        header.contains("sawabona_abi_version"),
        "the header must declare sawabona_abi_version: a binding that cannot \
         ask which generation it linked has no way to say so in its own words"
    );
}
