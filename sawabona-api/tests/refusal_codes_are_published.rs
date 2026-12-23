//! Every refusal code the engine raises is written down.
//!
//! `reason` is a machine code a client branches on, so it is part of the
//! interface — and an interface nobody wrote down is one that changes without
//! anybody noticing. This is the refusal doctrine's rule 6: the
//! published list is a test, and the build fails when a code is raised and not
//! published.
//!
//! It was not enforced here. The five licence codes existed in `error.rs` and
//! appeared in no document, which is how nine SDKs shipped without surfacing
//! them at all: nothing said they were part of the contract.
//!
//! Read out of the source rather than retyped, so the two cannot drift in the
//! direction that matters — a code added to `LicenseRefusal::code` and to no
//! document.

use std::collections::BTreeSet;
use std::path::PathBuf;

const DOC: &str = "../docs/reference/REFUSAL-CODES.md";

fn read(rel: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?} must be readable: {e}"))
}

/// The codes `LicenseRefusal::code` can return.
fn codes_in_the_source() -> BTreeSet<String> {
    let src = read("src/error.rs");
    let start = src
        .find("pub fn code(self) -> &'static str {")
        .expect("LicenseRefusal::code moved; this test can no longer find the vocabulary");
    let body = &src[start..];
    let end = body.find("\n    }").expect("unterminated code()");
    body[..end]
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

/// The refusal the edge middleware raises is not a licence refusal and lives
/// in its own file, as `pub const REASON: &str = "…";`.
fn code_of_the_door() -> String {
    let src = read("src/middleware/edge.rs");
    let start = src
        .find("pub const REASON: &str = \"")
        .expect("edge::REASON moved; this test can no longer find the door's code");
    let rest = &src[start + "pub const REASON: &str = \"".len()..];
    rest[..rest.find('"').expect("unterminated REASON")].to_string()
}

/// The usage-right vocabulary: the `refusal_reason` arms and the named
/// constants beside them.
///
/// It answers a DIFFERENT question from a licence refusal — "may this account
/// use this product?" rather than "is this key valid here?" — and none of its
/// codes were published at all, so a gateway branching on them was branching on
/// something nobody had written down.
fn usage_right_codes() -> BTreeSet<String> {
    let src = read("../sawabona-core/src/models/usage_right.rs");
    let mut found = BTreeSet::new();

    let start = src
        .find("pub fn refusal_reason(&self) -> Option<&'static str> {")
        .expect("UsageRight::refusal_reason moved; this test no longer finds the vocabulary");
    let body = &src[start..];
    let end = body.find("\n    }").expect("unterminated refusal_reason()");
    found.extend(
        body[..end]
            .split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_string),
    );

    // The constants: `pub const NAME: &str = "code";`
    for line in src.lines() {
        let line = line.trim();
        if line.starts_with("pub const ") && line.contains(": &str = \"") {
            if let Some(rest) = line.split(": &str = \"").nth(1) {
                if let Some(code) = rest.split('"').next() {
                    found.insert(code.to_string());
                }
            }
        }
    }
    found
}

/// The catalogue-mutation vocabulary: why a row may not be removed.
///
/// It answers a THIRD question — not "is this key valid here?", not "may this
/// account use this product?", but "may this row go?" — and lives in its own
/// module as `pub const NAME: &str = "code";`, the same shape as the door's.
fn catalogue_refusal_codes() -> BTreeSet<String> {
    let src = read("../sawabona-core/src/catalog/refusals.rs");
    let mut found = BTreeSet::new();
    for line in src.lines() {
        let line = line.trim();
        if line.starts_with("pub const ") && line.contains(": &str = \"") {
            if let Some(rest) = line.split(": &str = \"").nth(1) {
                if let Some(code) = rest.split('"').next() {
                    found.insert(code.to_string());
                }
            }
        }
    }
    found
}

#[test]
fn every_catalogue_refusal_code_is_published() {
    let raised = catalogue_refusal_codes();
    assert!(
        raised.len() >= 5,
        "only {} catalogue refusal codes were parsed; the parser has stopped \
         matching and this test now proves nothing: {raised:?}",
        raised.len()
    );

    let doc = read(DOC);
    let missing: Vec<&String> = raised
        .iter()
        .filter(|c| !doc.contains(c.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "these catalogue refusal codes are answered and not in \
         docs/reference/REFUSAL-CODES.md:\n  {}",
        missing
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

#[test]
fn every_usage_right_code_is_published() {
    let raised = usage_right_codes();
    assert!(
        raised.len() >= 7,
        "only {} usage-right codes were parsed; the parser has stopped matching \
         and this test now proves nothing: {raised:?}",
        raised.len()
    );

    let doc = read(DOC);
    let missing: Vec<&String> = raised
        .iter()
        .filter(|c| !doc.contains(c.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "these usage-right codes are answered and not in \
         docs/reference/REFUSAL-CODES.md:\n  {}",
        missing
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

#[test]
fn the_document_invents_no_usage_right_code() {
    let raised = usage_right_codes();
    let doc = read(DOC);

    let mut published = BTreeSet::new();
    for token in doc.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        if token.starts_with("right_") || token == "no_right_held" || token == "product_deactivated"
        {
            published.insert(token.to_string());
        }
    }

    let phantom: Vec<&String> = published.difference(&raised).collect();
    assert!(
        phantom.is_empty(),
        "these usage-right codes are published and nothing answers them:\n  {}",
        phantom
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

#[test]
fn every_raised_code_is_published() {
    let mut raised = codes_in_the_source();
    raised.insert(code_of_the_door());
    assert!(
        raised.len() >= 5,
        "only {} codes were parsed out of LicenseRefusal::code; the parser has \
         stopped matching and this test now proves nothing",
        raised.len()
    );

    let doc = read(DOC);
    let missing: Vec<&String> = raised
        .iter()
        .filter(|c| !doc.contains(c.as_str()))
        .collect();

    assert!(
        missing.is_empty(),
        "these refusal codes are raised and not in docs/reference/REFUSAL-CODES.md:\n  {}\n\n\
         A client branches on the code, so it is interface. Publishing it by \
         remembering to is how nine SDKs shipped without surfacing any of them.",
        missing
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

/// And the document invents none.
///
/// A code in the list that the engine cannot raise is one a client will write a
/// branch for and never reach.
#[test]
fn the_document_publishes_no_code_the_engine_cannot_raise() {
    let raised = codes_in_the_source();
    let doc = read(DOC);

    // Every `license_*` token the document presents as a code.
    let mut published = BTreeSet::new();
    for token in doc.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
        if token.starts_with("license_") {
            published.insert(token.to_string());
        }
    }

    let phantom: Vec<&String> = published.difference(&raised).collect();
    assert!(
        phantom.is_empty(),
        "these codes are published and the engine raises none of them:\n  {}\n\
         Each is a branch a client writes and never reaches.",
        phantom
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}
