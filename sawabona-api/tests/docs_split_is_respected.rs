//! `docs/` is what ships. What is only ours is not in this repository at all,
//! and nothing published points at it.
//!
//! The repository is public from 23 December 2026. A folder of internal notes
//! inside it — even one the docs site never builds — travels with every clone,
//! so those notes live outside this repository instead, and the old
//! `docs-internal/` folder must not come back.
//!
//! The crossing that matters is one direction only. A published page that links
//! to an internal note sends a reader to our decision log, our hosting service
//! names and our benchmark numbers on our hardware — and turns an internal note
//! into something we can no longer rewrite freely. The other direction is fine:
//! an internal document may and should cite the published contract.
//!
//! A licensing engine makes the line unusual, which is why it is worth
//! enforcing rather than remembering. The party subject to the restriction runs
//! part of the engine — the BUSL's Additional Use Grant lets a customer operate
//! it on infrastructure they own — so deployment, hardening, secrets and the
//! threat model are THEIRS. What stays internal is only what is ours alone.
//!
//! Link resolution is NOT checked here. `mkdocs build --strict` does it better:
//! it fails on a link that lands nowhere, on a link to a file outside the site,
//! and on a document under `docs/` that no nav entry publishes. What is left
//! here is what mkdocs cannot see — the README, which is not a site page, and
//! whether the rule is written down at all.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn markdown_under(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(current) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().and_then(|e| e.to_str()) == Some("md") {
                out.push(path);
            }
        }
    }
    out
}

/// Every `](target)` in a markdown file, links to the web excluded.
fn local_links(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b']' && bytes[i + 1] == b'(' {
            if let Some(end) = text[i + 2..].find(')') {
                let target = &text[i + 2..i + 2 + end];
                let target = target.split('#').next().unwrap_or("").trim();
                if !target.is_empty()
                    && !target.starts_with("http")
                    && !target.starts_with("mailto:")
                {
                    out.push(target.to_string());
                }
                i += 2 + end;
                continue;
            }
        }
        i += 1;
    }
    out
}

#[test]
fn no_published_document_links_into_the_internal_folder() {
    let root = repo_root();
    let published = markdown_under(&root.join("docs"));
    assert!(
        !published.is_empty(),
        "no markdown was found under docs/; this test now proves nothing"
    );

    let mut offenders = Vec::new();
    for path in &published {
        for target in local_links(&std::fs::read_to_string(path).unwrap_or_default()) {
            let resolved = path.parent().unwrap().join(&target);
            // Lexical: the path need not exist for the crossing to be wrong.
            if resolved
                .components()
                .any(|c| c.as_os_str() == "docs-internal")
            {
                offenders.push(format!("{}: {target}", path.display()));
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "these published documents link into docs-internal/:\n  {}\n\n\
         Either the target belongs in docs/, or the sentence should state the \
         fact plainly instead of pointing at us. A reader sent to our decision \
         log gets work in progress, machines and dates that are ours — and we \
         lose the freedom to rewrite them.",
        offenders.join("\n  ")
    );
}

/// The README is published too, and the same rule applies.
///
/// `CONTRIBUTING.md` is the exception, by definition: it addresses people
/// working on the engine, who are the readers internal notes are written for.
#[test]
fn the_readme_does_not_send_readers_to_the_internal_folder() {
    let root = repo_root();
    let readme = std::fs::read_to_string(root.join("README.md")).expect("README.md");
    let offenders: Vec<String> = local_links(&readme)
        .into_iter()
        .filter(|t| t.contains("docs-internal"))
        .collect();
    assert!(
        offenders.is_empty(),
        "README.md links into docs-internal/: {offenders:?}. Point contributors \
         at CONTRIBUTING.md, which is where that audience is addressed."
    );
}

/// And the folder is gone: the repository is public, so it may not hold one.
#[test]
fn the_repository_carries_no_internal_folder() {
    let root = repo_root();
    assert!(
        !root.join("docs-internal").exists(),
        "docs-internal/ is back in a public repository. Everything in it travels \
         with every clone, whatever mkdocs publishes: internal notes belong outside \
         this repository."
    );
}
