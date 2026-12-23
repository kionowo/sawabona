//! What the image build needs from the repository, checked without Docker.
//!
//! A `COPY` naming a file that is not in a fresh clone fails the build in CI
//! with `file not found`, minutes in, and nothing in the repository says which
//! file it was waiting for. Two ways that happens:
//!
//! * the path is gitignored, so it exists on the machine that wrote the line
//!   and in no clone. `Cargo.lock` was listed in `.gitignore` for exactly this
//!   reason — the line had no effect, because git ignores nothing already
//!   tracked, but a `git rm --cached` done in good faith would have removed the
//!   lockfile the image needs and left the ignore line justifying it;
//! * a workspace member is added and its manifest is not copied into the
//!   dependency-caching layer. That layer's `cargo build` ends in
//!   `2>/dev/null || true`, so it does not fail — it just stops caching
//!   anything, and every build recompiles every dependency from scratch. The
//!   only symptom is a slow build, which nobody attributes to a missing COPY.
//!
//! Reading the Dockerfile is not the same as building the image, and does not
//! pretend to be. It is the part that can run in a unit test.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn dockerfile() -> String {
    let path = repo_root().join("Dockerfile");
    std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("the Dockerfile must be readable ({path:?}): {e}"))
}

/// Every source path a builder-stage `COPY` reads from the build context.
///
/// `COPY --from=…` is skipped: it reads from an earlier stage, not from the
/// repository, so there is no file to look for.
fn copied_paths(text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("COPY ") else {
            continue;
        };
        if rest.trim_start().starts_with("--from=") {
            continue;
        }
        let mut fields: Vec<&str> = rest.split_whitespace().collect();
        // The last field is the destination inside the image.
        fields.pop();
        for field in fields {
            if field.starts_with("--") || field == "." {
                continue;
            }
            paths.push(field.to_string());
        }
    }
    paths
}

/// Whether git has this path in the index — i.e. whether a fresh clone has it.
fn is_tracked(root: &Path, path: &str) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "--error-unmatch", "--", path])
        .output()
        .map(|out| out.status.success())
        .unwrap_or(false)
}

/// Whether an ignore rule matches this path, tracked or not.
///
/// `git check-ignore` without `--no-index` answers "not ignored" for any tracked
/// file, whatever the rules say — which is how `*.lock` matched `Cargo.lock`
/// unnoticed. A deploy tool that builds its upload from the ignore rules alone
/// leaves a tracked file a rule matches out of the image's build context, and
/// the build fails with `"/Cargo.lock": not found`.
fn an_ignore_rule_matches(root: &Path, path: &str) -> bool {
    Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["check-ignore", "--no-index", "-q", "--", path])
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Every path the build copies exists here AND in a fresh clone AND in an
/// upload that applies the ignore rules.
#[test]
fn every_copied_path_is_present_and_tracked() {
    let root = repo_root();
    let text = dockerfile();
    let paths = copied_paths(&text);
    assert!(
        !paths.is_empty(),
        "no COPY sources were parsed out of the Dockerfile; the parser has \
         stopped matching and this test now proves nothing"
    );

    for path in &paths {
        assert!(
            root.join(path).exists(),
            "the Dockerfile copies '{path}', which is not in the repository — \
             the image build fails on it with `file not found`"
        );
        assert!(
            is_tracked(&root, path),
            "the Dockerfile copies '{path}', which exists here but is NOT \
             tracked by git. It is absent from every fresh clone, so the build \
             works on this machine and nowhere else"
        );
        assert!(
            !an_ignore_rule_matches(&root, path),
            "the Dockerfile copies '{path}', and an ignore rule matches it. Git \
             still tracks it, but an upload built from the ignore rules leaves it out, so \
             the image build fails with `not found`. Add a `!{path}` exception \
             after the rule (`git check-ignore -v --no-index {path}` names it)"
        );
    }
}

/// `Cargo.lock` in particular: committed, and never ignored again.
///
/// A workspace of binaries needs it. Without one, the image resolves fresh
/// dependency versions at build time, so the published binary is not the binary
/// that was tested.
#[test]
fn the_lockfile_is_committed_and_not_ignored() {
    let root = repo_root();
    assert!(
        root.join("Cargo.lock").exists(),
        "Cargo.lock must exist: the Dockerfile copies it, and it is what makes \
         two builds of one commit produce the same binary"
    );
    assert!(
        is_tracked(&root, "Cargo.lock"),
        "Cargo.lock must be committed, not merely present"
    );

    let ignored = Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["check-ignore", "--no-index", "--", "Cargo.lock"])
        .output()
        .expect("git check-ignore");
    assert!(
        !ignored.status.success(),
        "an ignore rule matches Cargo.lock. It has no effect while the file is \
         tracked, which is what makes it dangerous: it tells the next reader \
         the lockfile is not meant to be committed, and a `git rm --cached` \
         acting on that breaks the image with no warning"
    );
}

/// Every workspace member's manifest reaches the dependency-caching layer.
///
/// Members are copied one line at a time, so adding one and forgetting the line
/// is the normal mistake. The layer's `cargo build` swallows its own failure, so
/// the mistake never surfaces as an error — only as a build that stopped caching.
#[test]
fn the_dependency_cache_layer_sees_every_workspace_member() {
    let root = repo_root();
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).expect("Cargo.toml");

    // The `members = [...]` list, read as the paths it holds.
    let members: BTreeSet<String> = manifest
        .split_once("members = [")
        .map(|(_, rest)| rest.split_once(']').map(|(list, _)| list).unwrap_or(""))
        .unwrap_or("")
        .split('"')
        .skip(1)
        .step_by(2)
        .map(|m| format!("{m}/Cargo.toml"))
        .collect();
    assert!(
        !members.is_empty(),
        "no workspace members were parsed; this test now proves nothing"
    );

    let copied: BTreeSet<String> = copied_paths(&dockerfile()).into_iter().collect();
    let missing: Vec<&String> = members.difference(&copied).collect();

    assert!(
        missing.is_empty(),
        "these workspace manifests are never copied before the caching \
         `cargo build`, so that build cannot resolve the workspace and — \
         because it ends in `|| true` — fails silently. Every image build then \
         recompiles every dependency from scratch:\n  {missing:?}\n\
         Add a `COPY <member>/Cargo.toml <member>/Cargo.toml` line for each, or \
         replace the hand-listed manifests with a single copy of the workspace."
    );
}

/// The builder image names the same compiler as `rust-toolchain.toml`.
///
/// rustup reads `rust-toolchain.toml` inside the image, so the channel in that
/// file is what compiles, whatever the base image happens to carry. An image
/// on another channel does not change the compiler — it only makes the first
/// cargo command download one. A `nightly` base therefore bought nothing and
/// cost a production build that depended on a compiler changing every night.
///
/// A floating tag is refused outright: it turns somebody else's release
/// schedule into a red build on code nobody touched.
#[test]
fn the_builder_image_is_the_pinned_toolchain() {
    let text = dockerfile();
    let from = text
        .lines()
        .map(str::trim)
        .find(|l| l.starts_with("FROM") && l.to_lowercase().contains("as builder"))
        .expect("the Dockerfile must have a builder stage");
    let image = from
        .split_whitespace()
        .nth(1)
        .expect("a FROM line names an image");

    for floating in ["latest", "nightly", ":stable"] {
        assert!(
            !image.contains(floating),
            "the builder image is `{image}`, which floats on `{floating}`: the \
             compiler then changes with no commit of ours. Name a version."
        );
    }

    let path = repo_root().join("rust-toolchain.toml");
    let declared = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("rust-toolchain.toml must be readable ({path:?}): {e}"));
    let channel = declared
        .lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix("channel"))
        .and_then(|rest| rest.split('"').nth(1))
        .expect("rust-toolchain.toml must declare a channel");

    assert!(
        image.contains(&format!(":{channel}")),
        "the builder image is `{image}` and rust-toolchain.toml pins `{channel}`. \
         rustup reads that file inside the image, so the pin is what compiles and \
         the image merely downloads it again — name the same version in both."
    );
}
