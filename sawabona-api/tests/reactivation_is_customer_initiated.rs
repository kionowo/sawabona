//! **Nothing of ours reactivates a suspended subscription on its own.**
//!
//! The rule: nothing is charged or reactivated without the customer's explicit
//! confirmation. In code, that is one fact — the provider's
//! `reactivate_suspended_subscription` is called from the customer's
//! `POST /api/v1/subscription/reactivate` and from nowhere else: not a job,
//! not a sweep, not a retry, not a webhook handler. These read the source to
//! hold that line, because a second caller would compile, pass every other
//! test, and charge somebody who never asked.
//!
//! Also held here: the licence's `suspended` status is written by the billing
//! path alone, which is what lets a payment lift it without a recorded reason
//! (see `lift_billing_suspension`).
//!
//! No database needed.

use std::path::{Path, PathBuf};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

/// Every `.rs` file under `dir`, recursively.
fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read_dir").flatten() {
        let p = entry.path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
}

/// The production source of every crate in the workspace: each `src/` tree,
/// each file cut at its first `#[cfg(test)]` — unit tests sit at the bottom of
/// their file here, and a test calling the method on a mock is not a caller.
fn production_sources() -> Vec<(String, String)> {
    let root = workspace();
    let mut dirs: Vec<PathBuf> = ["sawabona-api", "sawabona-core", "sawabona-cli"]
        .iter()
        .map(|c| root.join(c).join("src"))
        .collect();
    for entry in std::fs::read_dir(root.join("sawabona-payments"))
        .expect("payments")
        .flatten()
    {
        let src = entry.path().join("src");
        if src.is_dir() {
            dirs.push(src);
        }
    }
    let mut files = Vec::new();
    for d in dirs.iter().filter(|d| d.is_dir()) {
        sources(d, &mut files);
    }
    assert!(files.len() > 50, "the source tree was not found: {dirs:?}");
    files
        .into_iter()
        .map(|f| {
            let text = std::fs::read_to_string(&f).expect("read");
            let production = match text.find("#[cfg(test)]") {
                Some(at) => text[..at].to_string(),
                None => text,
            };
            let rel = f
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            (rel, production)
        })
        .collect()
}

#[test]
fn only_the_customers_route_calls_the_reactivation() {
    let mut callers = Vec::new();
    for (file, text) in production_sources() {
        for (n, line) in text.lines().enumerate() {
            // A call, not a declaration or a comment:
            // `.reactivate_suspended_subscription(`.
            if !line.trim_start().starts_with("//")
                && line.contains(".reactivate_suspended_subscription(")
            {
                callers.push((file.clone(), n + 1));
            }
        }
    }
    assert_eq!(
        callers.len(),
        1,
        "reactivate_suspended_subscription must have exactly one caller — the customer's \
         route. Found: {callers:?}"
    );
    let (file, line) = &callers[0];
    assert_eq!(file, "sawabona-api/src/handlers/checkout.rs", "{callers:?}");

    // And that caller is the handler of POST /api/v1/subscription/reactivate.
    let text = std::fs::read_to_string(workspace().join(file)).unwrap();
    let enclosing = text
        .lines()
        .take(*line)
        .filter(|l| l.starts_with("pub async fn ") || l.starts_with("async fn "))
        .last()
        .expect("an enclosing function");
    assert!(
        enclosing.starts_with("pub async fn reactivate_subscription("),
        "the only caller must be the customer's route, found it in: {enclosing}"
    );
}

#[test]
fn the_reactivation_route_is_the_customers_and_nothing_schedules_it() {
    let sources = production_sources();
    // Routed once, as a POST a request makes.
    let routes = &sources
        .iter()
        .find(|(f, _)| f == "sawabona-api/src/routes.rs")
        .expect("routes.rs")
        .1;
    assert_eq!(
        routes.matches("handlers::reactivate_subscription)").count(),
        1,
        "routed exactly once"
    );
    // Nothing else names the handler: no job, sweep or worker calls it.
    let named: Vec<&String> = sources
        .iter()
        .filter(|(f, t)| {
            f != "sawabona-api/src/routes.rs"
                && f != "sawabona-api/src/handlers/checkout.rs"
                && t.contains("reactivate_subscription(")
        })
        .map(|(f, _)| f)
        .collect();
    assert!(
        named.is_empty(),
        "the route's handler is called from {named:?}"
    );
}

#[test]
fn paypal_is_only_ever_told_to_activate_or_collect_from_the_reactivation() {
    // The two calls that restart billing and take the debt. In the PayPal
    // adapter, both must sit inside `reactivate_suspended_subscription`.
    let (_, text) = production_sources()
        .into_iter()
        .find(|(f, _)| f == "sawabona-payments/payment-paypal/src/provider.rs")
        .expect("the PayPal adapter");
    let start = text
        .find("async fn reactivate_suspended_subscription(")
        .expect("the reactivation");
    let end = start
        + text[start..]
            .find("\n    async fn ")
            .expect("the next method");
    for needle in ["/activate\"", "/capture\""] {
        let all: Vec<usize> = text.match_indices(needle).map(|(i, _)| i).collect();
        assert!(!all.is_empty(), "{needle} not found");
        assert!(
            all.iter().all(|&i| i > start && i < end),
            "{needle} appears outside the customer's reactivation"
        );
    }
}

#[test]
fn only_the_billing_path_suspends_a_licence() {
    // `lift_billing_suspension` treats every suspended licence as suspended
    // FOR BILLING, because nothing else suspends one. An operator suspension
    // added later must come with a recorded reason first — this fails until
    // then, on purpose.
    let mut writers = Vec::new();
    for (file, text) in production_sources() {
        for (n, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if code.contains("status = 'suspended'") && !code.contains("WHERE") {
                writers.push((file.clone(), n + 1, line.trim().to_string()));
            }
        }
    }
    assert_eq!(
        writers.len(),
        1,
        "only suspend_license_for_billing may write status = 'suspended': {writers:?}"
    );
    assert_eq!(
        writers[0].0,
        "sawabona-core/src/db/repositories/payment_repository.rs"
    );
    // `License::suspend` exists in the model and must stay uncalled.
    for (file, text) in production_sources() {
        assert!(
            !text.contains(".suspend();"),
            "{file} suspends a licence outside the billing path"
        );
    }
}
