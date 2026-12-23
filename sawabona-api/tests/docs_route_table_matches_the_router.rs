//! `docs/reference/API-REFERENCE.md` lists the router's method-and-path pairs.
//!
//! These assertions compare the table with the mounted routes in both
//! directions. They do not validate the human-written **Auth** descriptions.

use std::collections::BTreeSet;

const ROUTES: &str = include_str!("../src/routes.rs");
const REFERENCE: &str = include_str!("../../docs/reference/API-REFERENCE.md");

/// `{license_id}` and `{id}` are one shape, so two spellings compare equal.
fn shape(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut in_param = false;
    for ch in path.chars() {
        match ch {
            '{' => {
                in_param = true;
                out.push_str("{}");
            }
            '}' => in_param = false,
            _ if in_param => {}
            _ => out.push(ch),
        }
    }
    out
}

/// `(METHOD, shaped path)` for every route the router mounts.
fn routes_from_router() -> BTreeSet<(String, String)> {
    let mut out = BTreeSet::new();
    let mut rest = ROUTES;
    while let Some(i) = rest.find(".route(") {
        rest = &rest[i + ".route(".len()..];
        let Some(open) = rest.find('"') else { break };
        let after = &rest[open + 1..];
        let Some(close) = after.find('"') else { break };
        let path = shape(&after[..close]);
        let tail = &after[close..];
        // `web::get()` / `web::post()` … names the method, right after the path.
        let method = tail
            .find("web::")
            .and_then(|m| tail[m + "web::".len()..].split('(').next())
            .map(|m| m.to_ascii_uppercase())
            .unwrap_or_default();
        if !method.is_empty() {
            out.insert((method, path));
        }
        rest = tail;
    }
    out
}

/// `(METHOD, shaped path)` for every row of the reference's route table.
fn rows_from_reference() -> BTreeSet<(String, String)> {
    REFERENCE
        .lines()
        .filter_map(|line| {
            let mut cells = line.trim().strip_prefix('|')?.split('|');
            let method = cells.next()?.trim();
            let path = cells.next()?.trim();
            if !matches!(method, "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
                return None;
            }
            let path = path.strip_prefix('`')?.strip_suffix('`')?;
            Some((method.to_string(), shape(path)))
        })
        .collect()
}

#[test]
fn every_route_is_in_the_reference_table() {
    let missing: Vec<_> = routes_from_router()
        .difference(&rows_from_reference())
        .cloned()
        .collect();
    assert!(
        missing.is_empty(),
        "{} route(s) the engine serves are absent from \
         docs/reference/API-REFERENCE.md — an integrator reading that page \
         would not know they exist: {:?}",
        missing.len(),
        missing
    );
}

#[test]
fn the_reference_table_names_no_route_that_does_not_exist() {
    let ghosts: Vec<_> = rows_from_reference()
        .difference(&routes_from_router())
        .cloned()
        .collect();
    assert!(
        ghosts.is_empty(),
        "{} row(s) in docs/reference/API-REFERENCE.md name a route the engine \
         does not serve, so somebody will write code against it and get a 404: \
         {:?}",
        ghosts.len(),
        ghosts
    );
}

/// The check is only worth having if it is reading something.
#[test]
fn the_two_lists_are_not_both_empty() {
    assert!(
        routes_from_router().len() > 50,
        "the router parser found {} routes, so it has stopped parsing and both \
         assertions above would pass against anything",
        routes_from_router().len()
    );
    assert!(
        rows_from_reference().len() > 50,
        "the table parser found {} rows, so it has stopped parsing",
        rows_from_reference().len()
    );
}
