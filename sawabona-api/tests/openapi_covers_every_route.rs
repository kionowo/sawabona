//! The OpenAPI document is generated from `ApiDoc` and the handlers' Utoipa
//! annotations. Keep its inventory aligned with the router when adding routes.
//!
//! The coverage assertions below compare path templates. They do not verify
//! operation-level details such as HTTP methods or whether descriptions are
//! accurate.

use std::collections::BTreeSet;

/// Normalise `{id}` / `{license_id}` so two spellings of one shape compare equal.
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

fn routes_from_router() -> BTreeSet<String> {
    let src = include_str!("../src/routes.rs");
    let mut out = BTreeSet::new();
    let mut rest = src;
    while let Some(i) = rest.find(".route(") {
        rest = &rest[i + ".route(".len()..];
        let Some(open) = rest.find('"') else { break };
        let after = &rest[open + 1..];
        let Some(close) = after.find('"') else { break };
        out.insert(shape(&after[..close]));
        rest = &after[close..];
    }
    out
}

fn paths_in_the_document() -> BTreeSet<String> {
    // Built from the same derive the server serves, so this cannot drift from
    // what a caller downloads.
    let doc = <sawabona_api::routes::ApiDoc as utoipa::OpenApi>::openapi();
    doc.paths.paths.keys().map(|p| shape(p)).collect()
}

#[test]
fn every_served_route_is_documented() {
    let served = routes_from_router();
    let documented = paths_in_the_document();

    assert!(
        served.len() > 40,
        "only {} routes were parsed out of routes.rs; the parser has stopped \
         matching and this test now proves nothing",
        served.len()
    );

    let undocumented: Vec<&String> = served.difference(&documented).collect();
    assert!(
        undocumented.is_empty(),
        "{} route(s) are served and absent from /api-docs/openapi.json:\n  {}\n\n\
         An SDK author reads that document. A route missing from it is a \
         feature no generated client has.\n\
         Add `#[utoipa::path(...)]` to the handler and list it in the \
         `#[openapi(paths(...))]` derive in routes.rs — both are needed, and \
         the second is the one that gets forgotten.",
        undocumented.len(),
        undocumented
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

/// And nothing is documented that is not served.
///
/// A path in the document with no route behind it is a 404 an SDK author spent
/// a day binding.
#[test]
fn every_documented_path_is_served() {
    let served = routes_from_router();
    let documented = paths_in_the_document();

    let phantom: Vec<&String> = documented
        .difference(&served)
        // `/health` is registered by the shared app factory, not by routes.rs.
        .filter(|p| p.as_str() != "/health")
        .collect();

    assert!(
        phantom.is_empty(),
        "{} path(s) are documented and NOT served:\n  {}\n\
         Each is a 404 an SDK author will bind against and ship.",
        phantom.len(),
        phantom
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}
