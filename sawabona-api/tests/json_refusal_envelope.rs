//! A body this API cannot read is refused the way everything else is refused.
//!
//! These live here rather than in `src/routes.rs` because
//! `docs_route_table_matches_the_router.rs` reads that file as text to
//! enumerate the routes the engine serves — and it is right to: a `.route(…)`
//! in there is a promise to an integrator. A test fixture mounting `/plain`
//! was read as one of those, and the route table said no such endpoint
//! existed. It was correct.

use actix_web::{test, web, App, HttpResponse};
use sawabona_api::routes::json_refusal_configs;
use serde::Deserialize;
use validator::Validate;

#[derive(Deserialize, Validate)]
struct Body {
    #[validate(range(min = 1))]
    #[allow(dead_code)]
    quantity: i32,
}

/// The two extractors with the configs the router uses, and nothing else: no
/// state, no database — the point is the shape of the refusal.
macro_rules! app {
    () => {{
        let (json_config, validated) = json_refusal_configs();
        test::init_service(
            App::new()
                .app_data(json_config)
                .app_data(validated)
                .route(
                    "/plain",
                    web::post().to(|_: web::Json<Body>| async { HttpResponse::Ok().finish() }),
                )
                .route(
                    "/validated",
                    web::post().to(|_: actix_web_validator::Json<Body>| async {
                        HttpResponse::Ok().finish()
                    }),
                ),
        )
        .await
    }};
}

async fn refusal(path: &str, body: &'static str) -> (u16, serde_json::Value) {
    let app = app!();
    let req = test::TestRequest::post()
        .uri(path)
        .insert_header(("content-type", "application/json"))
        .set_payload(body)
        .to_request();
    let resp = test::call_service(&app, req).await;
    let status = resp.status().as_u16();
    let body = test::read_body(resp).await;
    let json = serde_json::from_slice(&body).unwrap_or_else(|e| {
        panic!(
            "the refusal was not JSON ({e}): {}",
            String::from_utf8_lossy(&body)
        )
    });
    (status, json)
}

#[actix_web::test]
async fn a_body_that_is_not_json_is_refused_in_the_error_envelope() {
    // A trailing comma: the shape a hand-written request actually arrives in.
    for path in ["/plain", "/validated"] {
        let (status, body) = refusal(path, r#"{"quantity": 1,}"#).await;
        assert_eq!(status, 400, "{path}");
        assert_eq!(body["error"], "bad_request", "{path}: {body}");
        assert_eq!(body["status"], 400, "{path}: {body}");
        assert!(
            body["message"]
                .as_str()
                .unwrap_or_default()
                .contains("not valid JSON"),
            "{path}: {body}"
        );
    }
}

#[actix_web::test]
async fn a_body_that_parses_and_breaks_a_rule_does_not_claim_to_be_malformed() {
    let (status, body) = refusal("/validated", r#"{"quantity": 0}"#).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "bad_request");
    let message = body["message"].as_str().unwrap_or_default();
    assert!(message.contains("not acceptable"), "{body}");
    assert!(
        !message.contains("not valid JSON"),
        "a request that parsed was called unparseable: {body}"
    );
}
