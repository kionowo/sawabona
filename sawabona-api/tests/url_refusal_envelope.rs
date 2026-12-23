//! An identifier in the URL that is not a UUID, or a query parameter of the
//! wrong type, is refused the way everything else is refused.
//!
//! Kept out of `src/routes.rs` for the reason given in
//! `json_refusal_envelope.rs`: that file is read as the list of routes.

use actix_web::{test, web, App, HttpResponse};
use sawabona_api::routes::url_refusal_configs;
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
struct Page {
    #[allow(dead_code)]
    limit: u32,
}

async fn refusal(uri: &str) -> (u16, serde_json::Value) {
    let (path_config, query_config) = url_refusal_configs();
    let app = test::init_service(
        App::new()
            .app_data(path_config)
            .app_data(query_config)
            .route(
                "/things/{id}",
                web::get().to(|_: web::Path<Uuid>| async { HttpResponse::Ok().finish() }),
            )
            .route(
                "/things",
                web::get().to(|_: web::Query<Page>| async { HttpResponse::Ok().finish() }),
            ),
    )
    .await;
    let resp = test::call_service(&app, test::TestRequest::get().uri(uri).to_request()).await;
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
async fn an_identifier_that_is_not_a_uuid_is_refused_in_the_error_envelope() {
    let (status, body) = refusal("/things/not-a-uuid").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "bad_request", "{body}");
    assert_eq!(body["status"], 400, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("path is not valid"),
        "{body}"
    );
}

#[actix_web::test]
async fn a_query_parameter_of_the_wrong_type_is_refused_in_the_error_envelope() {
    let (status, body) = refusal("/things?limit=many").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "bad_request", "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("query string is not valid"),
        "{body}"
    );
}
