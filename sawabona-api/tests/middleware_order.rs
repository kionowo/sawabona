//! `NormalizePath` has to run before anything that authenticates or routes.
//!
//! It was wrapped first, which in actix makes it run LAST: a path was
//! normalised after it had been authenticated, so
//! `POST /api/v1/licenses/validate/` — one trailing slash — answered 401.
//!
//! This pins the property rather than the symptom, and needs no database: a
//! recorder wrapped below `NormalizePath` asserts it is handed the trimmed
//! path. Wrap them in the wrong order and this fails.
//!
//! Not in `src/routes.rs`: `docs_route_table_matches_the_router.rs` reads that
//! file as text to find the routes the engine serves, and a fixture route in
//! there reads as a promise to an integrator.

use actix_web::dev::{Service, ServiceRequest, ServiceResponse, Transform};
use actix_web::{middleware as actix_middleware, test, web, App, Error, HttpResponse};
use futures::future::LocalBoxFuture;
use std::cell::RefCell;
use std::future::{ready, Ready};
use std::rc::Rc;

/// Records the path it was handed, so a test can see what the middlewares
/// below `NormalizePath` are given.
#[derive(Clone)]
struct RecordPath(Rc<RefCell<Vec<String>>>);

impl<S, B> Transform<S, ServiceRequest> for RecordPath
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Transform = RecordPathMiddleware<S>;
    type InitError = ();
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(RecordPathMiddleware {
            service: Rc::new(service),
            seen: self.0.clone(),
        }))
    }
}

struct RecordPathMiddleware<S> {
    service: Rc<S>,
    seen: Rc<RefCell<Vec<String>>>,
}

impl<S, B> Service<ServiceRequest> for RecordPathMiddleware<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = LocalBoxFuture<'static, Result<Self::Response, Self::Error>>;

    actix_web::dev::forward_ready!(service);

    fn call(&self, req: ServiceRequest) -> Self::Future {
        self.seen.borrow_mut().push(req.path().to_string());
        let service = self.service.clone();
        Box::pin(async move { service.call(req).await })
    }
}

#[actix_web::test]
async fn a_trailing_slash_is_trimmed_before_the_middlewares_below_it() {
    let seen = Rc::new(RefCell::new(Vec::new()));
    let app = test::init_service(
        App::new()
            // Same relative order as `create_router`: the recorder stands in
            // for the auth middleware, wrapped before NormalizePath and
            // therefore running after it.
            .wrap(RecordPath(seen.clone()))
            .wrap(actix_middleware::NormalizePath::trim())
            .route(
                "/v1/validate",
                web::post().to(|| async { HttpResponse::Ok().finish() }),
            ),
    )
    .await;

    let resp = test::call_service(
        &app,
        test::TestRequest::post().uri("/v1/validate/").to_request(),
    )
    .await;

    assert!(
        resp.status().is_success(),
        "a trailing slash was not trimmed in time: {}",
        resp.status()
    );
    assert_eq!(
        seen.borrow().as_slice(),
        ["/v1/validate"],
        "the middleware below NormalizePath saw an untrimmed path"
    );
}
