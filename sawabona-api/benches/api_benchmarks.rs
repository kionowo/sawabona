//! HTTP-path benchmarks for the Sawabona API.
//!
//! These exercise real routes through `create_router`, so they need a reachable
//! Postgres (set `SAWABONA_DATABASE__URL`). The `AppState` is built once per
//! bench via the canonical `sawabona_api::init` — the same path the server uses
//! — so the harness never drifts from the real state shape. We avoid criterion's
//! optional `async_tokio` feature by driving the async work through a per-bench
//! Tokio runtime with `block_on`.

use actix_web::{test, web};
use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use sawabona_api::routes::create_router;
use sawabona_api::state::AppState;
use sawabona_core::config::Config;
use serde_json::json;
use std::hint::black_box;
use tokio::runtime::Runtime;

/// Build a full `AppState` exactly like the server does (migrations, security
/// components, challenge engine, registered providers). Requires a reachable
/// database; panics with a clear message otherwise so the failure is obvious.
async fn bench_app_state() -> AppState {
    let config = Config::from_env().unwrap_or_else(|_| Config::default());
    sawabona_api::init(config)
        .await
        .expect("failed to initialize AppState for benchmarks (is the database reachable?)")
}

fn bench_health_endpoint(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let state = rt.block_on(bench_app_state());

    c.bench_function("health_endpoint", |b| {
        b.iter(|| {
            rt.block_on(async {
                let app = test::init_service(create_router(web::Data::new(state.clone()))).await;
                let req = test::TestRequest::get().uri("/health").to_request();
                let _resp = test::call_service(&app, black_box(req)).await;
            })
        });
    });
}

fn bench_license_validation_throughput(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let state = rt.block_on(bench_app_state());

    let mut group = c.benchmark_group("license_validation");
    for batch_size in [1, 10, 100].iter() {
        group.bench_with_input(
            BenchmarkId::new("validate_license_batch", batch_size),
            batch_size,
            |b, &batch_size| {
                b.iter(|| {
                    rt.block_on(async {
                        let app =
                            test::init_service(create_router(web::Data::new(state.clone()))).await;
                        for _ in 0..batch_size {
                            let req = test::TestRequest::post()
                                .uri("/api/v1/licenses/validate")
                                .set_json(json!({ "key": "test-key" }))
                                .to_request();
                            let _resp = test::call_service(&app, req).await;
                        }
                    })
                });
            },
        );
    }
    group.finish();
}

fn bench_challenge_generation_throughput(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let state = rt.block_on(bench_app_state());

    let mut group = c.benchmark_group("challenge_generation");
    for batch_size in [1, 10, 100].iter() {
        group.bench_with_input(
            BenchmarkId::new("generate_challenge_batch", batch_size),
            batch_size,
            |b, &batch_size| {
                b.iter(|| {
                    rt.block_on(async {
                        let app =
                            test::init_service(create_router(web::Data::new(state.clone()))).await;
                        for _ in 0..batch_size {
                            let req = test::TestRequest::post()
                                .uri("/api/v1/geometric-proof/challenge")
                                .to_request();
                            let _resp = test::call_service(&app, req).await;
                        }
                    })
                });
            },
        );
    }
    group.finish();
}

fn bench_proof_verification_throughput(c: &mut Criterion) {
    let rt = Runtime::new().unwrap();
    let state = rt.block_on(bench_app_state());

    let mut group = c.benchmark_group("proof_verification");
    for batch_size in [1, 10, 100].iter() {
        group.bench_with_input(
            BenchmarkId::new("verify_proof_batch", batch_size),
            batch_size,
            |b, &batch_size| {
                b.iter(|| {
                    rt.block_on(async {
                        let app =
                            test::init_service(create_router(web::Data::new(state.clone()))).await;
                        for _ in 0..batch_size {
                            let req = test::TestRequest::post()
                                .uri("/api/v1/geometric-proof/prove")
                                .set_json(json!({ "proof": "test-proof" }))
                                .to_request();
                            let _resp = test::call_service(&app, req).await;
                        }
                    })
                });
            },
        );
    }
    group.finish();
}

criterion_group!(
    benches,
    bench_health_endpoint,
    bench_license_validation_throughput,
    bench_challenge_generation_throughput,
    bench_proof_verification_throughput
);
criterion_main!(benches);
