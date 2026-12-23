use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use sawabona_core::geometry::figures::{
    Circle, Figure, Hexagon, Pentagon, Rectangle, Square, Triangle,
};
use sawabona_core::geometry::primitives::Point2D;
use sawabona_core::proof::{build_tile, compute_gpv, derive_geo_params, GeoParams};
use sawabona_core::targets::sets::BasicShapes;
use std::hint::black_box;

/// Deterministic GeoParams for the single-figure tile builder used in benches.
fn gp() -> GeoParams {
    derive_geo_params(b"bench-proof-key-32-bytes-long!!!!", "bench-challenge")
}

fn bench_tile_building(c: &mut Criterion) {
    let mut group = c.benchmark_group("tile_building");

    for seed in [1u64, 100u64, 10000u64].iter() {
        group.bench_with_input(BenchmarkId::new("build_tile", seed), seed, |b, &seed| {
            let collection = BasicShapes::new();
            b.iter(|| {
                build_tile(
                    black_box(seed),
                    black_box(&collection),
                    black_box(&[]),
                    black_box(0),
                    black_box(&gp()),
                )
            });
        });
    }

    group.finish();
}

fn bench_gpv_computation(c: &mut Criterion) {
    let mut group = c.benchmark_group("gpv_computation");

    for seed in [1u64, 100u64, 10000u64].iter() {
        group.bench_with_input(BenchmarkId::new("compute_gpv", seed), seed, |b, &seed| {
            let collection = BasicShapes::new();
            let tile = build_tile(seed, &collection, &[], 0, &gp()).expect("Failed to build tile");
            b.iter(|| compute_gpv(black_box(&tile)));
        });
    }

    group.finish();
}

fn bench_proof_generation(c: &mut Criterion) {
    let mut group = c.benchmark_group("proof_generation");

    for seed in [1u64, 100u64, 10000u64].iter() {
        group.bench_with_input(
            BenchmarkId::new("full_proof_workflow", seed),
            seed,
            |b, &seed| {
                let collection = BasicShapes::new();
                b.iter(|| {
                    let tile = build_tile(
                        black_box(seed),
                        black_box(&collection),
                        black_box(&[]),
                        black_box(0),
                        black_box(&gp()),
                    )
                    .expect("Failed to build tile");
                    let _gpv = compute_gpv(black_box(&tile));
                    // In a real scenario, this would also include HMAC-SHA256 computation
                });
            },
        );
    }

    group.finish();
}

fn bench_figure_creation(c: &mut Criterion) {
    let mut group = c.benchmark_group("figure_creation");

    group.bench_function("square_creation", |b| {
        b.iter(|| Square::new(black_box(Point2D::new(0.0, 0.0)), black_box(10.0)));
    });

    group.bench_function("rectangle_creation", |b| {
        b.iter(|| {
            Rectangle::new(
                black_box(Point2D::new(0.0, 0.0)),
                black_box(10.0),
                black_box(20.0),
            )
        });
    });

    group.bench_function("circle_creation", |b| {
        b.iter(|| Circle::new(black_box(Point2D::new(0.0, 0.0)), black_box(10.0)));
    });

    group.bench_function("triangle_creation", |b| {
        b.iter(|| {
            Triangle::new(
                black_box(Point2D::new(0.0, 0.0)),
                black_box(Point2D::new(10.0, 0.0)),
                black_box(Point2D::new(5.0, 10.0)),
            )
        });
    });

    group.bench_function("pentagon_creation", |b| {
        b.iter(|| Pentagon::new(black_box(Point2D::new(0.0, 0.0)), black_box(10.0)));
    });

    group.bench_function("hexagon_creation", |b| {
        b.iter(|| Hexagon::new(black_box(Point2D::new(0.0, 0.0)), black_box(10.0)));
    });

    group.finish();
}

fn bench_area_computation(c: &mut Criterion) {
    let mut group = c.benchmark_group("area_computation");

    group.bench_function("square_area", |b| {
        let square = Square::new(Point2D::new(0.0, 0.0), 10.0);
        b.iter(|| black_box(&square).area());
    });

    group.bench_function("circle_area", |b| {
        let circle = Circle::new(Point2D::new(0.0, 0.0), 10.0);
        b.iter(|| black_box(&circle).area());
    });

    group.bench_function("hexagon_area", |b| {
        let hexagon = Hexagon::new(Point2D::new(0.0, 0.0), 10.0);
        b.iter(|| black_box(&hexagon).area());
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_tile_building,
    bench_gpv_computation,
    bench_proof_generation,
    bench_figure_creation,
    bench_area_computation
);
criterion_main!(benches);
