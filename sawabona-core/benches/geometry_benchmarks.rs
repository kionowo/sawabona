//! Benchmarks for geometric operations
//!
//! This module uses Criterion to benchmark geometric figure creation and transformations.

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion};
use sawabona_core::geometry::figures::{Circle, Figure, Rectangle, Square, Triangle};
use sawabona_core::geometry::primitives::Point2D;
use sawabona_core::geometry::transforms::Transform;
use std::f64::consts::PI;
use std::hint::black_box;

fn bench_square_creation(c: &mut Criterion) {
    c.bench_function("square_creation", |b| {
        b.iter(|| Square::new(black_box(Point2D::new(0.0, 0.0)), black_box(10.0)));
    });
}

fn bench_rectangle_creation(c: &mut Criterion) {
    c.bench_function("rectangle_creation", |b| {
        b.iter(|| {
            Rectangle::new(
                black_box(Point2D::new(0.0, 0.0)),
                black_box(10.0),
                black_box(5.0),
            )
        });
    });
}

fn bench_circle_creation(c: &mut Criterion) {
    c.bench_function("circle_creation", |b| {
        b.iter(|| Circle::new(black_box(Point2D::new(0.0, 0.0)), black_box(10.0)));
    });
}

fn bench_triangle_creation(c: &mut Criterion) {
    c.bench_function("triangle_creation", |b| {
        b.iter(|| {
            Triangle::new(
                black_box(Point2D::new(0.0, 0.0)),
                black_box(Point2D::new(10.0, 0.0)),
                black_box(Point2D::new(5.0, 10.0)),
            )
        });
    });
}

fn bench_square_area_calculation(c: &mut Criterion) {
    let square = Square::new(Point2D::new(0.0, 0.0), 10.0);
    c.bench_function("square_area_calculation", |b| {
        b.iter(|| black_box(&square).area());
    });
}

fn bench_square_segments(c: &mut Criterion) {
    let square = Square::new(Point2D::new(0.0, 0.0), 10.0);
    c.bench_function("square_segments", |b| {
        b.iter(|| black_box(&square).segments());
    });
}

fn bench_transformations(c: &mut Criterion) {
    let mut group = c.benchmark_group("transformations");

    for size in [10.0, 100.0, 1000.0].iter() {
        group.bench_with_input(BenchmarkId::new("rotate", size), size, |b, &size| {
            let mut square = Square::new(Point2D::new(0.0, 0.0), size);
            b.iter(|| {
                square.apply_transform(black_box(&Transform::rotate(PI / 4.0)));
            });
        });
    }

    for size in [10.0, 100.0, 1000.0].iter() {
        group.bench_with_input(BenchmarkId::new("translate", size), size, |b, &size| {
            let mut square = Square::new(Point2D::new(0.0, 0.0), size);
            b.iter(|| {
                square.apply_transform(black_box(&Transform::translate(5.0, 5.0)));
            });
        });
    }

    for size in [10.0, 100.0, 1000.0].iter() {
        group.bench_with_input(BenchmarkId::new("scale", size), size, |b, &size| {
            let mut square = Square::new(Point2D::new(0.0, 0.0), size);
            b.iter(|| {
                square.apply_transform(black_box(&Transform::scale(2.0, 2.0)));
            });
        });
    }

    group.finish();
}

fn bench_transform_composition(c: &mut Criterion) {
    c.bench_function("transform_composition", |b| {
        b.iter(|| {
            let t1 = Transform::translate(black_box(5.0), black_box(5.0));
            let t2 = Transform::rotate(black_box(PI / 4.0));
            let t3 = Transform::scale(black_box(2.0), black_box(2.0));
            t1.compose(&t2).compose(&t3)
        });
    });
}

criterion_group!(
    benches,
    bench_square_creation,
    bench_rectangle_creation,
    bench_circle_creation,
    bench_triangle_creation,
    bench_square_area_calculation,
    bench_square_segments,
    bench_transformations,
    bench_transform_composition
);
criterion_main!(benches);
