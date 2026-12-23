//! Property-based tests for geometric transformations
//!
//! This module uses proptest to verify transformation properties.

use proptest::prelude::*;
use sawabona_core::geometry::primitives::Point2D;
use sawabona_core::geometry::transforms::Transform;
use std::f64::consts::PI;

mod common;

proptest! {
    #[test]
    fn prop_identity_is_noop(x in -100.0..100.0, y in -100.0..100.0) {
        let p = Point2D::new(x, y);
        let result = Transform::identity().apply_point(&p);
        prop_assert_eq!(result, p);
    }

    #[test]
    fn prop_translation_moves_point(x in -100.0..100.0, y in -100.0..100.0, dx in -50.0..50.0, dy in -50.0..50.0) {
        let p = Point2D::new(x, y);
        let result = Transform::translate(dx, dy).apply_point(&p);
        prop_assert!((result.x - (p.x + dx)).abs() < 1e-10);
        prop_assert!((result.y - (p.y + dy)).abs() < 1e-10);
    }

    #[test]
    fn prop_double_translation_is_single_translation(
        x in -100.0..100.0, y in -100.0..100.0,
        dx1 in -50.0..50.0, dy1 in -50.0..50.0,
        dx2 in -50.0..50.0, dy2 in -50.0..50.0
    ) {
        let p = Point2D::new(x, y);
        let t1 = Transform::translate(dx1, dy1);
        let t2 = Transform::translate(dx2, dy2);
        let combined = t1.compose(&t2);
        let expected = Transform::translate(dx1 + dx2, dy1 + dy2);

        let result1 = combined.apply_point(&p);
        let result2 = expected.apply_point(&p);

        prop_assert!((result1.x - result2.x).abs() < 1e-10);
        prop_assert!((result1.y - result2.y).abs() < 1e-10);
    }

    #[test]
    fn prop_rotation_inverse(angle in 0.0..2.0*PI, x in -100.0..100.0, y in -100.0..100.0) {
        let p = Point2D::new(x, y);
        let rotated = Transform::rotate(angle).apply_point(&p);
        let back = Transform::rotate(-angle).apply_point(&rotated);
        prop_assert!((back.x - p.x).abs() < 1e-6);
        prop_assert!((back.y - p.y).abs() < 1e-6);
    }

    #[test]
    fn prop_scale_multiplies_distance(x in 0.1..100.0, y in 0.1..100.0, scale in 0.1..10.0) {
        let p = Point2D::new(x, y);
        let result = Transform::scale(scale, scale).apply_point(&p);
        prop_assert!((result.x - (p.x * scale)).abs() < 1e-10);
        prop_assert!((result.y - (p.y * scale)).abs() < 1e-10);
    }

    #[test]
    fn prop_mirror_x_flips_y(x in -100.0..100.0, y in -100.0..100.0) {
        let p = Point2D::new(x, y);
        let result = Transform::mirror_x().apply_point(&p);
        prop_assert!((result.x - p.x).abs() < 1e-10);
        prop_assert!((result.y - (-p.y)).abs() < 1e-10);
    }

    #[test]
    fn prop_mirror_y_flips_x(x in -100.0..100.0, y in -100.0..100.0) {
        let p = Point2D::new(x, y);
        let result = Transform::mirror_y().apply_point(&p);
        prop_assert!((result.x - (-p.x)).abs() < 1e-10);
        prop_assert!((result.y - p.y).abs() < 1e-10);
    }

    #[test]
    fn prop_double_mirror_is_identity(x in -100.0..100.0, y in -100.0..100.0) {
        let p = Point2D::new(x, y);
        let result = Transform::mirror_x().compose(&Transform::mirror_x()).apply_point(&p);
        prop_assert!((result.x - p.x).abs() < 1e-10);
        prop_assert!((result.y - p.y).abs() < 1e-10);
    }

    #[test]
    fn prop_compose_associative(
        dx1 in -10.0..10.0, dy1 in -10.0..10.0,
        dx2 in -10.0..10.0, dy2 in -10.0..10.0,
        dx3 in -10.0..10.0, dy3 in -10.0..10.0,
        x in -100.0..100.0, y in -100.0..100.0
    ) {
        let t1 = Transform::translate(dx1, dy1);
        let t2 = Transform::translate(dx2, dy2);
        let t3 = Transform::translate(dx3, dy3);

        let left = t1.compose(&t2).compose(&t3);
        let right = t1.compose(&t2.compose(&t3));

        let p = Point2D::new(x, y);
        let left_result = left.apply_point(&p);
        let right_result = right.apply_point(&p);

        prop_assert!((left_result.x - right_result.x).abs() < 1e-10);
        prop_assert!((left_result.y - right_result.y).abs() < 1e-10);
    }

    #[test]
    fn prop_rotation_preserves_distance_from_origin(angle in 0.0..2.0*PI, x in -100.0..100.0, y in -100.0..100.0) {
        let p = Point2D::new(x, y);
        let original_dist = (p.x * p.x + p.y * p.y).sqrt();
        let rotated = Transform::rotate(angle).apply_point(&p);
        let new_dist = (rotated.x * rotated.x + rotated.y * rotated.y).sqrt();
        prop_assert!((original_dist - new_dist).abs() < 1e-6);
    }
}
