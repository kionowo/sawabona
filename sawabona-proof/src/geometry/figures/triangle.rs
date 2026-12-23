//! Triangle figure

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};

/// Triangle figure defined by three vertices
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Triangle {
    pub p1: Point2D,
    pub p2: Point2D,
    pub p3: Point2D,
}

impl Triangle {
    /// Create a new triangle from three points
    pub fn new(p1: Point2D, p2: Point2D, p3: Point2D) -> Self {
        Triangle { p1, p2, p3 }
    }

    /// Create an equilateral triangle
    pub fn equilateral(center: Point2D, side_length: f64) -> Self {
        let height = side_length * (3.0_f64).sqrt() / 2.0;
        let p1 = Point2D::new(center.x, center.y + 2.0 * height / 3.0);
        let p2 = Point2D::new(center.x - side_length / 2.0, center.y - height / 3.0);
        let p3 = Point2D::new(center.x + side_length / 2.0, center.y - height / 3.0);
        Triangle { p1, p2, p3 }
    }
}

impl Figure for Triangle {
    fn segments(&self) -> Vec<Segment> {
        vec![
            Segment::new(self.p1, self.p2),
            Segment::new(self.p2, self.p3),
            Segment::new(self.p3, self.p1),
        ]
    }

    fn segments_seeded(&self, params: &super::GeoParams) -> Vec<Segment> {
        super::jitter_closed_loop(
            &self.segments(),
            self.bounding_box(),
            params,
            super::JITTER_FRAC_SIMPLE,
        )
    }

    fn apply_transform(&mut self, transform: &Transform) {
        self.p1 = transform.apply_point(&self.p1);
        self.p2 = transform.apply_point(&self.p2);
        self.p3 = transform.apply_point(&self.p3);
    }

    fn bounding_box(&self) -> BoundingBox {
        let min_x = self.p1.x.min(self.p2.x).min(self.p3.x);
        let max_x = self.p1.x.max(self.p2.x).max(self.p3.x);
        let min_y = self.p1.y.min(self.p2.y).min(self.p3.y);
        let max_y = self.p1.y.max(self.p2.y).max(self.p3.y);
        BoundingBox::new(min_x, min_y, max_x, max_y)
    }

    fn area(&self) -> f64 {
        let a = self.p1.distance_to(&self.p2);
        let b = self.p2.distance_to(&self.p3);
        let c = self.p3.distance_to(&self.p1);
        let s = (a + b + c) / 2.0;
        (s * (s - a) * (s - b) * (s - c)).sqrt()
    }

    fn descriptor(&self) -> String {
        // Sorted side lengths: rotation/translation/reflection invariant, so the
        // descriptor names the canonical triangle independently of vertex order
        // or pose.
        let mut sides = [
            self.p1.distance_to(&self.p2),
            self.p2.distance_to(&self.p3),
            self.p3.distance_to(&self.p1),
        ];
        sides.sort_by(|a, b| a.partial_cmp(b).unwrap());
        format!("triangle:s={:.6},{:.6},{:.6}", sides[0], sides[1], sides[2])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_triangle_creation() {
        let tri = Triangle::new(
            Point2D::new(0.0, 0.0),
            Point2D::new(3.0, 0.0),
            Point2D::new(0.0, 4.0),
        );
        assert_eq!(tri.p1, Point2D::new(0.0, 0.0));
    }

    #[test]
    fn test_triangle_segments() {
        let tri = Triangle::new(
            Point2D::new(0.0, 0.0),
            Point2D::new(3.0, 0.0),
            Point2D::new(0.0, 4.0),
        );
        let segments = tri.segments();
        assert_eq!(segments.len(), 3);
    }

    #[test]
    fn test_triangle_area() {
        let tri = Triangle::new(
            Point2D::new(0.0, 0.0),
            Point2D::new(3.0, 0.0),
            Point2D::new(0.0, 4.0),
        );
        assert!((tri.area() - 6.0).abs() < 1e-10);
    }

    #[test]
    fn test_equilateral_triangle() {
        let tri = Triangle::equilateral(Point2D::new(0.0, 0.0), 2.0);
        let segments = tri.segments();
        for seg in segments {
            assert!((seg.length() - 2.0).abs() < 1e-10);
        }
    }

    #[test]
    fn test_triangle_bounding_box() {
        let tri = Triangle::new(
            Point2D::new(0.0, 0.0),
            Point2D::new(4.0, 0.0),
            Point2D::new(2.0, 3.0),
        );
        let bbox = tri.bounding_box();
        assert_eq!(bbox.min_x, 0.0);
        assert_eq!(bbox.max_x, 4.0);
        assert_eq!(bbox.min_y, 0.0);
        assert_eq!(bbox.max_y, 3.0);
    }

    #[test]
    fn test_triangle_translate() {
        let mut tri = Triangle::new(
            Point2D::new(0.0, 0.0),
            Point2D::new(1.0, 0.0),
            Point2D::new(0.0, 1.0),
        );
        let transform = Transform::translate(2.0, 3.0);
        tri.apply_transform(&transform);
        assert_eq!(tri.p1, Point2D::new(2.0, 3.0));
    }

    #[test]
    fn test_triangle_scale() {
        let mut tri = Triangle::new(
            Point2D::new(0.0, 0.0),
            Point2D::new(2.0, 0.0),
            Point2D::new(0.0, 2.0),
        );
        let original_area = tri.area();
        let transform = Transform::scale(2.0, 2.0);
        tri.apply_transform(&transform);
        assert!((tri.area() - original_area * 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_triangle_rotate() {
        let mut tri = Triangle::new(
            Point2D::new(0.0, 0.0),
            Point2D::new(1.0, 0.0),
            Point2D::new(0.0, 1.0),
        );
        let original_area = tri.area();
        let transform = Transform::rotate(PI / 4.0);
        tri.apply_transform(&transform);
        assert!((tri.area() - original_area).abs() < 1e-10);
    }

    #[test]
    fn test_triangle_mirror_x() {
        let mut tri = Triangle::new(
            Point2D::new(0.0, 0.0),
            Point2D::new(2.0, 0.0),
            Point2D::new(1.0, 2.0),
        );
        let original_area = tri.area();
        let transform = Transform::mirror_x();
        tri.apply_transform(&transform);
        assert!((tri.area() - original_area).abs() < 1e-10);
    }

    #[test]
    fn test_triangle_shear() {
        let mut tri = Triangle::new(
            Point2D::new(0.0, 0.0),
            Point2D::new(1.0, 0.0),
            Point2D::new(0.0, 1.0),
        );
        let original_area = tri.area();
        let transform = Transform::shear(0.5, 0.0);
        tri.apply_transform(&transform);
        assert!((tri.area() - original_area).abs() < 1e-10);
    }
}
