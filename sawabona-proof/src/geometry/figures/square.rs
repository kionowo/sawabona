//! Square figure

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};

/// Square figure with four corners (supports arbitrary transformations)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Square {
    pub corners: [Point2D; 4],
}

impl Square {
    /// Create a new square from center and side length
    pub fn new(center: Point2D, side_length: f64) -> Self {
        let half = side_length / 2.0;
        Square {
            corners: [
                Point2D::new(center.x - half, center.y - half),
                Point2D::new(center.x + half, center.y - half),
                Point2D::new(center.x + half, center.y + half),
                Point2D::new(center.x - half, center.y + half),
            ],
        }
    }

    /// Get the center of the square
    pub fn center(&self) -> Point2D {
        Point2D::new(
            (self.corners[0].x + self.corners[2].x) / 2.0,
            (self.corners[0].y + self.corners[2].y) / 2.0,
        )
    }

    /// Get the side length (average of all sides)
    pub fn side_length(&self) -> f64 {
        let seg1 = Segment::new(self.corners[0], self.corners[1]);
        let seg2 = Segment::new(self.corners[1], self.corners[2]);
        (seg1.length() + seg2.length()) / 2.0
    }
}

impl Figure for Square {
    fn segments(&self) -> Vec<Segment> {
        vec![
            Segment::new(self.corners[0], self.corners[1]),
            Segment::new(self.corners[1], self.corners[2]),
            Segment::new(self.corners[2], self.corners[3]),
            Segment::new(self.corners[3], self.corners[0]),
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
        for corner in &mut self.corners {
            *corner = transform.apply_point(corner);
        }
    }

    fn bounding_box(&self) -> BoundingBox {
        let min_x = self
            .corners
            .iter()
            .map(|c| c.x)
            .fold(f64::INFINITY, f64::min);
        let max_x = self
            .corners
            .iter()
            .map(|c| c.x)
            .fold(f64::NEG_INFINITY, f64::max);
        let min_y = self
            .corners
            .iter()
            .map(|c| c.y)
            .fold(f64::INFINITY, f64::min);
        let max_y = self
            .corners
            .iter()
            .map(|c| c.y)
            .fold(f64::NEG_INFINITY, f64::max);
        BoundingBox::new(min_x, min_y, max_x, max_y)
    }

    fn area(&self) -> f64 {
        let side = self.side_length();
        side * side
    }

    fn descriptor(&self) -> String {
        format!("square:side={:.6}", self.side_length())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_square_creation() {
        let square = Square::new(Point2D::new(0.0, 0.0), 4.0);
        assert!((square.side_length() - 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_square_segments() {
        let square = Square::new(Point2D::new(0.0, 0.0), 2.0);
        let segments = square.segments();
        assert_eq!(segments.len(), 4);
        for seg in segments {
            assert!((seg.length() - 2.0).abs() < 1e-10);
        }
    }

    #[test]
    fn test_square_area() {
        let square = Square::new(Point2D::new(0.0, 0.0), 5.0);
        assert!((square.area() - 25.0).abs() < 1e-10);
    }

    #[test]
    fn test_square_perimeter() {
        let square = Square::new(Point2D::new(0.0, 0.0), 3.0);
        assert!((square.perimeter() - 12.0).abs() < 1e-10);
    }

    #[test]
    fn test_square_bounding_box() {
        let square = Square::new(Point2D::new(0.0, 0.0), 4.0);
        let bbox = square.bounding_box();
        assert_eq!(bbox.min_x, -2.0);
        assert_eq!(bbox.max_x, 2.0);
        assert_eq!(bbox.width(), 4.0);
        assert_eq!(bbox.height(), 4.0);
    }

    #[test]
    fn test_square_translate() {
        let mut square = Square::new(Point2D::new(0.0, 0.0), 2.0);
        let transform = Transform::translate(3.0, 4.0);
        square.apply_transform(&transform);
        let center = square.center();
        assert!((center.x - 3.0).abs() < 1e-10);
        assert!((center.y - 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_square_rotate_90() {
        let mut square = Square::new(Point2D::new(0.0, 0.0), 2.0);
        let transform = Transform::rotate(PI / 2.0);
        square.apply_transform(&transform);
        let segments = square.segments();
        for seg in segments {
            assert!((seg.length() - 2.0).abs() < 1e-10);
        }
    }

    #[test]
    fn test_square_scale() {
        let mut square = Square::new(Point2D::new(0.0, 0.0), 2.0);
        let transform = Transform::scale(2.0, 2.0);
        square.apply_transform(&transform);
        assert!((square.side_length() - 4.0).abs() < 1e-10);
        assert!((square.area() - 16.0).abs() < 1e-10);
    }

    #[test]
    fn test_square_mirror_x() {
        let mut square = Square::new(Point2D::new(0.0, 0.0), 2.0);
        let transform = Transform::mirror_x();
        square.apply_transform(&transform);
        let bbox = square.bounding_box();
        assert!((bbox.width() - 2.0).abs() < 1e-10);
        assert!((bbox.height() - 2.0).abs() < 1e-10);
    }

    #[test]
    fn test_square_shear() {
        let mut square = Square::new(Point2D::new(0.0, 0.0), 2.0);
        let transform = Transform::shear(0.5, 0.0);
        square.apply_transform(&transform);
        let bbox = square.bounding_box();
        assert!(bbox.width() > 2.0);
    }
}
