//! Rectangle figure

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};

/// Rectangle figure with four corners (supports arbitrary transformations)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rectangle {
    pub corners: [Point2D; 4],
}

impl Rectangle {
    /// Create a new rectangle from center, width, and height
    pub fn new(center: Point2D, width: f64, height: f64) -> Self {
        let hw = width / 2.0;
        let hh = height / 2.0;
        Rectangle {
            corners: [
                Point2D::new(center.x - hw, center.y - hh),
                Point2D::new(center.x + hw, center.y - hh),
                Point2D::new(center.x + hw, center.y + hh),
                Point2D::new(center.x - hw, center.y + hh),
            ],
        }
    }

    /// Get the center of the rectangle
    pub fn center(&self) -> Point2D {
        Point2D::new(
            (self.corners[0].x + self.corners[2].x) / 2.0,
            (self.corners[0].y + self.corners[2].y) / 2.0,
        )
    }

    /// Get the width (average of horizontal sides)
    pub fn width(&self) -> f64 {
        let seg1 = Segment::new(self.corners[0], self.corners[1]);
        let seg2 = Segment::new(self.corners[3], self.corners[2]);
        (seg1.length() + seg2.length()) / 2.0
    }

    /// Get the height (average of vertical sides)
    pub fn height(&self) -> f64 {
        let seg1 = Segment::new(self.corners[1], self.corners[2]);
        let seg2 = Segment::new(self.corners[0], self.corners[3]);
        (seg1.length() + seg2.length()) / 2.0
    }
}

impl Figure for Rectangle {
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
        self.width() * self.height()
    }

    fn descriptor(&self) -> String {
        format!("rectangle:w={:.6}:h={:.6}", self.width(), self.height())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_rectangle_creation() {
        let rect = Rectangle::new(Point2D::new(0.0, 0.0), 4.0, 6.0);
        assert!((rect.width() - 4.0).abs() < 1e-10);
        assert!((rect.height() - 6.0).abs() < 1e-10);
    }

    #[test]
    fn test_rectangle_segments() {
        let rect = Rectangle::new(Point2D::new(0.0, 0.0), 4.0, 2.0);
        let segments = rect.segments();
        assert_eq!(segments.len(), 4);
    }

    #[test]
    fn test_rectangle_area() {
        let rect = Rectangle::new(Point2D::new(0.0, 0.0), 5.0, 3.0);
        assert!((rect.area() - 15.0).abs() < 1e-10);
    }

    #[test]
    fn test_rectangle_perimeter() {
        let rect = Rectangle::new(Point2D::new(0.0, 0.0), 4.0, 6.0);
        assert!((rect.perimeter() - 20.0).abs() < 1e-10);
    }

    #[test]
    fn test_rectangle_bounding_box() {
        let rect = Rectangle::new(Point2D::new(0.0, 0.0), 4.0, 6.0);
        let bbox = rect.bounding_box();
        assert!((bbox.width() - 4.0).abs() < 1e-10);
        assert!((bbox.height() - 6.0).abs() < 1e-10);
    }

    #[test]
    fn test_rectangle_translate() {
        let mut rect = Rectangle::new(Point2D::new(0.0, 0.0), 2.0, 3.0);
        let transform = Transform::translate(5.0, 7.0);
        rect.apply_transform(&transform);
        let center = rect.center();
        assert!((center.x - 5.0).abs() < 1e-10);
        assert!((center.y - 7.0).abs() < 1e-10);
    }

    #[test]
    fn test_rectangle_scale() {
        let mut rect = Rectangle::new(Point2D::new(0.0, 0.0), 2.0, 3.0);
        let transform = Transform::scale(2.0, 2.0);
        rect.apply_transform(&transform);
        assert!((rect.width() - 4.0).abs() < 1e-10);
        assert!((rect.height() - 6.0).abs() < 1e-10);
    }

    #[test]
    fn test_rectangle_rotate_90() {
        let mut rect = Rectangle::new(Point2D::new(0.0, 0.0), 2.0, 4.0);
        let transform = Transform::rotate(PI / 2.0);
        rect.apply_transform(&transform);
        let bbox = rect.bounding_box();
        assert!(bbox.width() > 0.0);
        assert!(bbox.height() > 0.0);
    }

    #[test]
    fn test_rectangle_mirror_y() {
        let mut rect = Rectangle::new(Point2D::new(0.0, 0.0), 2.0, 3.0);
        let transform = Transform::mirror_y();
        rect.apply_transform(&transform);
        let bbox = rect.bounding_box();
        assert!((bbox.width() - 2.0).abs() < 1e-10);
        assert!((bbox.height() - 3.0).abs() < 1e-10);
    }

    #[test]
    fn test_rectangle_shear() {
        let mut rect = Rectangle::new(Point2D::new(0.0, 0.0), 2.0, 3.0);
        let transform = Transform::shear(0.5, 0.0);
        rect.apply_transform(&transform);
        let bbox = rect.bounding_box();
        assert!(bbox.width() > 2.0);
    }
}
