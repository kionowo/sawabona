//! Rhombus figure — parallelogram with four equal sides

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};

/// Rhombus (diamond) defined by center and two diagonal half-lengths.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Rhombus {
    pub vertices: [Point2D; 4],
}

impl Rhombus {
    /// Create a rhombus from center and half-diagonal lengths (horizontal d1, vertical d2).
    pub fn new(center: Point2D, half_d1: f64, half_d2: f64) -> Self {
        Rhombus {
            vertices: [
                Point2D::new(center.x + half_d1, center.y), // right
                Point2D::new(center.x, center.y + half_d2), // top
                Point2D::new(center.x - half_d1, center.y), // left
                Point2D::new(center.x, center.y - half_d2), // bottom
            ],
        }
    }

    pub fn center(&self) -> Point2D {
        let sum_x: f64 = self.vertices.iter().map(|v| v.x).sum();
        let sum_y: f64 = self.vertices.iter().map(|v| v.y).sum();
        Point2D::new(sum_x / 4.0, sum_y / 4.0)
    }
}

impl Figure for Rhombus {
    fn segments(&self) -> Vec<Segment> {
        vec![
            Segment::new(self.vertices[0], self.vertices[1]),
            Segment::new(self.vertices[1], self.vertices[2]),
            Segment::new(self.vertices[2], self.vertices[3]),
            Segment::new(self.vertices[3], self.vertices[0]),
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
        for vertex in &mut self.vertices {
            *vertex = transform.apply_point(vertex);
        }
    }

    fn bounding_box(&self) -> BoundingBox {
        let min_x = self
            .vertices
            .iter()
            .map(|v| v.x)
            .fold(f64::INFINITY, f64::min);
        let max_x = self
            .vertices
            .iter()
            .map(|v| v.x)
            .fold(f64::NEG_INFINITY, f64::max);
        let min_y = self
            .vertices
            .iter()
            .map(|v| v.y)
            .fold(f64::INFINITY, f64::min);
        let max_y = self
            .vertices
            .iter()
            .map(|v| v.y)
            .fold(f64::NEG_INFINITY, f64::max);
        BoundingBox::new(min_x, min_y, max_x, max_y)
    }

    fn area(&self) -> f64 {
        let mut area = 0.0;
        for i in 0..4 {
            let j = (i + 1) % 4;
            area += self.vertices[i].x * self.vertices[j].y;
            area -= self.vertices[j].x * self.vertices[i].y;
        }
        (area / 2.0).abs()
    }

    fn descriptor(&self) -> String {
        // Half-diagonals: vertices[0] lies on the horizontal axis, vertices[1]
        // on the vertical axis, so their distance to the centre recovers each
        // half-diagonal length.
        let center = self.center();
        let d1 = center.distance_to(&self.vertices[0]);
        let d2 = center.distance_to(&self.vertices[1]);
        format!("rhombus:d1={:.6}:d2={:.6}", d1, d2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_rhombus_creation() {
        let r = Rhombus::new(Point2D::new(0.0, 0.0), 3.0, 2.0);
        assert_eq!(r.vertices.len(), 4);
        // Area = 2 * d1_half * 2 * d2_half / 2 = 2 * d1_half * d2_half
        assert!((r.area() - 12.0).abs() < 1e-10);
    }

    #[test]
    fn test_rhombus_segments() {
        let r = Rhombus::new(Point2D::new(0.0, 0.0), 2.0, 1.5);
        assert_eq!(r.segments().len(), 4);
    }

    #[test]
    fn test_translate() {
        let mut r = Rhombus::new(Point2D::new(0.0, 0.0), 2.0, 1.0);
        let transform = Transform::translate(5.0, 6.0);
        r.apply_transform(&transform);
        let center = r.center();
        assert!((center.x - 5.0).abs() < 1e-10);
        assert!((center.y - 6.0).abs() < 1e-10);
    }

    #[test]
    fn test_scale() {
        let mut r = Rhombus::new(Point2D::new(0.0, 0.0), 2.0, 1.0);
        let original_area = r.area();
        let transform = Transform::scale(2.0, 2.0);
        r.apply_transform(&transform);
        assert!((r.area() - original_area * 4.0).abs() < 1e-9);
    }

    #[test]
    fn test_rotate_preserves_area() {
        let mut r = Rhombus::new(Point2D::new(0.0, 0.0), 2.0, 1.5);
        let original_area = r.area();
        let transform = Transform::rotate(PI / 4.0);
        r.apply_transform(&transform);
        assert!((r.area() - original_area).abs() < 1e-10);
    }
}
