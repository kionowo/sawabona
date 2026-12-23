//! Cross (plus-sign) figure

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};

/// Cross / plus-sign shape defined by center, arm length, and arm thickness.
///
/// The outline is a 12-vertex polygon tracing the plus sign.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cross {
    pub vertices: [Point2D; 12],
}

impl Cross {
    /// Create a cross centred at `center`.
    /// `arm_length` is the half-length from center to the tip of an arm.
    /// `arm_thickness` is the half-thickness of an arm.
    pub fn new(center: Point2D, arm_length: f64, arm_thickness: f64) -> Self {
        let l = arm_length;
        let t = arm_thickness;
        let cx = center.x;
        let cy = center.y;
        Cross {
            vertices: [
                // Trace clockwise starting from top-left of top arm
                Point2D::new(cx - t, cy + l), //  0 top-left
                Point2D::new(cx + t, cy + l), //  1 top-right
                Point2D::new(cx + t, cy + t), //  2
                Point2D::new(cx + l, cy + t), //  3 right-top
                Point2D::new(cx + l, cy - t), //  4 right-bottom
                Point2D::new(cx + t, cy - t), //  5
                Point2D::new(cx + t, cy - l), //  6 bottom-right
                Point2D::new(cx - t, cy - l), //  7 bottom-left
                Point2D::new(cx - t, cy - t), //  8
                Point2D::new(cx - l, cy - t), //  9 left-bottom
                Point2D::new(cx - l, cy + t), // 10 left-top
                Point2D::new(cx - t, cy + t), // 11
            ],
        }
    }

    pub fn center(&self) -> Point2D {
        let sum_x: f64 = self.vertices.iter().map(|v| v.x).sum();
        let sum_y: f64 = self.vertices.iter().map(|v| v.y).sum();
        Point2D::new(sum_x / 12.0, sum_y / 12.0)
    }
}

impl Figure for Cross {
    fn segments(&self) -> Vec<Segment> {
        let n = self.vertices.len();
        (0..n)
            .map(|i| Segment::new(self.vertices[i], self.vertices[(i + 1) % n]))
            .collect()
    }

    fn segments_seeded(&self, params: &super::GeoParams) -> Vec<Segment> {
        // Tighter cap to keep the plus-sign outline recognizable.
        super::jitter_closed_loop(
            &self.segments(),
            self.bounding_box(),
            params,
            super::JITTER_FRAC_COMPLEX,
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
        let n = self.vertices.len();
        let mut area = 0.0;
        for i in 0..n {
            let j = (i + 1) % n;
            area += self.vertices[i].x * self.vertices[j].y;
            area -= self.vertices[j].x * self.vertices[i].y;
        }
        (area / 2.0).abs()
    }

    fn descriptor(&self) -> String {
        // Recover the defining parameters from the 12-vertex ring laid out in
        // `new`: v0 = (cx - t, cy + l), v1 = (cx + t, cy + l), v7 = (cx - t, cy - l).
        // arm_thickness t = (v1.x - v0.x) / 2, arm_length l = (v0.y - v7.y) / 2.
        let arm_thickness = (self.vertices[1].x - self.vertices[0].x) / 2.0;
        let arm_length = (self.vertices[0].y - self.vertices[7].y) / 2.0;
        format!(
            "cross:arm_length={:.6}:arm_thickness={:.6}",
            arm_length, arm_thickness
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_cross_area() {
        // arm_length=3, arm_thickness=1 → total area = 4*arm_length*arm_thickness*2 - 4*t*t
        // Two overlapping rectangles: each 2*t × 2*l → 2*1*2*3=12 each, overlap = (2t)^2=4
        // area = 12+12-4 = 20
        let c = Cross::new(Point2D::new(0.0, 0.0), 3.0, 1.0);
        assert!((c.area() - 20.0).abs() < 1e-10);
    }

    #[test]
    fn test_cross_segments() {
        let c = Cross::new(Point2D::new(0.0, 0.0), 2.0, 0.5);
        assert_eq!(c.segments().len(), 12);
    }

    #[test]
    fn test_translate() {
        let mut c = Cross::new(Point2D::new(0.0, 0.0), 2.0, 0.5);
        let transform = Transform::translate(3.0, 4.0);
        c.apply_transform(&transform);
        let center = c.center();
        assert!((center.x - 3.0).abs() < 1e-10);
        assert!((center.y - 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_scale() {
        let mut c = Cross::new(Point2D::new(0.0, 0.0), 2.0, 0.5);
        let original_area = c.area();
        let transform = Transform::scale(2.0, 2.0);
        c.apply_transform(&transform);
        assert!((c.area() - original_area * 4.0).abs() < 1e-9);
    }

    #[test]
    fn test_rotate_preserves_area() {
        let mut c = Cross::new(Point2D::new(0.0, 0.0), 2.0, 0.5);
        let original_area = c.area();
        let transform = Transform::rotate(PI / 4.0);
        c.apply_transform(&transform);
        assert!((c.area() - original_area).abs() < 1e-10);
    }
}
