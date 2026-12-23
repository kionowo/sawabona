//! Trapezoid figure — quadrilateral with one pair of parallel sides

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};

/// Isosceles trapezoid centred at a point.
///
/// `top_half` is the half-width of the shorter parallel side (top),
/// `bottom_half` is the half-width of the longer parallel side (bottom),
/// and `height` is the distance between the two parallel sides.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Trapezoid {
    pub vertices: [Point2D; 4],
}

impl Trapezoid {
    pub fn new(center: Point2D, top_half: f64, bottom_half: f64, height: f64) -> Self {
        let half_h = height / 2.0;
        Trapezoid {
            vertices: [
                Point2D::new(center.x - bottom_half, center.y - half_h), // bottom-left
                Point2D::new(center.x + bottom_half, center.y - half_h), // bottom-right
                Point2D::new(center.x + top_half, center.y + half_h),    // top-right
                Point2D::new(center.x - top_half, center.y + half_h),    // top-left
            ],
        }
    }

    pub fn center(&self) -> Point2D {
        let sum_x: f64 = self.vertices.iter().map(|v| v.x).sum();
        let sum_y: f64 = self.vertices.iter().map(|v| v.y).sum();
        Point2D::new(sum_x / 4.0, sum_y / 4.0)
    }
}

impl Figure for Trapezoid {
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
        // vertices: 0 bottom-left, 1 bottom-right, 2 top-right, 3 top-left.
        let bottom_half = (self.vertices[1].x - self.vertices[0].x) / 2.0;
        let top_half = (self.vertices[2].x - self.vertices[3].x) / 2.0;
        let height = self.vertices[3].y - self.vertices[0].y;
        format!(
            "trapezoid:top={:.6}:bottom={:.6}:h={:.6}",
            top_half, bottom_half, height
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_trapezoid_creation() {
        // top = 2 (half=1), bottom = 4 (half=2), height = 3
        // area = (2+4)/2 * 3 = 9
        let t = Trapezoid::new(Point2D::new(0.0, 0.0), 1.0, 2.0, 3.0);
        assert_eq!(t.vertices.len(), 4);
        assert!((t.area() - 9.0).abs() < 1e-10);
    }

    #[test]
    fn test_trapezoid_segments() {
        let t = Trapezoid::new(Point2D::new(0.0, 0.0), 1.0, 2.0, 2.0);
        assert_eq!(t.segments().len(), 4);
    }

    #[test]
    fn test_translate() {
        let mut t = Trapezoid::new(Point2D::new(0.0, 0.0), 1.0, 2.0, 2.0);
        let transform = Transform::translate(3.0, 4.0);
        t.apply_transform(&transform);
        let center = t.center();
        assert!((center.x - 3.0).abs() < 1e-10);
        assert!((center.y - 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_scale() {
        let mut t = Trapezoid::new(Point2D::new(0.0, 0.0), 1.0, 2.0, 2.0);
        let original_area = t.area();
        let transform = Transform::scale(2.0, 2.0);
        t.apply_transform(&transform);
        assert!((t.area() - original_area * 4.0).abs() < 1e-9);
    }

    #[test]
    fn test_rotate_preserves_area() {
        let mut t = Trapezoid::new(Point2D::new(0.0, 0.0), 1.0, 2.0, 2.0);
        let original_area = t.area();
        let transform = Transform::rotate(PI / 3.0);
        t.apply_transform(&transform);
        assert!((t.area() - original_area).abs() < 1e-10);
    }
}
