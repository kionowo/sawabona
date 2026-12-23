//! Generic regular polygon figure

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;

/// Regular polygon with N vertices equally spaced on a circle.
///
/// Generalises Pentagon (5), Hexagon (6), Octagon (8) to arbitrary
/// side counts — Heptagon (7), Nonagon (9), Decagon (10), Dodecagon (12), etc.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RegularPolygon {
    pub vertices: Vec<Point2D>,
    pub sides: usize,
}

impl RegularPolygon {
    /// Create a new regular polygon from center, radius, and number of sides.
    pub fn new(center: Point2D, radius: f64, sides: usize) -> Self {
        assert!(sides >= 3, "A polygon must have at least 3 sides");
        let vertices = (0..sides)
            .map(|i| {
                let angle = 2.0 * PI * i as f64 / sides as f64 - PI / 2.0;
                Point2D::new(
                    center.x + radius * angle.cos(),
                    center.y + radius * angle.sin(),
                )
            })
            .collect();
        RegularPolygon { vertices, sides }
    }

    /// Get the center of the polygon.
    pub fn center(&self) -> Point2D {
        let n = self.vertices.len() as f64;
        let sum_x: f64 = self.vertices.iter().map(|v| v.x).sum();
        let sum_y: f64 = self.vertices.iter().map(|v| v.y).sum();
        Point2D::new(sum_x / n, sum_y / n)
    }

    /// Get the circumradius (average distance from center to vertices).
    pub fn radius(&self) -> f64 {
        let center = self.center();
        let n = self.vertices.len() as f64;
        self.vertices
            .iter()
            .map(|v| center.distance_to(v))
            .sum::<f64>()
            / n
    }
}

impl Figure for RegularPolygon {
    fn segments(&self) -> Vec<Segment> {
        let n = self.vertices.len();
        (0..n)
            .map(|i| Segment::new(self.vertices[i], self.vertices[(i + 1) % n]))
            .collect()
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
        format!("polygon:sides={}:r={:.6}", self.sides, self.radius())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_heptagon() {
        let poly = RegularPolygon::new(Point2D::new(0.0, 0.0), 2.0, 7);
        assert_eq!(poly.vertices.len(), 7);
        assert_eq!(poly.segments().len(), 7);
        assert!((poly.radius() - 2.0).abs() < 1e-10);
        assert!(poly.area() > 0.0);
    }

    #[test]
    fn test_nonagon() {
        let poly = RegularPolygon::new(Point2D::new(0.0, 0.0), 3.0, 9);
        assert_eq!(poly.vertices.len(), 9);
        assert_eq!(poly.segments().len(), 9);
    }

    #[test]
    fn test_decagon() {
        let poly = RegularPolygon::new(Point2D::new(0.0, 0.0), 2.5, 10);
        assert_eq!(poly.vertices.len(), 10);
        assert!(poly.area() > 0.0);
    }

    #[test]
    fn test_dodecagon() {
        let poly = RegularPolygon::new(Point2D::new(0.0, 0.0), 2.0, 12);
        assert_eq!(poly.vertices.len(), 12);
        assert_eq!(poly.segments().len(), 12);
    }

    #[test]
    fn test_translate() {
        let mut poly = RegularPolygon::new(Point2D::new(0.0, 0.0), 2.0, 7);
        let transform = Transform::translate(3.0, 4.0);
        poly.apply_transform(&transform);
        let center = poly.center();
        assert!((center.x - 3.0).abs() < 1e-10);
        assert!((center.y - 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_scale() {
        let mut poly = RegularPolygon::new(Point2D::new(0.0, 0.0), 2.0, 9);
        let original_area = poly.area();
        let transform = Transform::scale(2.0, 2.0);
        poly.apply_transform(&transform);
        assert!((poly.area() - original_area * 4.0).abs() < 1e-9);
    }

    #[test]
    fn test_rotate_preserves_area() {
        let mut poly = RegularPolygon::new(Point2D::new(0.0, 0.0), 2.0, 10);
        let original_area = poly.area();
        let transform = Transform::rotate(PI / 5.0);
        poly.apply_transform(&transform);
        assert!((poly.area() - original_area).abs() < 1e-10);
    }

    #[test]
    fn test_mirror_preserves_area() {
        let mut poly = RegularPolygon::new(Point2D::new(0.0, 0.0), 2.0, 12);
        let original_area = poly.area();
        let transform = Transform::mirror_x();
        poly.apply_transform(&transform);
        assert!((poly.area() - original_area).abs() < 1e-10);
    }
}
