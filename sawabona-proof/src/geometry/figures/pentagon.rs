//! Pentagon figure

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;

/// Pentagon figure with five vertices (supports arbitrary transformations)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Pentagon {
    pub vertices: [Point2D; 5],
}

impl Pentagon {
    /// Create a new pentagon from center and radius
    pub fn new(center: Point2D, radius: f64) -> Self {
        let mut vertices = [Point2D::new(0.0, 0.0); 5];
        for (i, vertex) in vertices.iter_mut().enumerate() {
            let angle = 2.0 * PI * i as f64 / 5.0 - PI / 2.0;
            *vertex = Point2D::new(
                center.x + radius * angle.cos(),
                center.y + radius * angle.sin(),
            );
        }
        Pentagon { vertices }
    }

    /// Get the center of the pentagon
    pub fn center(&self) -> Point2D {
        let sum_x: f64 = self.vertices.iter().map(|v| v.x).sum();
        let sum_y: f64 = self.vertices.iter().map(|v| v.y).sum();
        Point2D::new(sum_x / 5.0, sum_y / 5.0)
    }

    /// Get the radius (average distance from center to vertices)
    pub fn radius(&self) -> f64 {
        let center = self.center();
        self.vertices
            .iter()
            .map(|v| center.distance_to(v))
            .sum::<f64>()
            / 5.0
    }
}

impl Figure for Pentagon {
    fn segments(&self) -> Vec<Segment> {
        vec![
            Segment::new(self.vertices[0], self.vertices[1]),
            Segment::new(self.vertices[1], self.vertices[2]),
            Segment::new(self.vertices[2], self.vertices[3]),
            Segment::new(self.vertices[3], self.vertices[4]),
            Segment::new(self.vertices[4], self.vertices[0]),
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
        for i in 0..5 {
            let j = (i + 1) % 5;
            area += self.vertices[i].x * self.vertices[j].y;
            area -= self.vertices[j].x * self.vertices[i].y;
        }
        (area / 2.0).abs()
    }

    fn descriptor(&self) -> String {
        format!("polygon:sides=5:r={:.6}", self.radius())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_pentagon_creation() {
        let pentagon = Pentagon::new(Point2D::new(0.0, 0.0), 5.0);
        assert!((pentagon.radius() - 5.0).abs() < 1e-10);
    }

    #[test]
    fn test_pentagon_segments() {
        let pentagon = Pentagon::new(Point2D::new(0.0, 0.0), 3.0);
        let segments = pentagon.segments();
        assert_eq!(segments.len(), 5);
    }

    #[test]
    fn test_pentagon_vertices() {
        let pentagon = Pentagon::new(Point2D::new(0.0, 0.0), 1.0);
        assert_eq!(pentagon.vertices.len(), 5);
        let center = pentagon.center();
        for v in pentagon.vertices {
            let dist = v.distance_to(&center);
            assert!((dist - 1.0).abs() < 1e-10);
        }
    }

    #[test]
    fn test_pentagon_bounding_box() {
        let pentagon = Pentagon::new(Point2D::new(0.0, 0.0), 2.0);
        let bbox = pentagon.bounding_box();
        assert!(bbox.width() > 0.0);
        assert!(bbox.height() > 0.0);
    }

    #[test]
    fn test_pentagon_translate() {
        let mut pentagon = Pentagon::new(Point2D::new(0.0, 0.0), 2.0);
        let transform = Transform::translate(3.0, 4.0);
        pentagon.apply_transform(&transform);
        let center = pentagon.center();
        assert!((center.x - 3.0).abs() < 1e-10);
        assert!((center.y - 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_pentagon_area() {
        let pentagon = Pentagon::new(Point2D::new(0.0, 0.0), 2.0);
        assert!(pentagon.area() > 0.0);
    }

    #[test]
    fn test_pentagon_scale() {
        let mut pentagon = Pentagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = pentagon.area();
        let transform = Transform::scale(2.0, 2.0);
        pentagon.apply_transform(&transform);
        assert!((pentagon.area() - original_area * 4.0).abs() < 1e-9);
    }

    #[test]
    fn test_pentagon_rotate() {
        let mut pentagon = Pentagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = pentagon.area();
        let transform = Transform::rotate(PI / 5.0);
        pentagon.apply_transform(&transform);
        assert!((pentagon.area() - original_area).abs() < 1e-10);
    }

    #[test]
    fn test_pentagon_mirror_x() {
        let mut pentagon = Pentagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = pentagon.area();
        let transform = Transform::mirror_x();
        pentagon.apply_transform(&transform);
        assert!((pentagon.area() - original_area).abs() < 1e-10);
    }

    #[test]
    fn test_pentagon_shear() {
        let mut pentagon = Pentagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = pentagon.area();
        let transform = Transform::shear(0.5, 0.0);
        pentagon.apply_transform(&transform);
        assert!((pentagon.area() - original_area).abs() < 1e-10);
    }
}
