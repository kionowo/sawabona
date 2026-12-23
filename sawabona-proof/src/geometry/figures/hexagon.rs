//! Hexagon figure

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;

/// Hexagon figure with six vertices (supports arbitrary transformations)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Hexagon {
    pub vertices: [Point2D; 6],
}

impl Hexagon {
    /// Create a new hexagon from center and radius
    pub fn new(center: Point2D, radius: f64) -> Self {
        let mut vertices = [Point2D::new(0.0, 0.0); 6];
        for (i, vertex) in vertices.iter_mut().enumerate() {
            let angle = 2.0 * PI * i as f64 / 6.0;
            *vertex = Point2D::new(
                center.x + radius * angle.cos(),
                center.y + radius * angle.sin(),
            );
        }
        Hexagon { vertices }
    }

    /// Get the center of the hexagon
    pub fn center(&self) -> Point2D {
        let sum_x: f64 = self.vertices.iter().map(|v| v.x).sum();
        let sum_y: f64 = self.vertices.iter().map(|v| v.y).sum();
        Point2D::new(sum_x / 6.0, sum_y / 6.0)
    }

    /// Get the radius (average distance from center to vertices)
    pub fn radius(&self) -> f64 {
        let center = self.center();
        self.vertices
            .iter()
            .map(|v| center.distance_to(v))
            .sum::<f64>()
            / 6.0
    }
}

impl Figure for Hexagon {
    fn segments(&self) -> Vec<Segment> {
        vec![
            Segment::new(self.vertices[0], self.vertices[1]),
            Segment::new(self.vertices[1], self.vertices[2]),
            Segment::new(self.vertices[2], self.vertices[3]),
            Segment::new(self.vertices[3], self.vertices[4]),
            Segment::new(self.vertices[4], self.vertices[5]),
            Segment::new(self.vertices[5], self.vertices[0]),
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
        for i in 0..6 {
            let j = (i + 1) % 6;
            area += self.vertices[i].x * self.vertices[j].y;
            area -= self.vertices[j].x * self.vertices[i].y;
        }
        (area / 2.0).abs()
    }

    fn descriptor(&self) -> String {
        format!("polygon:sides=6:r={:.6}", self.radius())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_hexagon_creation() {
        let hexagon = Hexagon::new(Point2D::new(0.0, 0.0), 5.0);
        assert!((hexagon.radius() - 5.0).abs() < 1e-10);
    }

    #[test]
    fn test_hexagon_segments() {
        let hexagon = Hexagon::new(Point2D::new(0.0, 0.0), 3.0);
        let segments = hexagon.segments();
        assert_eq!(segments.len(), 6);
    }

    #[test]
    fn test_hexagon_vertices() {
        let hexagon = Hexagon::new(Point2D::new(0.0, 0.0), 1.0);
        assert_eq!(hexagon.vertices.len(), 6);
        let center = hexagon.center();
        for v in hexagon.vertices {
            let dist = v.distance_to(&center);
            assert!((dist - 1.0).abs() < 1e-10);
        }
    }

    #[test]
    fn test_hexagon_bounding_box() {
        let hexagon = Hexagon::new(Point2D::new(0.0, 0.0), 2.0);
        let bbox = hexagon.bounding_box();
        assert!(bbox.width() > 0.0);
        assert!(bbox.height() > 0.0);
    }

    #[test]
    fn test_hexagon_translate() {
        let mut hexagon = Hexagon::new(Point2D::new(0.0, 0.0), 2.0);
        let transform = Transform::translate(3.0, 4.0);
        hexagon.apply_transform(&transform);
        let center = hexagon.center();
        assert!((center.x - 3.0).abs() < 1e-10);
        assert!((center.y - 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_hexagon_area() {
        let hexagon = Hexagon::new(Point2D::new(0.0, 0.0), 2.0);
        assert!(hexagon.area() > 0.0);
    }

    #[test]
    fn test_hexagon_scale() {
        let mut hexagon = Hexagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = hexagon.area();
        let transform = Transform::scale(2.0, 2.0);
        hexagon.apply_transform(&transform);
        assert!((hexagon.area() - original_area * 4.0).abs() < 1e-9);
    }

    #[test]
    fn test_hexagon_rotate() {
        let mut hexagon = Hexagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = hexagon.area();
        let transform = Transform::rotate(PI / 6.0);
        hexagon.apply_transform(&transform);
        assert!((hexagon.area() - original_area).abs() < 1e-10);
    }

    #[test]
    fn test_hexagon_mirror_y() {
        let mut hexagon = Hexagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = hexagon.area();
        let transform = Transform::mirror_y();
        hexagon.apply_transform(&transform);
        assert!((hexagon.area() - original_area).abs() < 1e-10);
    }

    #[test]
    fn test_hexagon_shear() {
        let mut hexagon = Hexagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = hexagon.area();
        let transform = Transform::shear(0.5, 0.0);
        hexagon.apply_transform(&transform);
        assert!((hexagon.area() - original_area).abs() < 1e-10);
    }
}
