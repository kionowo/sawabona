//! Octagon figure

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;

/// Octagon figure with eight vertices (supports arbitrary transformations)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Octagon {
    pub vertices: [Point2D; 8],
}

impl Octagon {
    /// Create a new octagon from center and radius
    pub fn new(center: Point2D, radius: f64) -> Self {
        let mut vertices = [Point2D::new(0.0, 0.0); 8];
        for (i, vertex) in vertices.iter_mut().enumerate() {
            let angle = 2.0 * PI * i as f64 / 8.0;
            *vertex = Point2D::new(
                center.x + radius * angle.cos(),
                center.y + radius * angle.sin(),
            );
        }
        Octagon { vertices }
    }

    /// Get the center of the octagon
    pub fn center(&self) -> Point2D {
        let sum_x: f64 = self.vertices.iter().map(|v| v.x).sum();
        let sum_y: f64 = self.vertices.iter().map(|v| v.y).sum();
        Point2D::new(sum_x / 8.0, sum_y / 8.0)
    }

    /// Get the radius (average distance from center to vertices)
    pub fn radius(&self) -> f64 {
        let center = self.center();
        self.vertices
            .iter()
            .map(|v| center.distance_to(v))
            .sum::<f64>()
            / 8.0
    }
}

impl Figure for Octagon {
    fn segments(&self) -> Vec<Segment> {
        vec![
            Segment::new(self.vertices[0], self.vertices[1]),
            Segment::new(self.vertices[1], self.vertices[2]),
            Segment::new(self.vertices[2], self.vertices[3]),
            Segment::new(self.vertices[3], self.vertices[4]),
            Segment::new(self.vertices[4], self.vertices[5]),
            Segment::new(self.vertices[5], self.vertices[6]),
            Segment::new(self.vertices[6], self.vertices[7]),
            Segment::new(self.vertices[7], self.vertices[0]),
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
        for i in 0..8 {
            let j = (i + 1) % 8;
            area += self.vertices[i].x * self.vertices[j].y;
            area -= self.vertices[j].x * self.vertices[i].y;
        }
        (area / 2.0).abs()
    }

    fn descriptor(&self) -> String {
        format!("polygon:sides=8:r={:.6}", self.radius())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_octagon_creation() {
        let octagon = Octagon::new(Point2D::new(0.0, 0.0), 5.0);
        assert!((octagon.radius() - 5.0).abs() < 1e-10);
    }

    #[test]
    fn test_octagon_segments() {
        let octagon = Octagon::new(Point2D::new(0.0, 0.0), 3.0);
        let segments = octagon.segments();
        assert_eq!(segments.len(), 8);
    }

    #[test]
    fn test_octagon_vertices() {
        let octagon = Octagon::new(Point2D::new(0.0, 0.0), 1.0);
        assert_eq!(octagon.vertices.len(), 8);
        let center = octagon.center();
        for v in octagon.vertices {
            let dist = v.distance_to(&center);
            assert!((dist - 1.0).abs() < 1e-10);
        }
    }

    #[test]
    fn test_octagon_bounding_box() {
        let octagon = Octagon::new(Point2D::new(0.0, 0.0), 2.0);
        let bbox = octagon.bounding_box();
        assert!(bbox.width() > 0.0);
        assert!(bbox.height() > 0.0);
    }

    #[test]
    fn test_octagon_translate() {
        let mut octagon = Octagon::new(Point2D::new(0.0, 0.0), 2.0);
        let transform = Transform::translate(3.0, 4.0);
        octagon.apply_transform(&transform);
        let center = octagon.center();
        assert!((center.x - 3.0).abs() < 1e-10);
        assert!((center.y - 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_octagon_area() {
        let octagon = Octagon::new(Point2D::new(0.0, 0.0), 2.0);
        assert!(octagon.area() > 0.0);
    }

    #[test]
    fn test_octagon_scale() {
        let mut octagon = Octagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = octagon.area();
        let transform = Transform::scale(2.0, 2.0);
        octagon.apply_transform(&transform);
        assert!((octagon.area() - original_area * 4.0).abs() < 1e-9);
    }

    #[test]
    fn test_octagon_rotate() {
        let mut octagon = Octagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = octagon.area();
        let transform = Transform::rotate(PI / 8.0);
        octagon.apply_transform(&transform);
        assert!((octagon.area() - original_area).abs() < 1e-10);
    }

    #[test]
    fn test_octagon_mirror_y() {
        let mut octagon = Octagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = octagon.area();
        let transform = Transform::mirror_y();
        octagon.apply_transform(&transform);
        assert!((octagon.area() - original_area).abs() < 1e-10);
    }

    #[test]
    fn test_octagon_shear() {
        let mut octagon = Octagon::new(Point2D::new(0.0, 0.0), 2.0);
        let original_area = octagon.area();
        let transform = Transform::shear(0.5, 0.0);
        octagon.apply_transform(&transform);
        assert!((octagon.area() - original_area).abs() < 1e-10);
    }
}
