//! Star figure — N-pointed star with alternating outer/inner vertices

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;

/// Star figure with *points* outer tips and the same number of inner concavities.
///
/// Constructed from two concentric circles: an outer radius for the tips
/// and an inner radius (default: half the outer) for the valleys.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Star {
    pub vertices: Vec<Point2D>,
    pub points: usize,
}

impl Star {
    /// Create a new star from center, outer radius, inner radius, and point count.
    pub fn new(center: Point2D, outer_radius: f64, inner_radius: f64, points: usize) -> Self {
        assert!(points >= 3, "A star must have at least 3 points");
        let total = points * 2;
        let vertices = (0..total)
            .map(|i| {
                let angle = 2.0 * PI * i as f64 / total as f64 - PI / 2.0;
                let r = if i % 2 == 0 {
                    outer_radius
                } else {
                    inner_radius
                };
                Point2D::new(center.x + r * angle.cos(), center.y + r * angle.sin())
            })
            .collect();
        Star { vertices, points }
    }

    /// Convenience: create with inner radius = outer / 2.
    pub fn with_default_inner(center: Point2D, outer_radius: f64, points: usize) -> Self {
        Self::new(center, outer_radius, outer_radius * 0.5, points)
    }

    /// Get the center of the star.
    pub fn center(&self) -> Point2D {
        let n = self.vertices.len() as f64;
        let sum_x: f64 = self.vertices.iter().map(|v| v.x).sum();
        let sum_y: f64 = self.vertices.iter().map(|v| v.y).sum();
        Point2D::new(sum_x / n, sum_y / n)
    }
}

impl Figure for Star {
    fn segments(&self) -> Vec<Segment> {
        let n = self.vertices.len();
        (0..n)
            .map(|i| Segment::new(self.vertices[i], self.vertices[(i + 1) % n]))
            .collect()
    }

    fn segments_seeded(&self, params: &super::GeoParams) -> Vec<Segment> {
        // Tighter cap: a star's alternating outer/inner ring is more sensitive
        // to vertex displacement than a convex polygon.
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
        // Shoelace formula on the full vertex ring.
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
        // Recover the two defining radii from the alternating vertex ring:
        // outer tips are the farthest vertices, inner valleys the nearest.
        let center = self.center();
        let mut outer = f64::NEG_INFINITY;
        let mut inner = f64::INFINITY;
        for v in &self.vertices {
            let d = center.distance_to(v);
            if d > outer {
                outer = d;
            }
            if d < inner {
                inner = d;
            }
        }
        format!(
            "star:points={}:outer={:.6}:inner={:.6}",
            self.points, outer, inner
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_star5() {
        let star = Star::with_default_inner(Point2D::new(0.0, 0.0), 2.0, 5);
        assert_eq!(star.vertices.len(), 10);
        assert_eq!(star.segments().len(), 10);
        assert!(star.area() > 0.0);
    }

    #[test]
    fn test_star6() {
        let star = Star::with_default_inner(Point2D::new(0.0, 0.0), 2.0, 6);
        assert_eq!(star.vertices.len(), 12);
        assert_eq!(star.segments().len(), 12);
    }

    #[test]
    fn test_star8() {
        let star = Star::with_default_inner(Point2D::new(0.0, 0.0), 3.0, 8);
        assert_eq!(star.vertices.len(), 16);
        assert!(star.area() > 0.0);
    }

    #[test]
    fn test_translate() {
        let mut star = Star::with_default_inner(Point2D::new(0.0, 0.0), 2.0, 5);
        let transform = Transform::translate(3.0, 4.0);
        star.apply_transform(&transform);
        let center = star.center();
        assert!((center.x - 3.0).abs() < 1e-10);
        assert!((center.y - 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_scale() {
        let mut star = Star::with_default_inner(Point2D::new(0.0, 0.0), 2.0, 5);
        let original_area = star.area();
        let transform = Transform::scale(2.0, 2.0);
        star.apply_transform(&transform);
        assert!((star.area() - original_area * 4.0).abs() < 1e-9);
    }

    #[test]
    fn test_rotate_preserves_area() {
        let mut star = Star::with_default_inner(Point2D::new(0.0, 0.0), 2.0, 6);
        let original_area = star.area();
        let transform = Transform::rotate(PI / 6.0);
        star.apply_transform(&transform);
        assert!((star.area() - original_area).abs() < 1e-10);
    }

    #[test]
    fn test_mirror_preserves_area() {
        let mut star = Star::with_default_inner(Point2D::new(0.0, 0.0), 2.0, 8);
        let original_area = star.area();
        let transform = Transform::mirror_y();
        star.apply_transform(&transform);
        assert!((star.area() - original_area).abs() < 1e-10);
    }
}
