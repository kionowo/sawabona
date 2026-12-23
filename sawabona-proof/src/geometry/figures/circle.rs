//! Circle figure

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;

/// Circle figure with center and radius
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Circle {
    pub center: Point2D,
    pub radius: f64,
}

impl Circle {
    /// Create a new circle
    pub fn new(center: Point2D, radius: f64) -> Self {
        Circle { center, radius }
    }

    /// Generate points on the circle perimeter
    fn perimeter_points(&self, num_points: usize) -> Vec<Point2D> {
        (0..num_points)
            .map(|i| {
                let angle = 2.0 * PI * i as f64 / num_points as f64;
                Point2D::new(
                    self.center.x + self.radius * angle.cos(),
                    self.center.y + self.radius * angle.sin(),
                )
            })
            .collect()
    }

    /// Compute radius from transformed perimeter points
    #[allow(dead_code)]
    fn compute_radius_from_points(center: Point2D, points: &[Point2D]) -> f64 {
        if points.is_empty() {
            return 0.0;
        }
        points.iter().map(|p| center.distance_to(p)).sum::<f64>() / points.len() as f64
    }
}

impl Figure for Circle {
    fn segments(&self) -> Vec<Segment> {
        let points = self.perimeter_points(32);
        points
            .windows(2)
            .map(|w| Segment::new(w[0], w[1]))
            .chain(std::iter::once(Segment::new(
                points[points.len() - 1],
                points[0],
            )))
            .collect()
    }

    fn segments_seeded(&self, params: &super::GeoParams) -> Vec<Segment> {
        // Secret-derived sampling count (clamped to a narrow band around 32) and
        // a phase rotation of the starting angle. Topology is unchanged: a
        // closed ring of `n >= GEO_SAMPLING_MIN` chords.
        let n = params.sampling_count as usize;
        let points: Vec<Point2D> = (0..n)
            .map(|i| {
                let angle = 2.0 * PI * i as f64 / n as f64 + params.phase_offset;
                Point2D::new(
                    self.center.x + self.radius * angle.cos(),
                    self.center.y + self.radius * angle.sin(),
                )
            })
            .collect();
        let mut segments: Vec<Segment> = points
            .windows(2)
            .map(|w| Segment::new(w[0], w[1]))
            .chain(std::iter::once(Segment::new(points[n - 1], points[0])))
            .collect();
        if params.stroke_reverse {
            segments.reverse();
        }
        segments
    }

    fn apply_transform(&mut self, transform: &Transform) {
        // Transform the center
        let old_center = self.center;
        self.center = transform.apply_point(&self.center);

        // Transform two points on the circle to determine the new radius
        // Use points at (center + radius, center) and (center, center + radius)
        let p1 = Point2D::new(old_center.x + self.radius, old_center.y);
        let p2 = Point2D::new(old_center.x, old_center.y + self.radius);

        let tp1 = transform.apply_point(&p1);
        let tp2 = transform.apply_point(&p2);

        let r1 = self.center.distance_to(&tp1);
        let r2 = self.center.distance_to(&tp2);

        // Use the maximum radius (for non-uniform transforms)
        self.radius = r1.max(r2);
    }

    fn bounding_box(&self) -> BoundingBox {
        BoundingBox::new(
            self.center.x - self.radius,
            self.center.y - self.radius,
            self.center.x + self.radius,
            self.center.y + self.radius,
        )
    }

    fn area(&self) -> f64 {
        PI * self.radius * self.radius
    }

    fn perimeter(&self) -> f64 {
        2.0 * PI * self.radius
    }

    fn descriptor(&self) -> String {
        format!("circle:r={:.6}", self.radius)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_circle_creation() {
        let circle = Circle::new(Point2D::new(0.0, 0.0), 5.0);
        assert_eq!(circle.radius, 5.0);
    }

    #[test]
    fn test_circle_area() {
        let circle = Circle::new(Point2D::new(0.0, 0.0), 2.0);
        assert!((circle.area() - 4.0 * PI).abs() < 1e-10);
    }

    #[test]
    fn test_circle_perimeter() {
        let circle = Circle::new(Point2D::new(0.0, 0.0), 3.0);
        assert!((circle.perimeter() - 6.0 * PI).abs() < 1e-10);
    }

    #[test]
    fn test_circle_segments() {
        let circle = Circle::new(Point2D::new(0.0, 0.0), 1.0);
        let segments = circle.segments();
        assert_eq!(segments.len(), 32);
    }

    #[test]
    fn test_circle_bounding_box() {
        let circle = Circle::new(Point2D::new(1.0, 2.0), 3.0);
        let bbox = circle.bounding_box();
        assert_eq!(bbox.min_x, -2.0);
        assert_eq!(bbox.max_x, 4.0);
        assert_eq!(bbox.min_y, -1.0);
        assert_eq!(bbox.max_y, 5.0);
    }

    #[test]
    fn test_circle_translate() {
        let mut circle = Circle::new(Point2D::new(0.0, 0.0), 2.0);
        let transform = Transform::translate(3.0, 4.0);
        circle.apply_transform(&transform);
        assert_eq!(circle.center, Point2D::new(3.0, 4.0));
        assert!((circle.radius - 2.0).abs() < 1e-10);
    }

    #[test]
    fn test_circle_scale() {
        let mut circle = Circle::new(Point2D::new(0.0, 0.0), 2.0);
        let transform = Transform::scale(2.0, 2.0);
        circle.apply_transform(&transform);
        assert!((circle.radius - 4.0).abs() < 1e-10);
        assert!((circle.area() - 16.0 * PI).abs() < 1e-10);
    }

    #[test]
    fn test_circle_scale_non_uniform() {
        let mut circle = Circle::new(Point2D::new(0.0, 0.0), 2.0);
        let transform = Transform::scale(2.0, 3.0);
        circle.apply_transform(&transform);
        assert!(circle.radius > 2.0);
    }

    #[test]
    fn test_circle_mirror_x() {
        let mut circle = Circle::new(Point2D::new(1.0, 1.0), 2.0);
        let transform = Transform::mirror_x();
        circle.apply_transform(&transform);
        assert!((circle.radius - 2.0).abs() < 1e-10);
    }

    #[test]
    fn test_circle_shear() {
        let mut circle = Circle::new(Point2D::new(0.0, 0.0), 1.0);
        let transform = Transform::shear(0.5, 0.0);
        circle.apply_transform(&transform);
        assert!(circle.radius > 1.0);
    }
}
