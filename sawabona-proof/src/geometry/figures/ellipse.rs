//! Ellipse figure

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};
use std::f64::consts::PI;

/// Ellipse figure with center, semi-major and semi-minor axes
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Ellipse {
    pub center: Point2D,
    pub semi_major: f64,
    pub semi_minor: f64,
}

impl Ellipse {
    /// Create a new ellipse
    pub fn new(center: Point2D, semi_major: f64, semi_minor: f64) -> Self {
        Ellipse {
            center,
            semi_major,
            semi_minor,
        }
    }

    /// Generate points on the ellipse perimeter
    fn perimeter_points(&self, num_points: usize) -> Vec<Point2D> {
        (0..num_points)
            .map(|i| {
                let angle = 2.0 * PI * i as f64 / num_points as f64;
                Point2D::new(
                    self.center.x + self.semi_major * angle.cos(),
                    self.center.y + self.semi_minor * angle.sin(),
                )
            })
            .collect()
    }

    /// Approximate perimeter using Ramanujan's formula
    fn approx_perimeter(&self) -> f64 {
        let a = self.semi_major;
        let b = self.semi_minor;
        let h = ((a - b) * (a - b)) / ((a + b) * (a + b));
        PI * (a + b) * (1.0 + 3.0 * h / (10.0 + (4.0 - 3.0 * h).sqrt()))
    }
}

impl Figure for Ellipse {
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
        // Secret-derived sampling count and phase rotation, identical scheme to
        // the circle but over the two semi-axes.
        let n = params.sampling_count as usize;
        let points: Vec<Point2D> = (0..n)
            .map(|i| {
                let angle = 2.0 * PI * i as f64 / n as f64 + params.phase_offset;
                Point2D::new(
                    self.center.x + self.semi_major * angle.cos(),
                    self.center.y + self.semi_minor * angle.sin(),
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
        self.center = transform.apply_point(&self.center);
        let points = self.perimeter_points(32);
        let transformed_points: Vec<Point2D> =
            points.iter().map(|p| transform.apply_point(p)).collect();
        let min_x = transformed_points
            .iter()
            .map(|p| p.x)
            .fold(f64::INFINITY, f64::min);
        let max_x = transformed_points
            .iter()
            .map(|p| p.x)
            .fold(f64::NEG_INFINITY, f64::max);
        let min_y = transformed_points
            .iter()
            .map(|p| p.y)
            .fold(f64::INFINITY, f64::min);
        let max_y = transformed_points
            .iter()
            .map(|p| p.y)
            .fold(f64::NEG_INFINITY, f64::max);
        self.semi_major = ((max_x - min_x) / 2.0).max((max_y - min_y) / 2.0);
        self.semi_minor = ((max_x - min_x) / 2.0).min((max_y - min_y) / 2.0);
    }

    fn bounding_box(&self) -> BoundingBox {
        BoundingBox::new(
            self.center.x - self.semi_major,
            self.center.y - self.semi_minor,
            self.center.x + self.semi_major,
            self.center.y + self.semi_minor,
        )
    }

    fn area(&self) -> f64 {
        PI * self.semi_major * self.semi_minor
    }

    fn perimeter(&self) -> f64 {
        self.approx_perimeter()
    }

    fn descriptor(&self) -> String {
        format!(
            "ellipse:rx={:.6}:ry={:.6}",
            self.semi_major, self.semi_minor
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_ellipse_creation() {
        let ellipse = Ellipse::new(Point2D::new(0.0, 0.0), 5.0, 3.0);
        assert_eq!(ellipse.semi_major, 5.0);
        assert_eq!(ellipse.semi_minor, 3.0);
    }

    #[test]
    fn test_ellipse_area() {
        let ellipse = Ellipse::new(Point2D::new(0.0, 0.0), 4.0, 2.0);
        assert!((ellipse.area() - 8.0 * PI).abs() < 1e-10);
    }

    #[test]
    fn test_ellipse_segments() {
        let ellipse = Ellipse::new(Point2D::new(0.0, 0.0), 3.0, 2.0);
        let segments = ellipse.segments();
        assert_eq!(segments.len(), 32);
    }

    #[test]
    fn test_ellipse_bounding_box() {
        let ellipse = Ellipse::new(Point2D::new(1.0, 2.0), 4.0, 3.0);
        let bbox = ellipse.bounding_box();
        assert_eq!(bbox.min_x, -3.0);
        assert_eq!(bbox.max_x, 5.0);
        assert_eq!(bbox.min_y, -1.0);
        assert_eq!(bbox.max_y, 5.0);
    }

    #[test]
    fn test_ellipse_translate() {
        let mut ellipse = Ellipse::new(Point2D::new(0.0, 0.0), 3.0, 2.0);
        let transform = Transform::translate(2.0, 3.0);
        ellipse.apply_transform(&transform);
        assert_eq!(ellipse.center, Point2D::new(2.0, 3.0));
        assert!((ellipse.semi_major - 3.0).abs() < 1e-10);
        assert!((ellipse.semi_minor - 2.0).abs() < 1e-10);
    }

    #[test]
    fn test_circle_as_ellipse() {
        let ellipse = Ellipse::new(Point2D::new(0.0, 0.0), 2.0, 2.0);
        assert!((ellipse.area() - 4.0 * PI).abs() < 1e-10);
    }

    #[test]
    fn test_ellipse_scale() {
        let mut ellipse = Ellipse::new(Point2D::new(0.0, 0.0), 3.0, 2.0);
        let transform = Transform::scale(2.0, 2.0);
        ellipse.apply_transform(&transform);
        assert!((ellipse.semi_major - 6.0).abs() < 1e-10);
        assert!((ellipse.semi_minor - 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_ellipse_scale_non_uniform() {
        let mut ellipse = Ellipse::new(Point2D::new(0.0, 0.0), 3.0, 2.0);
        let transform = Transform::scale(2.0, 3.0);
        ellipse.apply_transform(&transform);
        assert!(ellipse.semi_major > 3.0);
        assert!(ellipse.semi_minor > 2.0);
    }

    #[test]
    fn test_ellipse_mirror_y() {
        let mut ellipse = Ellipse::new(Point2D::new(1.0, 1.0), 3.0, 2.0);
        let transform = Transform::mirror_y();
        ellipse.apply_transform(&transform);
        assert!((ellipse.semi_major - 3.0).abs() < 1e-10);
        assert!((ellipse.semi_minor - 2.0).abs() < 1e-10);
    }

    #[test]
    fn test_ellipse_shear() {
        let mut ellipse = Ellipse::new(Point2D::new(0.0, 0.0), 2.0, 1.0);
        let transform = Transform::shear(0.5, 0.0);
        ellipse.apply_transform(&transform);
        assert!(ellipse.semi_major > 2.0);
    }
}
