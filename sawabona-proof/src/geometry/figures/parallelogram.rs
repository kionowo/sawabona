//! Parallelogram figure — skewed rectangle

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};

/// Parallelogram defined by center, width, height, and horizontal skew.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Parallelogram {
    pub vertices: [Point2D; 4],
}

impl Parallelogram {
    /// Create a parallelogram.  `skew` shifts the top edge horizontally.
    pub fn new(center: Point2D, width: f64, height: f64, skew: f64) -> Self {
        let hw = width / 2.0;
        let hh = height / 2.0;
        Parallelogram {
            vertices: [
                Point2D::new(center.x - hw, center.y - hh),
                Point2D::new(center.x + hw, center.y - hh),
                Point2D::new(center.x + hw + skew, center.y + hh),
                Point2D::new(center.x - hw + skew, center.y + hh),
            ],
        }
    }

    pub fn center(&self) -> Point2D {
        let sum_x: f64 = self.vertices.iter().map(|v| v.x).sum();
        let sum_y: f64 = self.vertices.iter().map(|v| v.y).sum();
        Point2D::new(sum_x / 4.0, sum_y / 4.0)
    }
}

impl Figure for Parallelogram {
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
        // Shoelace — area of a parallelogram = base * height = width * height (skew doesn't change area)
        let mut area = 0.0;
        for i in 0..4 {
            let j = (i + 1) % 4;
            area += self.vertices[i].x * self.vertices[j].y;
            area -= self.vertices[j].x * self.vertices[i].y;
        }
        (area / 2.0).abs()
    }

    fn descriptor(&self) -> String {
        // Recover the defining parameters from the vertex ring laid out in
        // `new`: v0 bottom-left, v1 bottom-right, v3 top-left.
        // width = v1.x - v0.x, height = v3.y - v0.y, skew = v3.x - v0.x.
        let width = self.vertices[1].x - self.vertices[0].x;
        let height = self.vertices[3].y - self.vertices[0].y;
        let skew = self.vertices[3].x - self.vertices[0].x;
        format!(
            "parallelogram:w={:.6}:h={:.6}:skew={:.6}",
            width, height, skew
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_parallelogram_area() {
        // width=4, height=3, skew doesn't change area → 12
        let p = Parallelogram::new(Point2D::new(0.0, 0.0), 4.0, 3.0, 1.0);
        assert!((p.area() - 12.0).abs() < 1e-10);
    }

    #[test]
    fn test_segments() {
        let p = Parallelogram::new(Point2D::new(0.0, 0.0), 3.0, 2.0, 0.5);
        assert_eq!(p.segments().len(), 4);
    }

    #[test]
    fn test_translate() {
        let mut p = Parallelogram::new(Point2D::new(0.0, 0.0), 3.0, 2.0, 0.5);
        let transform = Transform::translate(5.0, 6.0);
        p.apply_transform(&transform);
        let center = p.center();
        assert!((center.x - 5.25).abs() < 1e-10); // skew shifts center slightly
        assert!((center.y - 6.0).abs() < 1e-10);
    }

    #[test]
    fn test_scale() {
        let mut p = Parallelogram::new(Point2D::new(0.0, 0.0), 3.0, 2.0, 0.5);
        let original_area = p.area();
        let transform = Transform::scale(2.0, 2.0);
        p.apply_transform(&transform);
        assert!((p.area() - original_area * 4.0).abs() < 1e-9);
    }

    #[test]
    fn test_rotate_preserves_area() {
        let mut p = Parallelogram::new(Point2D::new(0.0, 0.0), 3.0, 2.0, 0.5);
        let original_area = p.area();
        let transform = Transform::rotate(PI / 4.0);
        p.apply_transform(&transform);
        assert!((p.area() - original_area).abs() < 1e-10);
    }
}
