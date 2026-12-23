//! Arrow / chevron figure

use super::{BoundingBox, Figure};
use crate::geometry::primitives::{Point2D, Segment};
use crate::geometry::transforms::Transform;
use serde::{Deserialize, Serialize};

/// Arrow (chevron) shape pointing upward, defined by 7 vertices.
///
/// ```text
///        *          (tip)
///       / \
///      /   \
///     /     \
///    *       *      (wing tips)
///     \     /
///      *   *        (inner notch)
///      |   |
///      *---*        (tail)
/// ```
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Arrow {
    pub vertices: Vec<Point2D>,
}

impl Arrow {
    /// Create an arrow centred at `center`.
    /// `width` is the full wingspan, `height` is the total height,
    /// `shaft_width` is the width of the tail shaft,
    /// `head_fraction` is how much of the height the arrowhead occupies (0..1).
    pub fn new(
        center: Point2D,
        width: f64,
        height: f64,
        shaft_width: f64,
        head_fraction: f64,
    ) -> Self {
        let hw = width / 2.0;
        let hh = height / 2.0;
        let sw = shaft_width / 2.0;
        let head_h = height * head_fraction;
        let notch_y = center.y + hh - head_h; // where arrowhead meets shaft

        Arrow {
            vertices: vec![
                Point2D::new(center.x, center.y + hh),      // 0 tip
                Point2D::new(center.x + hw, notch_y),       // 1 right wing
                Point2D::new(center.x + sw, notch_y),       // 2 right notch
                Point2D::new(center.x + sw, center.y - hh), // 3 bottom-right
                Point2D::new(center.x - sw, center.y - hh), // 4 bottom-left
                Point2D::new(center.x - sw, notch_y),       // 5 left notch
                Point2D::new(center.x - hw, notch_y),       // 6 left wing
            ],
        }
    }

    pub fn center(&self) -> Point2D {
        let n = self.vertices.len() as f64;
        let sum_x: f64 = self.vertices.iter().map(|v| v.x).sum();
        let sum_y: f64 = self.vertices.iter().map(|v| v.y).sum();
        Point2D::new(sum_x / n, sum_y / n)
    }
}

impl Figure for Arrow {
    fn segments(&self) -> Vec<Segment> {
        let n = self.vertices.len();
        (0..n)
            .map(|i| Segment::new(self.vertices[i], self.vertices[(i + 1) % n]))
            .collect()
    }

    fn segments_seeded(&self, params: &super::GeoParams) -> Vec<Segment> {
        // Tighter cap to preserve the chevron/arrow topology.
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
        // Recover the defining parameters from the 7-vertex ring laid out in
        // `new`: v0 tip = (cx, cy + hh), v1 right wing = (cx + hw, notch_y),
        // v3 bottom-right = (cx + sw, cy - hh), v4 bottom-left = (cx - sw, cy - hh),
        // v6 left wing = (cx - hw, notch_y).
        //   width        = v1.x - v6.x
        //   shaft_width  = v3.x - v4.x
        //   height       = v0.y - v3.y
        //   head_fraction = (v0.y - v1.y) / height
        let width = self.vertices[1].x - self.vertices[6].x;
        let shaft_width = self.vertices[3].x - self.vertices[4].x;
        let height = self.vertices[0].y - self.vertices[3].y;
        let head_fraction = if height != 0.0 {
            (self.vertices[0].y - self.vertices[1].y) / height
        } else {
            0.0
        };
        format!(
            "arrow:w={:.6}:h={:.6}:shaft={:.6}:head={:.6}",
            width, height, shaft_width, head_fraction
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn test_arrow_creation() {
        let a = Arrow::new(Point2D::new(0.0, 0.0), 4.0, 6.0, 1.0, 0.5);
        assert_eq!(a.vertices.len(), 7);
        assert_eq!(a.segments().len(), 7);
        assert!(a.area() > 0.0);
    }

    #[test]
    fn test_translate() {
        let mut a = Arrow::new(Point2D::new(0.0, 0.0), 4.0, 6.0, 1.0, 0.5);
        let orig_center = a.center();
        let transform = Transform::translate(3.0, 4.0);
        a.apply_transform(&transform);
        let new_center = a.center();
        assert!((new_center.x - orig_center.x - 3.0).abs() < 1e-10);
        assert!((new_center.y - orig_center.y - 4.0).abs() < 1e-10);
    }

    #[test]
    fn test_scale() {
        let mut a = Arrow::new(Point2D::new(0.0, 0.0), 4.0, 6.0, 1.0, 0.5);
        let original_area = a.area();
        let transform = Transform::scale(2.0, 2.0);
        a.apply_transform(&transform);
        assert!((a.area() - original_area * 4.0).abs() < 1e-9);
    }

    #[test]
    fn test_rotate_preserves_area() {
        let mut a = Arrow::new(Point2D::new(0.0, 0.0), 4.0, 6.0, 1.0, 0.5);
        let original_area = a.area();
        let transform = Transform::rotate(PI / 3.0);
        a.apply_transform(&transform);
        assert!((a.area() - original_area).abs() < 1e-10);
    }
}
