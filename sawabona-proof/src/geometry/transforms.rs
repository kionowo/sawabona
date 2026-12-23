//! Geometric transformations: rotation, translation, scaling, mirroring, shearing

use nalgebra::Matrix3;
use serde::{Deserialize, Serialize};
#[allow(unused_imports)]
use std::f64::consts::PI;

use super::primitives::{Point2D, Segment};

/// Affine transformation matrix for 2D operations using nalgebra
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Transform {
    matrix: Matrix3<f64>,
}

impl Transform {
    /// Identity transformation (no change)
    pub fn identity() -> Self {
        Transform {
            matrix: Matrix3::identity(),
        }
    }

    /// Rotation by angle in radians
    pub fn rotate(angle: f64) -> Self {
        let cos = angle.cos();
        let sin = angle.sin();
        Transform {
            matrix: Matrix3::new(cos, -sin, 0.0, sin, cos, 0.0, 0.0, 0.0, 1.0),
        }
    }

    /// Translation by (dx, dy)
    pub fn translate(dx: f64, dy: f64) -> Self {
        Transform {
            matrix: Matrix3::new(1.0, 0.0, dx, 0.0, 1.0, dy, 0.0, 0.0, 1.0),
        }
    }

    /// Scaling by (sx, sy)
    pub fn scale(sx: f64, sy: f64) -> Self {
        Transform {
            matrix: Matrix3::new(sx, 0.0, 0.0, 0.0, sy, 0.0, 0.0, 0.0, 1.0),
        }
    }

    /// Mirror across X axis
    pub fn mirror_x() -> Self {
        Transform {
            matrix: Matrix3::new(1.0, 0.0, 0.0, 0.0, -1.0, 0.0, 0.0, 0.0, 1.0),
        }
    }

    /// Mirror across Y axis
    pub fn mirror_y() -> Self {
        Transform {
            matrix: Matrix3::new(-1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0),
        }
    }

    /// Shear transformation
    pub fn shear(shx: f64, shy: f64) -> Self {
        Transform {
            matrix: Matrix3::new(1.0, shx, 0.0, shy, 1.0, 0.0, 0.0, 0.0, 1.0),
        }
    }

    /// Compose two transformations
    pub fn compose(&self, other: &Transform) -> Self {
        Transform {
            matrix: self.matrix * other.matrix,
        }
    }

    /// Apply transformation to a point
    pub fn apply_point(&self, point: &Point2D) -> Point2D {
        let v = nalgebra::Vector3::new(point.x, point.y, 1.0);
        let result = self.matrix * v;
        Point2D::new(result.x, result.y)
    }

    /// Apply transformation to a segment
    pub fn apply_segment(&self, segment: &Segment) -> Segment {
        Segment::new(
            self.apply_point(&segment.start),
            self.apply_point(&segment.end),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity() {
        let t = Transform::identity();
        let p = Point2D::new(5.0, 3.0);
        let result = t.apply_point(&p);
        assert_eq!(result, p);
    }

    #[test]
    fn test_translate() {
        let t = Transform::translate(2.0, 3.0);
        let p = Point2D::new(1.0, 1.0);
        let result = t.apply_point(&p);
        assert_eq!(result, Point2D::new(3.0, 4.0));
    }

    #[test]
    fn test_scale() {
        let t = Transform::scale(2.0, 3.0);
        let p = Point2D::new(2.0, 2.0);
        let result = t.apply_point(&p);
        assert_eq!(result, Point2D::new(4.0, 6.0));
    }

    #[test]
    fn test_rotate_90() {
        let t = Transform::rotate(PI / 2.0);
        let p = Point2D::new(1.0, 0.0);
        let result = t.apply_point(&p);
        assert!((result.x).abs() < 1e-10);
        assert!((result.y - 1.0).abs() < 1e-10);
    }

    #[test]
    fn test_mirror_x() {
        let t = Transform::mirror_x();
        let p = Point2D::new(2.0, 3.0);
        let result = t.apply_point(&p);
        assert_eq!(result, Point2D::new(2.0, -3.0));
    }

    #[test]
    fn test_mirror_y() {
        let t = Transform::mirror_y();
        let p = Point2D::new(2.0, 3.0);
        let result = t.apply_point(&p);
        assert_eq!(result, Point2D::new(-2.0, 3.0));
    }

    #[test]
    fn test_mirror_y_segment() {
        let t = Transform::mirror_y();
        let seg = Segment::new(Point2D::new(1.0, 2.0), Point2D::new(3.0, 4.0));
        let result = t.apply_segment(&seg);
        assert_eq!(result.start, Point2D::new(-1.0, 2.0));
        assert_eq!(result.end, Point2D::new(-3.0, 4.0));
    }

    #[test]
    fn test_shear() {
        let t = Transform::shear(1.0, 0.0);
        let p = Point2D::new(1.0, 2.0);
        let result = t.apply_point(&p);
        assert_eq!(result, Point2D::new(3.0, 2.0));
    }

    #[test]
    fn test_shear_segment() {
        let t = Transform::shear(0.5, 0.0);
        let seg = Segment::new(Point2D::new(0.0, 0.0), Point2D::new(0.0, 2.0));
        let result = t.apply_segment(&seg);
        assert_eq!(result.start, Point2D::new(0.0, 0.0));
        assert_eq!(result.end, Point2D::new(1.0, 2.0));
    }

    #[test]
    fn test_compose() {
        let t1 = Transform::translate(1.0, 0.0);
        let t2 = Transform::translate(2.0, 0.0);
        let composed = t1.compose(&t2);
        let p = Point2D::new(0.0, 0.0);
        let result = composed.apply_point(&p);
        assert_eq!(result, Point2D::new(3.0, 0.0));
    }

    #[test]
    fn test_compose_rotate_translate() {
        let rotate = Transform::rotate(PI / 2.0);
        let translate = Transform::translate(1.0, 0.0);
        // compose applies right operand first, so translate.compose(&rotate) means rotate then translate
        let composed = translate.compose(&rotate);
        let p = Point2D::new(1.0, 0.0);
        let result = composed.apply_point(&p);
        // Expected: (1,0) -> rotate by π/2 -> (0,1) -> translate by (1,0) -> (1,1)
        assert!((result.x - 1.0).abs() < 1e-10);
        assert!((result.y - 1.0).abs() < 1e-10);
    }

    #[test]
    fn test_scale_segment() {
        let t = Transform::scale(2.0, 3.0);
        let seg = Segment::new(Point2D::new(1.0, 1.0), Point2D::new(2.0, 2.0));
        let result = t.apply_segment(&seg);
        assert_eq!(result.start, Point2D::new(2.0, 3.0));
        assert_eq!(result.end, Point2D::new(4.0, 6.0));
    }
}
