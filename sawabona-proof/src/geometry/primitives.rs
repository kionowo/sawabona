//! Geometric primitives: points, segments, and paths

use nalgebra::{Point2, Point3};
use serde::{Deserialize, Serialize};

/// 2D point in Cartesian space
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Point2D {
    pub x: f64,
    pub y: f64,
}

impl Point2D {
    /// Create a new 2D point
    pub fn new(x: f64, y: f64) -> Self {
        Point2D { x, y }
    }

    /// Convert to nalgebra Point2
    pub fn to_nalgebra(&self) -> Point2<f64> {
        Point2::new(self.x, self.y)
    }

    /// Distance to another point
    pub fn distance_to(&self, other: &Point2D) -> f64 {
        ((self.x - other.x).powi(2) + (self.y - other.y).powi(2)).sqrt()
    }

    /// Midpoint between two points
    pub fn midpoint(&self, other: &Point2D) -> Point2D {
        Point2D {
            x: (self.x + other.x) / 2.0,
            y: (self.y + other.y) / 2.0,
        }
    }
}

/// 3D point in Cartesian space
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Point3D {
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

impl Point3D {
    /// Create a new 3D point
    pub fn new(x: f64, y: f64, z: f64) -> Self {
        Point3D { x, y, z }
    }

    /// Convert to nalgebra Point3
    pub fn to_nalgebra(&self) -> Point3<f64> {
        Point3::new(self.x, self.y, self.z)
    }

    /// Distance to another point
    pub fn distance_to(&self, other: &Point3D) -> f64 {
        ((self.x - other.x).powi(2) + (self.y - other.y).powi(2) + (self.z - other.z).powi(2))
            .sqrt()
    }
}

/// Line segment between two 2D points
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Segment {
    pub start: Point2D,
    pub end: Point2D,
}

impl Segment {
    /// Create a new segment
    pub fn new(start: Point2D, end: Point2D) -> Self {
        Segment { start, end }
    }

    /// Length of the segment
    pub fn length(&self) -> f64 {
        self.start.distance_to(&self.end)
    }

    /// Midpoint of the segment
    pub fn midpoint(&self) -> Point2D {
        self.start.midpoint(&self.end)
    }

    /// Angle in radians from horizontal
    pub fn angle(&self) -> f64 {
        (self.end.y - self.start.y).atan2(self.end.x - self.start.x)
    }
}

/// Path composed of multiple segments
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Path {
    pub points: Vec<Point2D>,
}

impl Path {
    /// Create a new path from points
    pub fn new(points: Vec<Point2D>) -> Self {
        Path { points }
    }

    /// Get segments from consecutive points
    pub fn segments(&self) -> Vec<Segment> {
        self.points
            .windows(2)
            .map(|w| Segment::new(w[0], w[1]))
            .collect()
    }

    /// Total length of the path
    pub fn length(&self) -> f64 {
        self.segments().iter().map(|s| s.length()).sum()
    }

    /// Check if path is closed (first and last points are the same)
    pub fn is_closed(&self) -> bool {
        !self.points.is_empty() && self.points[0] == self.points[self.points.len() - 1]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_point2d_distance() {
        let p1 = Point2D::new(0.0, 0.0);
        let p2 = Point2D::new(3.0, 4.0);
        assert_eq!(p1.distance_to(&p2), 5.0);
    }

    #[test]
    fn test_point2d_midpoint() {
        let p1 = Point2D::new(0.0, 0.0);
        let p2 = Point2D::new(4.0, 4.0);
        let mid = p1.midpoint(&p2);
        assert_eq!(mid.x, 2.0);
        assert_eq!(mid.y, 2.0);
    }

    #[test]
    fn test_segment_length() {
        let seg = Segment::new(Point2D::new(0.0, 0.0), Point2D::new(3.0, 4.0));
        assert_eq!(seg.length(), 5.0);
    }

    #[test]
    fn test_path_length() {
        let path = Path::new(vec![
            Point2D::new(0.0, 0.0),
            Point2D::new(3.0, 0.0),
            Point2D::new(3.0, 4.0),
        ]);
        assert_eq!(path.length(), 7.0);
    }
}
