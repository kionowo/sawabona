//! Basic geometric shapes: circles, squares, triangles, rectangles

use super::FigureCollection;
use crate::geometry::figures::{Circle, Figure, Rectangle, Square, Triangle};
use crate::geometry::primitives::Point2D;
use serde::{Deserialize, Serialize};

/// Basic shapes collection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BasicShapes {
    pub circle: Circle,
    pub square: Square,
    pub triangle: Triangle,
    pub rectangle: Rectangle,
}

impl BasicShapes {
    /// Create a new basic shapes collection with default dimensions
    pub fn new() -> Self {
        BasicShapes {
            circle: Circle::new(Point2D::new(0.0, 0.0), 1.0),
            square: Square::new(Point2D::new(0.0, 0.0), 2.0),
            triangle: Triangle::new(
                Point2D::new(0.0, 2.0),
                Point2D::new(-2.0, -2.0),
                Point2D::new(2.0, -2.0),
            ),
            rectangle: Rectangle::new(Point2D::new(0.0, 0.0), 3.0, 2.0),
        }
    }

    /// Create with custom dimensions
    pub fn with_dimensions(
        circle_radius: f64,
        square_side: f64,
        rect_width: f64,
        rect_height: f64,
    ) -> Self {
        BasicShapes {
            circle: Circle::new(Point2D::new(0.0, 0.0), circle_radius),
            square: Square::new(Point2D::new(0.0, 0.0), square_side),
            triangle: Triangle::new(
                Point2D::new(0.0, square_side),
                Point2D::new(-square_side, -square_side),
                Point2D::new(square_side, -square_side),
            ),
            rectangle: Rectangle::new(Point2D::new(0.0, 0.0), rect_width, rect_height),
        }
    }

    /// Get all shapes as a vector
    pub fn all_shapes(&self) -> Vec<&dyn Figure> {
        vec![
            &self.circle as &dyn Figure,
            &self.square as &dyn Figure,
            &self.triangle as &dyn Figure,
            &self.rectangle as &dyn Figure,
        ]
    }
}

impl Default for BasicShapes {
    fn default() -> Self {
        Self::new()
    }
}

impl FigureCollection for BasicShapes {
    fn figures(&self) -> Vec<Box<dyn Figure>> {
        vec![
            Box::new(self.circle.clone()),
            Box::new(self.square.clone()),
            Box::new(self.triangle.clone()),
            Box::new(self.rectangle.clone()),
        ]
    }

    fn get_figure(&self, index: usize) -> Option<Box<dyn Figure>> {
        match index {
            0 => Some(Box::new(self.circle.clone())),
            1 => Some(Box::new(self.square.clone())),
            2 => Some(Box::new(self.triangle.clone())),
            3 => Some(Box::new(self.rectangle.clone())),
            _ => None,
        }
    }

    fn count(&self) -> usize {
        4
    }

    fn name(&self) -> &str {
        "basic_shapes"
    }
}
