//! Advanced geometric shapes: ellipses and composite figures

use super::FigureCollection;
use crate::geometry::figures::{Ellipse, Figure};
use crate::geometry::primitives::Point2D;
use serde::{Deserialize, Serialize};

/// Advanced shapes collection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdvancedShapes {
    pub ellipse_horizontal: Ellipse,
    pub ellipse_vertical: Ellipse,
    pub ellipse_narrow: Ellipse,
}

impl AdvancedShapes {
    /// Create a new advanced shapes collection with default dimensions
    pub fn new() -> Self {
        AdvancedShapes {
            ellipse_horizontal: Ellipse::new(Point2D::new(0.0, 0.0), 3.0, 1.5),
            ellipse_vertical: Ellipse::new(Point2D::new(0.0, 0.0), 1.5, 3.0),
            ellipse_narrow: Ellipse::new(Point2D::new(0.0, 0.0), 4.0, 0.8),
        }
    }

    /// Create with custom dimensions
    pub fn with_dimensions(
        h_major: f64,
        h_minor: f64,
        v_major: f64,
        v_minor: f64,
        n_major: f64,
        n_minor: f64,
    ) -> Self {
        AdvancedShapes {
            ellipse_horizontal: Ellipse::new(Point2D::new(0.0, 0.0), h_major, h_minor),
            ellipse_vertical: Ellipse::new(Point2D::new(0.0, 0.0), v_major, v_minor),
            ellipse_narrow: Ellipse::new(Point2D::new(0.0, 0.0), n_major, n_minor),
        }
    }

    /// Get all shapes as a vector
    pub fn all_shapes(&self) -> Vec<&dyn Figure> {
        vec![
            &self.ellipse_horizontal as &dyn Figure,
            &self.ellipse_vertical as &dyn Figure,
            &self.ellipse_narrow as &dyn Figure,
        ]
    }
}

impl Default for AdvancedShapes {
    fn default() -> Self {
        Self::new()
    }
}

impl FigureCollection for AdvancedShapes {
    fn figures(&self) -> Vec<Box<dyn Figure>> {
        vec![
            Box::new(self.ellipse_horizontal.clone()),
            Box::new(self.ellipse_vertical.clone()),
            Box::new(self.ellipse_narrow.clone()),
        ]
    }

    fn get_figure(&self, index: usize) -> Option<Box<dyn Figure>> {
        match index {
            0 => Some(Box::new(self.ellipse_horizontal.clone())),
            1 => Some(Box::new(self.ellipse_vertical.clone())),
            2 => Some(Box::new(self.ellipse_narrow.clone())),
            _ => None,
        }
    }

    fn count(&self) -> usize {
        3
    }

    fn name(&self) -> &str {
        "advanced_shapes"
    }
}
