//! Regular polygons: pentagons, hexagons, octagons

use super::FigureCollection;
use crate::geometry::figures::{Figure, Hexagon, Octagon, Pentagon};
use crate::geometry::primitives::Point2D;
use serde::{Deserialize, Serialize};

/// Polygons collection
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Polygons {
    pub pentagon: Pentagon,
    pub hexagon: Hexagon,
    pub octagon: Octagon,
}

impl Polygons {
    /// Create a new polygons collection with default dimensions
    pub fn new() -> Self {
        Polygons {
            pentagon: Pentagon::new(Point2D::new(0.0, 0.0), 1.5),
            hexagon: Hexagon::new(Point2D::new(0.0, 0.0), 1.5),
            octagon: Octagon::new(Point2D::new(0.0, 0.0), 1.5),
        }
    }

    /// Create with custom radius
    pub fn with_radius(radius: f64) -> Self {
        Polygons {
            pentagon: Pentagon::new(Point2D::new(0.0, 0.0), radius),
            hexagon: Hexagon::new(Point2D::new(0.0, 0.0), radius),
            octagon: Octagon::new(Point2D::new(0.0, 0.0), radius),
        }
    }

    /// Get all polygons as a vector
    pub fn all_polygons(&self) -> Vec<&dyn Figure> {
        vec![
            &self.pentagon as &dyn Figure,
            &self.hexagon as &dyn Figure,
            &self.octagon as &dyn Figure,
        ]
    }
}

impl Default for Polygons {
    fn default() -> Self {
        Self::new()
    }
}

impl FigureCollection for Polygons {
    fn figures(&self) -> Vec<Box<dyn Figure>> {
        vec![
            Box::new(self.pentagon.clone()),
            Box::new(self.hexagon.clone()),
            Box::new(self.octagon.clone()),
        ]
    }

    fn get_figure(&self, index: usize) -> Option<Box<dyn Figure>> {
        match index {
            0 => Some(Box::new(self.pentagon.clone())),
            1 => Some(Box::new(self.hexagon.clone())),
            2 => Some(Box::new(self.octagon.clone())),
            _ => None,
        }
    }

    fn count(&self) -> usize {
        3
    }

    fn name(&self) -> &str {
        "polygons"
    }
}
