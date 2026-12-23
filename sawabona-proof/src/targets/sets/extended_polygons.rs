//! Extended regular polygons: heptagon, nonagon, decagon, dodecagon

use super::FigureCollection;
use crate::geometry::figures::{Figure, RegularPolygon};
use crate::geometry::primitives::Point2D;
use serde::{Deserialize, Serialize};

/// Extended polygons collection — regular polygons beyond the basic set.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtendedPolygons {
    pub heptagon: RegularPolygon,
    pub nonagon: RegularPolygon,
    pub decagon: RegularPolygon,
    pub dodecagon: RegularPolygon,
}

impl ExtendedPolygons {
    pub fn new() -> Self {
        let origin = Point2D::new(0.0, 0.0);
        ExtendedPolygons {
            heptagon: RegularPolygon::new(origin, 1.5, 7),
            nonagon: RegularPolygon::new(origin, 1.5, 9),
            decagon: RegularPolygon::new(origin, 1.5, 10),
            dodecagon: RegularPolygon::new(origin, 1.5, 12),
        }
    }

    pub fn with_radius(radius: f64) -> Self {
        let origin = Point2D::new(0.0, 0.0);
        ExtendedPolygons {
            heptagon: RegularPolygon::new(origin, radius, 7),
            nonagon: RegularPolygon::new(origin, radius, 9),
            decagon: RegularPolygon::new(origin, radius, 10),
            dodecagon: RegularPolygon::new(origin, radius, 12),
        }
    }
}

impl Default for ExtendedPolygons {
    fn default() -> Self {
        Self::new()
    }
}

impl FigureCollection for ExtendedPolygons {
    fn figures(&self) -> Vec<Box<dyn Figure>> {
        vec![
            Box::new(self.heptagon.clone()),
            Box::new(self.nonagon.clone()),
            Box::new(self.decagon.clone()),
            Box::new(self.dodecagon.clone()),
        ]
    }

    fn get_figure(&self, index: usize) -> Option<Box<dyn Figure>> {
        match index {
            0 => Some(Box::new(self.heptagon.clone())),
            1 => Some(Box::new(self.nonagon.clone())),
            2 => Some(Box::new(self.decagon.clone())),
            3 => Some(Box::new(self.dodecagon.clone())),
            _ => None,
        }
    }

    fn count(&self) -> usize {
        4
    }

    fn name(&self) -> &str {
        "extended_polygons"
    }
}
