//! Star figure collections: 5-pointed, 6-pointed, 8-pointed stars

use super::FigureCollection;
use crate::geometry::figures::{Figure, Star};
use crate::geometry::primitives::Point2D;
use serde::{Deserialize, Serialize};

/// Stars collection — star polygons with varying point counts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stars {
    pub star5: Star,
    pub star6: Star,
    pub star8: Star,
}

impl Stars {
    pub fn new() -> Self {
        let origin = Point2D::new(0.0, 0.0);
        Stars {
            star5: Star::with_default_inner(origin, 2.0, 5),
            star6: Star::with_default_inner(origin, 2.0, 6),
            star8: Star::with_default_inner(origin, 2.0, 8),
        }
    }

    pub fn with_radius(outer_radius: f64) -> Self {
        let origin = Point2D::new(0.0, 0.0);
        Stars {
            star5: Star::with_default_inner(origin, outer_radius, 5),
            star6: Star::with_default_inner(origin, outer_radius, 6),
            star8: Star::with_default_inner(origin, outer_radius, 8),
        }
    }
}

impl Default for Stars {
    fn default() -> Self {
        Self::new()
    }
}

impl FigureCollection for Stars {
    fn figures(&self) -> Vec<Box<dyn Figure>> {
        vec![
            Box::new(self.star5.clone()),
            Box::new(self.star6.clone()),
            Box::new(self.star8.clone()),
        ]
    }

    fn get_figure(&self, index: usize) -> Option<Box<dyn Figure>> {
        match index {
            0 => Some(Box::new(self.star5.clone())),
            1 => Some(Box::new(self.star6.clone())),
            2 => Some(Box::new(self.star8.clone())),
            _ => None,
        }
    }

    fn count(&self) -> usize {
        3
    }

    fn name(&self) -> &str {
        "stars"
    }
}
