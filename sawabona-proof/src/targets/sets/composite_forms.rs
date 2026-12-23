//! Composite / non-convex forms: cross, arrow, and additional ellipse variants

use super::FigureCollection;
use crate::geometry::figures::{Arrow, Cross, Ellipse, Figure};
use crate::geometry::primitives::Point2D;
use serde::{Deserialize, Serialize};

/// Composite forms collection — non-convex and compound shapes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompositeForms {
    pub cross: Cross,
    pub arrow: Arrow,
    pub ellipse_wide: Ellipse,
    pub ellipse_tilted: Ellipse,
}

impl CompositeForms {
    pub fn new() -> Self {
        let origin = Point2D::new(0.0, 0.0);
        CompositeForms {
            cross: Cross::new(origin, 2.0, 0.6),
            arrow: Arrow::new(origin, 3.0, 4.0, 0.8, 0.5),
            ellipse_wide: Ellipse::new(origin, 5.0, 1.0),
            ellipse_tilted: Ellipse::new(origin, 2.5, 1.8),
        }
    }
}

impl Default for CompositeForms {
    fn default() -> Self {
        Self::new()
    }
}

impl FigureCollection for CompositeForms {
    fn figures(&self) -> Vec<Box<dyn Figure>> {
        vec![
            Box::new(self.cross.clone()),
            Box::new(self.arrow.clone()),
            Box::new(self.ellipse_wide.clone()),
            Box::new(self.ellipse_tilted.clone()),
        ]
    }

    fn get_figure(&self, index: usize) -> Option<Box<dyn Figure>> {
        match index {
            0 => Some(Box::new(self.cross.clone())),
            1 => Some(Box::new(self.arrow.clone())),
            2 => Some(Box::new(self.ellipse_wide.clone())),
            3 => Some(Box::new(self.ellipse_tilted.clone())),
            _ => None,
        }
    }

    fn count(&self) -> usize {
        4
    }

    fn name(&self) -> &str {
        "composite_forms"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_every_figure_has_deterministic_descriptor() {
        // Every reachable figure (including Cross and Arrow) must produce a
        // stable, non-empty canonical descriptor — the contract the v2 proof
        // key folds in.
        let collection = CompositeForms::new();
        for i in 0..collection.count() {
            let figure = collection
                .get_figure(i)
                .unwrap_or_else(|| panic!("figure {i} must exist"));
            let d1 = figure.descriptor();
            let d2 = collection.get_figure(i).unwrap().descriptor();
            assert!(
                !d1.is_empty(),
                "descriptor for figure {i} must not be empty"
            );
            assert_eq!(d1, d2, "descriptor for figure {i} must be deterministic");
        }
        assert!(
            collection.get_figure(collection.count()).is_none(),
            "out-of-bounds index must yield None"
        );
    }
}
