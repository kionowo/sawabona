//! Quadrilateral variants: rhombus, trapezoid, parallelogram

use super::FigureCollection;
use crate::geometry::figures::{Figure, Parallelogram, Rhombus, Trapezoid};
use crate::geometry::primitives::Point2D;
use serde::{Deserialize, Serialize};

/// Quadrilaterals collection — non-regular four-sided figures.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Quadrilaterals {
    pub rhombus: Rhombus,
    pub trapezoid: Trapezoid,
    pub parallelogram: Parallelogram,
}

impl Quadrilaterals {
    pub fn new() -> Self {
        let origin = Point2D::new(0.0, 0.0);
        Quadrilaterals {
            rhombus: Rhombus::new(origin, 2.0, 1.5),
            trapezoid: Trapezoid::new(origin, 1.0, 2.0, 2.0),
            parallelogram: Parallelogram::new(origin, 3.0, 2.0, 0.8),
        }
    }
}

impl Default for Quadrilaterals {
    fn default() -> Self {
        Self::new()
    }
}

impl FigureCollection for Quadrilaterals {
    fn figures(&self) -> Vec<Box<dyn Figure>> {
        vec![
            Box::new(self.rhombus.clone()),
            Box::new(self.trapezoid.clone()),
            Box::new(self.parallelogram.clone()),
        ]
    }

    fn get_figure(&self, index: usize) -> Option<Box<dyn Figure>> {
        match index {
            0 => Some(Box::new(self.rhombus.clone())),
            1 => Some(Box::new(self.trapezoid.clone())),
            2 => Some(Box::new(self.parallelogram.clone())),
            _ => None,
        }
    }

    fn count(&self) -> usize {
        3
    }

    fn name(&self) -> &str {
        "quadrilaterals"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_every_figure_has_deterministic_descriptor() {
        // Every reachable figure (including Parallelogram) must produce a
        // stable, non-empty canonical descriptor — the contract the v2 proof
        // key folds in.
        let collection = Quadrilaterals::new();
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
