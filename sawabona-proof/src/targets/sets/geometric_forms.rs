//! Unified geometric forms collection — all 24 figures in one target set.
//!
//! Combines all 7 sub-collections into a single `FigureCollection` with
//! 24 distinct figures, matching the cardinality of Greek and Zodiac sets.

use super::{
    AdvancedShapes, BasicShapes, CompositeForms, ExtendedPolygons, FigureCollection, Polygons,
    Quadrilaterals, Stars,
};
use crate::geometry::figures::Figure;
use serde::{Deserialize, Serialize};

/// Unified geometric forms — 24 figures from 7 categories.
///
/// | Index | Figure             | Category         |
/// |-------|--------------------|------------------|
/// | 0     | Circle             | BasicShapes      |
/// | 1     | Square             | BasicShapes      |
/// | 2     | Triangle           | BasicShapes      |
/// | 3     | Rectangle          | BasicShapes      |
/// | 4     | Pentagon           | Polygons         |
/// | 5     | Hexagon            | Polygons         |
/// | 6     | Octagon            | Polygons         |
/// | 7     | Ellipse (horiz.)   | AdvancedShapes   |
/// | 8     | Ellipse (vert.)    | AdvancedShapes   |
/// | 9     | Ellipse (narrow)   | AdvancedShapes   |
/// | 10    | Heptagon           | ExtendedPolygons |
/// | 11    | Nonagon            | ExtendedPolygons |
/// | 12    | Decagon            | ExtendedPolygons |
/// | 13    | Dodecagon          | ExtendedPolygons |
/// | 14    | Star-5             | Stars            |
/// | 15    | Star-6             | Stars            |
/// | 16    | Star-8             | Stars            |
/// | 17    | Rhombus            | Quadrilaterals   |
/// | 18    | Trapezoid          | Quadrilaterals   |
/// | 19    | Parallelogram      | Quadrilaterals   |
/// | 20    | Cross              | CompositeForms   |
/// | 21    | Arrow              | CompositeForms   |
/// | 22    | Ellipse (wide)     | CompositeForms   |
/// | 23    | Ellipse (tilted)   | CompositeForms   |
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeometricForms {
    pub basic_shapes: BasicShapes,
    pub polygons: Polygons,
    pub advanced_shapes: AdvancedShapes,
    pub extended_polygons: ExtendedPolygons,
    pub stars: Stars,
    pub quadrilaterals: Quadrilaterals,
    pub composite_forms: CompositeForms,
}

impl GeometricForms {
    /// Create the full set of 24 geometric forms with default dimensions.
    pub fn new() -> Self {
        GeometricForms {
            basic_shapes: BasicShapes::new(),
            polygons: Polygons::new(),
            advanced_shapes: AdvancedShapes::new(),
            extended_polygons: ExtendedPolygons::new(),
            stars: Stars::new(),
            quadrilaterals: Quadrilaterals::new(),
            composite_forms: CompositeForms::new(),
        }
    }
}

impl Default for GeometricForms {
    fn default() -> Self {
        Self::new()
    }
}

impl FigureCollection for GeometricForms {
    fn figures(&self) -> Vec<Box<dyn Figure>> {
        let mut all = Vec::with_capacity(24);
        all.extend(self.basic_shapes.figures());
        all.extend(self.polygons.figures());
        all.extend(self.advanced_shapes.figures());
        all.extend(self.extended_polygons.figures());
        all.extend(self.stars.figures());
        all.extend(self.quadrilaterals.figures());
        all.extend(self.composite_forms.figures());
        all
    }

    fn get_figure(&self, index: usize) -> Option<Box<dyn Figure>> {
        // Offsets: basic(0..4), polygons(4..7), advanced(7..10),
        //          extended(10..14), stars(14..17), quads(17..20), composite(20..24)
        match index {
            0..=3 => self.basic_shapes.get_figure(index),
            4..=6 => self.polygons.get_figure(index - 4),
            7..=9 => self.advanced_shapes.get_figure(index - 7),
            10..=13 => self.extended_polygons.get_figure(index - 10),
            14..=16 => self.stars.get_figure(index - 14),
            17..=19 => self.quadrilaterals.get_figure(index - 17),
            20..=23 => self.composite_forms.get_figure(index - 20),
            _ => None,
        }
    }

    fn count(&self) -> usize {
        24
    }

    fn name(&self) -> &str {
        "geometric_forms"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn test_all_24_figures_have_deterministic_descriptor() {
        // Every one of the 24 reachable figures — including Parallelogram (19),
        // Cross (20) and Arrow (21) reached through the composite sub-collection
        // — must produce a stable, non-empty canonical descriptor.
        let collection = GeometricForms::new();
        assert_eq!(collection.count(), 24, "unified set must expose 24 figures");

        let mut descriptors = HashSet::new();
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
            descriptors.insert(d1);
        }

        // The default-dimensioned set has no two figures with the same canonical
        // descriptor, so figure selection genuinely keys the v2 proof.
        assert_eq!(
            descriptors.len(),
            collection.count(),
            "all 24 default figures must have distinct descriptors"
        );

        assert!(
            collection.get_figure(collection.count()).is_none(),
            "out-of-bounds index must yield None"
        );
    }
}
