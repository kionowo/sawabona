//! Geometric figure collections
//!
//! Provides 24 distinct geometric figures — matching the cardinality of the
//! Greek alphabet and Zodiac target sets.
//!
//! ## Unified set
//!
//! **`GeometricForms`** — single collection of all 24 figures, usable as
//! `target_set = "geometric_forms"`.
//!
//! ## Sub-collections (7)
//!
//! The 24 figures are organized into 7 thematic sub-collections:
//!
//! - BasicShapes (4): Circle, Square, Triangle, Rectangle
//! - Polygons (3): Pentagon, Hexagon, Octagon
//! - AdvancedShapes (3): Ellipse variants (horizontal, vertical, narrow)
//! - ExtendedPolygons (4): Heptagon, Nonagon, Decagon, Dodecagon
//! - Stars (3): 5-pointed, 6-pointed, 8-pointed stars
//! - Quadrilaterals (3): Rhombus, Trapezoid, Parallelogram
//! - CompositeForms (4): Cross, Arrow, wide ellipse, tilted ellipse

pub mod advanced_shapes;
pub mod basic_shapes;
pub mod composite_forms;
pub mod extended_polygons;
pub mod geometric_forms;
pub mod greek;
pub mod polygons;
pub mod quadrilaterals;
pub mod stars;
pub mod zodiac;

pub use advanced_shapes::AdvancedShapes;
pub use basic_shapes::BasicShapes;
pub use composite_forms::CompositeForms;
pub use extended_polygons::ExtendedPolygons;
pub use geometric_forms::GeometricForms;
pub use greek::GreekLetters;
pub use polygons::Polygons;
pub use quadrilaterals::Quadrilaterals;
pub use stars::Stars;
pub use zodiac::ZodiacSigns;

use crate::geometry::figures::Figure;
use serde::{Deserialize, Serialize};

/// Serializable representation of a figure
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SerializableFigure {
    pub figure_type: String,
    pub data: serde_json::Value,
}

/// Trait for figure collections
///
/// Provides polymorphic access to collections of geometric figures.
/// Implementations must be cloneable to support boxed trait objects.
pub trait FigureCollection: Send + Sync {
    /// Get all figures in the collection as boxed trait objects
    ///
    /// Returns cloned figures wrapped in trait objects for polymorphic use.
    fn figures(&self) -> Vec<Box<dyn Figure>>;

    /// Get a figure by index
    ///
    /// Returns a cloned figure wrapped in a trait object, or None if index is out of bounds.
    fn get_figure(&self, index: usize) -> Option<Box<dyn Figure>>;

    /// Get the number of figures in the collection
    fn count(&self) -> usize;

    /// Get the name/identifier of the collection
    fn name(&self) -> &str;
}

/// Resolve a target set name to its `FigureCollection`.
///
/// Supports the unified set and all 7 sub-collections:
///
/// | Name                | Collection       |
/// |---------------------|------------------|
/// | `geometric_forms`   | GeometricForms   |
/// | `greek`             | GreekLetters     |
/// | `zodiac`            | ZodiacSigns      |
/// | `basic_shapes`      | BasicShapes      |
/// | `polygons`          | Polygons         |
/// | `advanced_shapes`   | AdvancedShapes   |
/// | `extended_polygons` | ExtendedPolygons |
/// | `stars`             | Stars            |
/// | `quadrilaterals`    | Quadrilaterals   |
/// | `composite_forms`   | CompositeForms   |
///
/// **The three families the protocol was designed around are all real since
/// 2026-08-25.** `greek` is the 24 letters of the alphabet; `zodiac` is the 12
/// signs and the 12 planetary and alchemical symbols; `geometric_forms` is the
/// union of the seven shape sub-collections. Before that date `greek` and
/// `zodiac` were aliases onto `GeometricForms`, so a challenge naming any of the
/// three drew the same figures — three labels on one collection.
///
/// All three hold `N = 24` figures. That is a requirement, not a coincidence:
/// the figure is selected by index over the collection, so a family holding
/// fewer would shrink the unknown for every challenge that drew it.
/// The families a challenge may draw from.
///
/// **They must all hold the same number of figures.** The figure is chosen by
/// index over the collection, so a family holding fewer would shrink the unknown
/// for every challenge that drew it.
///
/// This list lives in the kernel rather than in the server because both sides
/// derive the family from the same secret — a client that did not hold the same
/// list, in the same order, would derive a different one and every proof would
/// fail.
pub const DRAWABLE_FAMILIES: [&str; 3] = ["geometric_forms", "greek", "zodiac"];

pub fn resolve_collection(name: &str) -> Option<Box<dyn FigureCollection>> {
    match name {
        "geometric_forms" => Some(Box::new(GeometricForms::new())),
        "greek" => Some(Box::new(GreekLetters::new())),
        "zodiac" => Some(Box::new(ZodiacSigns::new())),
        "basic_shapes" => Some(Box::new(BasicShapes::new())),
        "polygons" => Some(Box::new(Polygons::new())),
        "advanced_shapes" => Some(Box::new(AdvancedShapes::new())),
        "extended_polygons" => Some(Box::new(ExtendedPolygons::new())),
        "stars" => Some(Box::new(Stars::new())),
        "quadrilaterals" => Some(Box::new(Quadrilaterals::new())),
        "composite_forms" => Some(Box::new(CompositeForms::new())),
        _ => None,
    }
}
