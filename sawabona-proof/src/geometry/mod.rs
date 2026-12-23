//! Geometric primitives, figures, and transformations
//!
//! This module provides:
//! - Primitives: Point2D, Point3D, Segment, Path
//! - Figures: Square, Rectangle, Triangle, Circle, Ellipse, Pentagon, Hexagon, Octagon
//! - Transformations: Rotation, Translation, Scaling, Mirroring, Shearing

pub mod figures;
pub mod params;
pub mod primitives;
pub mod transforms;

pub use figures::{
    BoundingBox, Circle, Ellipse, Figure, Hexagon, Octagon, Pentagon, Rectangle, Square, Triangle,
};
pub use params::{GeoParams, GEO_SAMPLING_MAX, GEO_SAMPLING_MIN, MAX_VERTEX_JITTER_FRAC};
pub use primitives::{Path, Point2D, Point3D, Segment};
pub use transforms::Transform;
