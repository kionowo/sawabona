//! Target set registry and geometric figure collections
//!
//! This module provides:
//! - Thread-safe registry for managing target sets
//! - Geometric figure collections (basic shapes, polygons, advanced shapes)
//! - Target set metadata and configuration
//! - Tile builder trait for dynamic tile creation
//! - JSON/YAML serialization support

pub mod builder;
pub mod config;
pub mod loader;
pub mod metadata;
pub mod registry;
pub mod sets;

pub use builder::TileBuilder;
pub use config::{TargetSetConfig, TargetSetsConfig};
pub use loader::TargetSetLoader;
pub use metadata::{ComplexityLevel, TargetSetMetadata};
pub use registry::{TargetSet, TargetSetRegistry};
pub use sets::{resolve_collection, AdvancedShapes, BasicShapes, Polygons};
