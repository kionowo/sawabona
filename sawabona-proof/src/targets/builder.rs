//! Tile builder trait for dynamic tile creation

use serde_json::Value;
use std::fmt;

/// Error type for tile building operations
#[derive(Debug, Clone)]
pub struct TileBuilderError {
    pub message: String,
}

impl fmt::Display for TileBuilderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Tile builder error: {}", self.message)
    }
}

impl std::error::Error for TileBuilderError {}

/// Result type for tile building operations
pub type TileBuilderResult<T> = Result<T, TileBuilderError>;

/// Trait for building tiles from target sets
///
/// Implementations should handle the creation of geometric tiles
/// based on seed values and operation parameters.
pub trait TileBuilder: Send + Sync {
    /// Build a tile with the given seed and operations
    ///
    /// # Arguments
    /// * `seed` - Random seed for deterministic tile generation
    /// * `operations` - JSON configuration for geometric operations
    ///
    /// # Returns
    /// A JSON representation of the generated tile
    fn build_tile(&self, seed: u64, operations: &[Value]) -> TileBuilderResult<Value>;

    /// Get the name of this tile builder
    fn name(&self) -> &str;

    /// Validate operations before building
    fn validate_operations(&self, _operations: &[Value]) -> TileBuilderResult<()> {
        // Default implementation: accept all operations
        Ok(())
    }
}

/// Default tile builder implementation
pub struct DefaultTileBuilder {
    name: String,
}

impl DefaultTileBuilder {
    /// Create a new default tile builder
    pub fn new(name: String) -> Self {
        DefaultTileBuilder { name }
    }
}

impl TileBuilder for DefaultTileBuilder {
    fn build_tile(&self, seed: u64, operations: &[Value]) -> TileBuilderResult<Value> {
        let tile = serde_json::json!({
            "seed": seed,
            "builder": self.name,
            "operations": operations,
        });

        Ok(tile)
    }

    fn name(&self) -> &str {
        &self.name
    }
}
