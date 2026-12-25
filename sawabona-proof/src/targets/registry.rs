//! Thread-safe target set registry
//!
//! Uses `Arc<RwLock<HashMap>>` for concurrent access to registered target sets.

use crate::targets::builder::TileBuilder;
use crate::targets::metadata::TargetSetMetadata;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

/// A registered target set
#[derive(Clone)]
pub struct TargetSet {
    pub metadata: TargetSetMetadata,
    pub builder: Arc<dyn TileBuilder>,
}

/// Thread-safe registry for target sets
pub struct TargetSetRegistry {
    sets: Arc<RwLock<HashMap<String, TargetSet>>>,
}

impl TargetSetRegistry {
    /// Create a new empty registry
    pub fn new() -> Self {
        TargetSetRegistry {
            sets: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Register a target set
    pub fn register(
        &self,
        metadata: TargetSetMetadata,
        builder: Arc<dyn TileBuilder>,
    ) -> Result<(), String> {
        let mut sets = self.sets.write().map_err(|e| e.to_string())?;

        if sets.contains_key(&metadata.name) {
            return Err(format!("Target set '{}' already registered", metadata.name));
        }

        sets.insert(metadata.name.clone(), TargetSet { metadata, builder });
        Ok(())
    }

    /// Get a registered target set
    pub fn get(&self, name: &str) -> Result<TargetSet, String> {
        let sets = self.sets.read().map_err(|e| e.to_string())?;
        sets.get(name)
            .cloned()
            .ok_or_else(|| format!("Target set '{}' not found", name))
    }

    /// List all registered target sets
    pub fn list(&self) -> Result<Vec<String>, String> {
        let sets = self.sets.read().map_err(|e| e.to_string())?;
        Ok(sets.keys().cloned().collect())
    }

    /// Check if a target set is registered
    pub fn contains(&self, name: &str) -> Result<bool, String> {
        let sets = self.sets.read().map_err(|e| e.to_string())?;
        Ok(sets.contains_key(name))
    }

    /// Unregister a target set
    pub fn unregister(&self, name: &str) -> Result<(), String> {
        let mut sets = self.sets.write().map_err(|e| e.to_string())?;
        sets.remove(name)
            .ok_or_else(|| format!("Target set '{}' not found", name))?;
        Ok(())
    }

    /// Get metadata for a target set
    pub fn get_metadata(&self, name: &str) -> Result<TargetSetMetadata, String> {
        let set = self.get(name)?;
        Ok(set.metadata)
    }

    /// Build a tile for a target set
    pub fn build_tile(
        &self,
        set_name: &str,
        seed: u64,
        operations: &[Value],
    ) -> Result<Value, String> {
        let set = self.get(set_name)?;

        // Validate operations before building
        set.builder
            .validate_operations(operations)
            .map_err(|e| e.to_string())?;

        set.builder
            .build_tile(seed, operations)
            .map_err(|e| e.to_string())
    }
}

impl Default for TargetSetRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl Clone for TargetSetRegistry {
    fn clone(&self) -> Self {
        TargetSetRegistry {
            sets: Arc::clone(&self.sets),
        }
    }
}
