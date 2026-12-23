//! Configuration serialization for target sets
//!
//! Supports JSON and YAML formats for target set definitions

use crate::targets::metadata::{ComplexityLevel, TargetSetMetadata};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Target set configuration for serialization
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetSetConfig {
    pub name: String,
    pub description: String,
    pub figure_count: usize,
    pub complexity_level: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub supported_operations: Vec<String>,
    #[serde(default)]
    pub custom_metadata: HashMap<String, String>,
}

impl TargetSetConfig {
    /// Convert to TargetSetMetadata
    pub fn to_metadata(&self) -> Result<TargetSetMetadata, String> {
        let complexity_level = match self.complexity_level.as_str() {
            "basic" => ComplexityLevel::Basic,
            "intermediate" => ComplexityLevel::Intermediate,
            "advanced" => ComplexityLevel::Advanced,
            _ => {
                return Err(format!(
                    "Invalid complexity level: {}",
                    self.complexity_level
                ))
            }
        };

        let mut metadata = TargetSetMetadata::new(
            self.name.clone(),
            self.description.clone(),
            self.figure_count,
            complexity_level,
        );

        if !self.version.is_empty() {
            metadata.version = self.version.clone();
        }
        if !self.author.is_empty() {
            metadata.author = self.author.clone();
        }
        if !self.supported_operations.is_empty() {
            metadata.supported_operations = self.supported_operations.clone();
        }
        metadata.custom_metadata = self.custom_metadata.clone();

        Ok(metadata)
    }
}

/// Configuration file containing multiple target sets
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetSetsConfig {
    pub target_sets: Vec<TargetSetConfig>,
}

impl TargetSetsConfig {
    /// Load from JSON file
    pub fn from_json_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("Failed to read JSON file: {}", e))?;
        serde_json::from_str(&content).map_err(|e| format!("Failed to parse JSON: {}", e))
    }

    /// Load from YAML file
    pub fn from_yaml_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let content =
            fs::read_to_string(path).map_err(|e| format!("Failed to read YAML file: {}", e))?;
        serde_yaml::from_str(&content).map_err(|e| format!("Failed to parse YAML: {}", e))
    }

    /// Save to JSON file
    pub fn to_json_file<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize to JSON: {}", e))?;
        fs::write(path, json).map_err(|e| format!("Failed to write JSON file: {}", e))
    }

    /// Save to YAML file
    pub fn to_yaml_file<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        let yaml = serde_yaml::to_string(self)
            .map_err(|e| format!("Failed to serialize to YAML: {}", e))?;
        fs::write(path, yaml).map_err(|e| format!("Failed to write YAML file: {}", e))
    }

    /// Convert all configs to metadata
    pub fn to_metadata_vec(&self) -> Result<Vec<TargetSetMetadata>, String> {
        self.target_sets
            .iter()
            .map(|config| config.to_metadata())
            .collect()
    }
}
