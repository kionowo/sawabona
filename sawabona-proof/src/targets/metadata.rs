//! Target set metadata and configuration

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Complexity level of a target set
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ComplexityLevel {
    /// Simple shapes (circles, squares, triangles)
    Basic,
    /// Intermediate shapes (polygons, ellipses)
    Intermediate,
    /// Complex shapes (advanced polygons, composite figures)
    Advanced,
}

impl std::fmt::Display for ComplexityLevel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ComplexityLevel::Basic => write!(f, "basic"),
            ComplexityLevel::Intermediate => write!(f, "intermediate"),
            ComplexityLevel::Advanced => write!(f, "advanced"),
        }
    }
}

/// Metadata for a target set
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetSetMetadata {
    /// Unique identifier for the target set
    pub name: String,
    /// Human-readable description
    pub description: String,
    /// Number of figures in the set
    pub figure_count: usize,
    /// Complexity level
    pub complexity_level: ComplexityLevel,
    /// Version of the target set
    pub version: String,
    /// Author or organization
    pub author: String,
    /// Supported geometric operations
    pub supported_operations: Vec<String>,
    /// Additional custom metadata
    #[serde(default)]
    pub custom_metadata: HashMap<String, String>,
}

impl TargetSetMetadata {
    /// Create a new target set metadata
    pub fn new(
        name: String,
        description: String,
        figure_count: usize,
        complexity_level: ComplexityLevel,
    ) -> Self {
        TargetSetMetadata {
            name,
            description,
            figure_count,
            complexity_level,
            version: "1.0".to_string(),
            author: "Sawabona".to_string(),
            supported_operations: vec![
                "rotation".to_string(),
                "translation".to_string(),
                "scaling".to_string(),
                "mirroring".to_string(),
                "shearing".to_string(),
            ],
            custom_metadata: HashMap::new(),
        }
    }

    /// Add custom metadata
    pub fn with_custom_metadata(mut self, key: String, value: String) -> Self {
        self.custom_metadata.insert(key, value);
        self
    }

    /// Set version
    pub fn with_version(mut self, version: String) -> Self {
        self.version = version;
        self
    }

    /// Set author
    pub fn with_author(mut self, author: String) -> Self {
        self.author = author;
        self
    }

    /// Set supported operations
    pub fn with_operations(mut self, operations: Vec<String>) -> Self {
        self.supported_operations = operations;
        self
    }
}
