//! Configuration serialization for target sets
//!
//! Supports JSON and YAML formats for target set definitions.
//!
//! YAML is read by `serde-saphyr` (pure Rust, YAML 1.2), configured by
//! `yaml_options` to read every file exactly as `serde_yaml` 0.9 did when it
//! was the kernel's YAML library. `tests/yaml_reading.rs` pins that, case by
//! case, against what `serde_yaml` produced.

use crate::targets::metadata::{ComplexityLevel, TargetSetMetadata};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// How a YAML target-set file is read: the rules of `serde_yaml` 0.9.
///
/// `serde-saphyr`'s defaults differ from them in ways that change what a file
/// means, so each departure is switched off here:
///
/// * a repeated key is handed to the visitor, as `serde_yaml` did: a repeated
///   field is refused, a repeated `custom_metadata` key keeps the last value;
/// * `<<` is an ordinary key, never a merge (`serde_yaml` did not merge);
/// * a plain `~`, `null` or empty value read into a string is that text;
/// * an integer with a leading zero (`030`), an underscore (`1_000`) or an
///   upper-case radix prefix (`0X18`) is not a number;
/// * a `!!binary` value read into a string is its text, not decoded;
/// * a tag on a field name is accepted, and a block scalar without an
///   indentation indicator needs at least one column, as in libyaml.
///
/// One thing no option reproduces: U+0085, U+2028 and U+2029 written raw are
/// line breaks to a YAML 1.1 reader (libyaml, under `serde_yaml`) and ordinary
/// characters to a YAML 1.2 one. Rather than read such a file differently, the
/// reader refuses it (`refuse_ambiguous_breaks`).
fn yaml_options() -> serde_saphyr::Options {
    // `Options` is non-exhaustive: set fields on the default.
    let mut options = serde_saphyr::Options::default();
    options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::PassThrough;
    options.merge_keys = serde_saphyr::MergeKeyPolicy::AsOrdinary;
    options.null_as_string = true;
    options.leading_zero_numbers_as_strings = true;
    options.allow_numeric_underscores = false;
    options.lowercase_radix_prefixes_only = true;
    options.ignore_binary_tag_for_string = true;
    options.reject_tagged_field_names = false;
    options.block_scalar_indent_at_least_one = true;
    options
}

/// Refuse the characters YAML 1.1 and YAML 1.2 disagree on (see `yaml_options`).
/// Their escapes (`"\N"`, `"\L"`, `"\P"`) mean the same to both and are fine.
fn refuse_ambiguous_breaks(content: &str) -> Result<(), String> {
    match content
        .chars()
        .find(|c| matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}'))
    {
        Some(c) => Err(format!(
            "Failed to parse YAML: raw U+{:04X} is a line break to some YAML readers and an \
             ordinary character to others; write a line break, or escape it in a \
             double-quoted string",
            c as u32
        )),
        None => Ok(()),
    }
}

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
        refuse_ambiguous_breaks(&content)?;
        serde_saphyr::from_str_with_options(&content, yaml_options())
            .map_err(|e| format!("Failed to parse YAML: {}", e))
    }

    /// Save to JSON file
    pub fn to_json_file<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize to JSON: {}", e))?;
        fs::write(path, json).map_err(|e| format!("Failed to write JSON file: {}", e))
    }

    /// Save to YAML file
    pub fn to_yaml_file<P: AsRef<Path>>(&self, path: P) -> Result<(), String> {
        let yaml = serde_saphyr::to_string(self)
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
