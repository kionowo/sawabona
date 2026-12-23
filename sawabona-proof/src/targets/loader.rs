//! Dynamic target set loading from configuration files

use crate::targets::builder::DefaultTileBuilder;
use crate::targets::config::TargetSetsConfig;
use crate::targets::registry::TargetSetRegistry;
use std::path::Path;
use std::sync::Arc;

/// Target set loader for dynamic configuration loading
pub struct TargetSetLoader;

impl TargetSetLoader {
    /// Load target sets from a JSON configuration file
    pub fn load_from_json<P: AsRef<Path>>(
        registry: &TargetSetRegistry,
        path: P,
    ) -> Result<usize, String> {
        let config = TargetSetsConfig::from_json_file(path)?;
        Self::register_from_config(registry, config)
    }

    /// Load target sets from a YAML configuration file
    pub fn load_from_yaml<P: AsRef<Path>>(
        registry: &TargetSetRegistry,
        path: P,
    ) -> Result<usize, String> {
        let config = TargetSetsConfig::from_yaml_file(path)?;
        Self::register_from_config(registry, config)
    }

    /// Load target sets from a configuration file (auto-detect format)
    pub fn load_from_file<P: AsRef<Path>>(
        registry: &TargetSetRegistry,
        path: P,
    ) -> Result<usize, String> {
        let path = path.as_ref();
        let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");

        match extension {
            "json" => Self::load_from_json(registry, path),
            "yaml" | "yml" => Self::load_from_yaml(registry, path),
            _ => Err(format!(
                "Unsupported file format: {}. Use .json, .yaml, or .yml",
                extension
            )),
        }
    }

    /// Register target sets from configuration
    fn register_from_config(
        registry: &TargetSetRegistry,
        config: TargetSetsConfig,
    ) -> Result<usize, String> {
        let mut count = 0;

        for target_config in config.target_sets {
            let metadata = target_config.to_metadata()?;
            let builder = Arc::new(DefaultTileBuilder::new(metadata.name.clone()));

            registry.register(metadata, builder)?;
            count += 1;
        }

        Ok(count)
    }
}
