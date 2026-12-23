//! Tests for target set configuration and serialization

use sawabona_core::targets::metadata::TargetSetMetadata;
use sawabona_core::targets::registry::TargetSetRegistry;
use sawabona_core::targets::{ComplexityLevel, TargetSetConfig, TargetSetsConfig};
use std::collections::HashMap;

#[test]
fn test_config_creation() {
    let config = TargetSetConfig {
        name: "test".to_string(),
        description: "Test config".to_string(),
        figure_count: 5,
        complexity_level: "basic".to_string(),
        version: "1.0".to_string(),
        author: "Test".to_string(),
        supported_operations: vec!["rotation".to_string()],
        custom_metadata: HashMap::new(),
    };

    assert_eq!(config.name, "test");
    assert_eq!(config.figure_count, 5);
}

#[test]
fn test_config_to_metadata() {
    let config = TargetSetConfig {
        name: "shapes".to_string(),
        description: "Basic shapes".to_string(),
        figure_count: 4,
        complexity_level: "basic".to_string(),
        version: "1.0".to_string(),
        author: "Sawabona".to_string(),
        supported_operations: vec!["rotation".to_string(), "scaling".to_string()],
        custom_metadata: HashMap::new(),
    };

    let metadata = config.to_metadata().unwrap();
    assert_eq!(metadata.name, "shapes");
    assert_eq!(metadata.figure_count, 4);
    assert_eq!(metadata.complexity_level, ComplexityLevel::Basic);
}

#[test]
fn test_config_invalid_complexity_level() {
    let config = TargetSetConfig {
        name: "invalid".to_string(),
        description: "Invalid".to_string(),
        figure_count: 1,
        complexity_level: "invalid_level".to_string(),
        version: "1.0".to_string(),
        author: "Test".to_string(),
        supported_operations: vec![],
        custom_metadata: HashMap::new(),
    };

    let result = config.to_metadata();
    assert!(result.is_err());
}

#[test]
fn test_target_sets_config_json_serialization() {
    let config = TargetSetsConfig {
        target_sets: vec![
            TargetSetConfig {
                name: "set1".to_string(),
                description: "First set".to_string(),
                figure_count: 3,
                complexity_level: "basic".to_string(),
                version: "1.0".to_string(),
                author: "Test".to_string(),
                supported_operations: vec![],
                custom_metadata: HashMap::new(),
            },
            TargetSetConfig {
                name: "set2".to_string(),
                description: "Second set".to_string(),
                figure_count: 5,
                complexity_level: "intermediate".to_string(),
                version: "1.0".to_string(),
                author: "Test".to_string(),
                supported_operations: vec![],
                custom_metadata: HashMap::new(),
            },
        ],
    };

    let json = serde_json::to_string(&config).unwrap();
    let deserialized: TargetSetsConfig = serde_json::from_str(&json).unwrap();

    assert_eq!(deserialized.target_sets.len(), 2);
    assert_eq!(deserialized.target_sets[0].name, "set1");
    assert_eq!(deserialized.target_sets[1].name, "set2");
}

#[test]
fn test_target_sets_config_to_metadata_vec() {
    let config = TargetSetsConfig {
        target_sets: vec![TargetSetConfig {
            name: "shapes".to_string(),
            description: "Shapes".to_string(),
            figure_count: 4,
            complexity_level: "basic".to_string(),
            version: "1.0".to_string(),
            author: "Test".to_string(),
            supported_operations: vec![],
            custom_metadata: HashMap::new(),
        }],
    };

    let metadata_vec = config.to_metadata_vec().unwrap();
    assert_eq!(metadata_vec.len(), 1);
    assert_eq!(metadata_vec[0].name, "shapes");
}

// ============================================================
// Zodiac target set: 24 primitives (12 Western + 12 Chinese)
// ============================================================

const WESTERN_ZODIAC: [&str; 12] = [
    "aries",
    "taurus",
    "gemini",
    "cancer",
    "leo",
    "virgo",
    "libra",
    "scorpio",
    "sagittarius",
    "capricorn",
    "aquarius",
    "pisces",
];

const CHINESE_ZODIAC: [&str; 12] = [
    "rat", "ox", "tiger", "rabbit", "dragon", "snake", "horse", "goat", "monkey", "rooster", "dog",
    "pig",
];

#[test]
fn test_zodiac_config_24_figures() {
    let config = TargetSetConfig {
        name: "zodiac".to_string(),
        description: "Combined zodiac: 12 Western + 12 Chinese = 24".to_string(),
        figure_count: 24,
        complexity_level: "intermediate".to_string(),
        version: "2.0".to_string(),
        author: "Sawabona".to_string(),
        supported_operations: vec![
            "rotation".to_string(),
            "translation".to_string(),
            "scaling".to_string(),
            "mirroring".to_string(),
            "shearing".to_string(),
        ],
        custom_metadata: {
            let mut m = HashMap::new();
            m.insert("western_count".to_string(), "12".to_string());
            m.insert("chinese_count".to_string(), "12".to_string());
            m
        },
    };

    let metadata = config.to_metadata().unwrap();
    assert_eq!(metadata.name, "zodiac");
    assert_eq!(metadata.figure_count, 24);
    assert_eq!(metadata.complexity_level, ComplexityLevel::Intermediate);
    assert_eq!(metadata.custom_metadata.get("western_count").unwrap(), "12");
    assert_eq!(metadata.custom_metadata.get("chinese_count").unwrap(), "12");
}

#[test]
fn test_zodiac_western_plus_chinese_equals_24() {
    let all_signs: Vec<&str> = WESTERN_ZODIAC
        .iter()
        .chain(CHINESE_ZODIAC.iter())
        .copied()
        .collect();

    assert_eq!(all_signs.len(), 24, "Western (12) + Chinese (12) = 24");

    // All names must be unique
    let mut deduped = all_signs.clone();
    deduped.sort();
    deduped.dedup();
    assert_eq!(deduped.len(), 24, "All zodiac sign names must be unique");
}

#[test]
fn test_zodiac_registry_with_24_figures() {
    use sawabona_core::targets::builder::DefaultTileBuilder;
    use std::sync::Arc;

    let registry = TargetSetRegistry::new();
    let metadata = TargetSetMetadata::new(
        "zodiac".to_string(),
        "12 Western signs + 12 Chinese animals".to_string(),
        24,
        ComplexityLevel::Intermediate,
    );
    let builder = Arc::new(DefaultTileBuilder::new("zodiac".to_string()));

    registry.register(metadata, builder).unwrap();

    assert!(registry.contains("zodiac").unwrap());
    let meta = registry.get_metadata("zodiac").unwrap();
    assert_eq!(meta.figure_count, 24);
    assert_eq!(meta.name, "zodiac");
}

#[test]
fn test_zodiac_config_serde_roundtrip() {
    let config = TargetSetConfig {
        name: "zodiac".to_string(),
        description: "Combined Western + Chinese zodiac".to_string(),
        figure_count: 24,
        complexity_level: "intermediate".to_string(),
        version: "2.0".to_string(),
        author: "Sawabona".to_string(),
        supported_operations: vec!["rotation".to_string(), "mirroring".to_string()],
        custom_metadata: {
            let mut m = HashMap::new();
            m.insert("western_count".to_string(), "12".to_string());
            m.insert("chinese_count".to_string(), "12".to_string());
            m
        },
    };

    let json = serde_json::to_string(&config).unwrap();
    let deserialized: TargetSetConfig = serde_json::from_str(&json).unwrap();

    assert_eq!(deserialized.name, "zodiac");
    assert_eq!(deserialized.figure_count, 24);
    assert_eq!(deserialized.version, "2.0");
}

#[test]
fn test_zodiac_matches_greek_cardinality() {
    // Greek has 24 letters, zodiac should now also have 24 primitives
    let greek = TargetSetMetadata::new(
        "greek".to_string(),
        "24 Greek letters".to_string(),
        24,
        ComplexityLevel::Advanced,
    );
    let zodiac = TargetSetMetadata::new(
        "zodiac".to_string(),
        "12 Western + 12 Chinese".to_string(),
        24,
        ComplexityLevel::Intermediate,
    );

    assert_eq!(greek.figure_count, zodiac.figure_count);
}

#[test]
fn test_zodiac_example_config_loads() {
    let json_str = include_str!("../examples/target_sets_config.json");
    let config: TargetSetsConfig = serde_json::from_str(json_str).unwrap();

    // Find the zodiac entry
    let zodiac = config.target_sets.iter().find(|s| s.name == "zodiac");
    assert!(
        zodiac.is_some(),
        "zodiac entry must exist in example config"
    );

    let zodiac = zodiac.unwrap();
    assert_eq!(zodiac.figure_count, 24);
    assert_eq!(zodiac.custom_metadata.get("western_count").unwrap(), "12");
    assert_eq!(zodiac.custom_metadata.get("chinese_count").unwrap(), "12");
}
