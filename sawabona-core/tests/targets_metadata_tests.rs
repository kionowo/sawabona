//! Tests for target set metadata

use sawabona_core::targets::{ComplexityLevel, TargetSetMetadata};

#[test]
fn test_metadata_creation() {
    let metadata = TargetSetMetadata::new(
        "test".to_string(),
        "Test metadata".to_string(),
        5,
        ComplexityLevel::Basic,
    );

    assert_eq!(metadata.name, "test");
    assert_eq!(metadata.description, "Test metadata");
    assert_eq!(metadata.figure_count, 5);
    assert_eq!(metadata.complexity_level, ComplexityLevel::Basic);
    assert_eq!(metadata.version, "1.0");
    assert_eq!(metadata.author, "Sawabona");
}

#[test]
fn test_metadata_with_version() {
    let metadata = TargetSetMetadata::new(
        "versioned".to_string(),
        "With version".to_string(),
        3,
        ComplexityLevel::Intermediate,
    )
    .with_version("2.0".to_string());

    assert_eq!(metadata.version, "2.0");
}

#[test]
fn test_metadata_with_author() {
    let metadata = TargetSetMetadata::new(
        "authored".to_string(),
        "With author".to_string(),
        4,
        ComplexityLevel::Advanced,
    )
    .with_author("Test Author".to_string());

    assert_eq!(metadata.author, "Test Author");
}

#[test]
fn test_metadata_with_operations() {
    let ops = vec!["rotation".to_string(), "scaling".to_string()];
    let metadata = TargetSetMetadata::new(
        "ops".to_string(),
        "With operations".to_string(),
        2,
        ComplexityLevel::Basic,
    )
    .with_operations(ops.clone());

    assert_eq!(metadata.supported_operations, ops);
}

#[test]
fn test_metadata_with_custom_metadata() {
    let metadata = TargetSetMetadata::new(
        "custom".to_string(),
        "With custom data".to_string(),
        1,
        ComplexityLevel::Basic,
    )
    .with_custom_metadata("key1".to_string(), "value1".to_string())
    .with_custom_metadata("key2".to_string(), "value2".to_string());

    assert_eq!(metadata.custom_metadata.get("key1").unwrap(), "value1");
    assert_eq!(metadata.custom_metadata.get("key2").unwrap(), "value2");
}

#[test]
fn test_complexity_level_display() {
    assert_eq!(ComplexityLevel::Basic.to_string(), "basic");
    assert_eq!(ComplexityLevel::Intermediate.to_string(), "intermediate");
    assert_eq!(ComplexityLevel::Advanced.to_string(), "advanced");
}

#[test]
fn test_complexity_level_equality() {
    assert_eq!(ComplexityLevel::Basic, ComplexityLevel::Basic);
    assert_ne!(ComplexityLevel::Basic, ComplexityLevel::Intermediate);
}
