//! Tests for target set registry

use sawabona_core::targets::builder::DefaultTileBuilder;
use sawabona_core::targets::{ComplexityLevel, TargetSetMetadata, TargetSetRegistry};
use std::sync::Arc;

#[test]
fn test_registry_creation() {
    let registry = TargetSetRegistry::new();
    let list = registry.list().unwrap();
    assert_eq!(list.len(), 0);
}

#[test]
fn test_register_target_set() {
    let registry = TargetSetRegistry::new();
    let metadata = TargetSetMetadata::new(
        "test_set".to_string(),
        "Test target set".to_string(),
        5,
        ComplexityLevel::Basic,
    );
    let builder = Arc::new(DefaultTileBuilder::new("test_set".to_string()));

    let result = registry.register(metadata, builder);
    assert!(result.is_ok());

    let list = registry.list().unwrap();
    assert_eq!(list.len(), 1);
    assert!(list.contains(&"test_set".to_string()));
}

#[test]
fn test_get_target_set() {
    let registry = TargetSetRegistry::new();
    let metadata = TargetSetMetadata::new(
        "shapes".to_string(),
        "Basic shapes".to_string(),
        4,
        ComplexityLevel::Basic,
    );
    let builder = Arc::new(DefaultTileBuilder::new("shapes".to_string()));

    registry.register(metadata.clone(), builder).unwrap();

    let retrieved = registry.get("shapes").unwrap();
    assert_eq!(retrieved.metadata.name, "shapes");
    assert_eq!(retrieved.metadata.figure_count, 4);
}

#[test]
fn test_duplicate_registration_fails() {
    let registry = TargetSetRegistry::new();
    let metadata = TargetSetMetadata::new(
        "duplicate".to_string(),
        "Duplicate test".to_string(),
        3,
        ComplexityLevel::Basic,
    );
    let builder = Arc::new(DefaultTileBuilder::new("duplicate".to_string()));

    registry
        .register(metadata.clone(), builder.clone())
        .unwrap();
    let result = registry.register(metadata, builder);
    assert!(result.is_err());
}

#[test]
fn test_unregister_target_set() {
    let registry = TargetSetRegistry::new();
    let metadata = TargetSetMetadata::new(
        "removable".to_string(),
        "Can be removed".to_string(),
        2,
        ComplexityLevel::Basic,
    );
    let builder = Arc::new(DefaultTileBuilder::new("removable".to_string()));

    registry.register(metadata, builder).unwrap();
    assert!(registry.contains("removable").unwrap());

    registry.unregister("removable").unwrap();
    assert!(!registry.contains("removable").unwrap());
}

#[test]
fn test_registry_clone() {
    let registry = TargetSetRegistry::new();
    let metadata = TargetSetMetadata::new(
        "cloned".to_string(),
        "For cloning".to_string(),
        1,
        ComplexityLevel::Basic,
    );
    let builder = Arc::new(DefaultTileBuilder::new("cloned".to_string()));

    registry.register(metadata, builder).unwrap();

    let cloned = registry.clone();
    let list = cloned.list().unwrap();
    assert_eq!(list.len(), 1);
}
