//! Tests for tile builder

use sawabona_core::targets::builder::{DefaultTileBuilder, TileBuilder};
use serde_json::json;

#[test]
fn test_default_tile_builder_creation() {
    let builder = DefaultTileBuilder::new("test_builder".to_string());
    assert_eq!(builder.name(), "test_builder");
}

#[test]
fn test_default_tile_builder_build_tile() {
    let builder = DefaultTileBuilder::new("shapes".to_string());
    let operations = vec![
        json!({"type": "rotation", "angle": 45.0}),
        json!({"type": "scaling", "factor": 1.5}),
    ];

    let result = builder.build_tile(12345, &operations);
    assert!(result.is_ok());

    let tile = result.unwrap();
    assert_eq!(tile["seed"], 12345);
    assert_eq!(tile["builder"], "shapes");
    assert_eq!(tile["operations"].as_array().unwrap().len(), 2);
}

#[test]
fn test_default_tile_builder_validate_operations() {
    let builder = DefaultTileBuilder::new("test".to_string());
    let operations = vec![json!({"type": "rotation"})];

    let result = builder.validate_operations(&operations);
    assert!(result.is_ok());
}

#[test]
fn test_tile_builder_with_empty_operations() {
    let builder = DefaultTileBuilder::new("empty".to_string());
    let operations: Vec<serde_json::Value> = vec![];

    let result = builder.build_tile(999, &operations);
    assert!(result.is_ok());

    let tile = result.unwrap();
    assert_eq!(tile["seed"], 999);
    assert_eq!(tile["operations"].as_array().unwrap().len(), 0);
}

#[test]
fn test_tile_builder_with_complex_operations() {
    let builder = DefaultTileBuilder::new("complex".to_string());
    let operations = vec![
        json!({
            "type": "rotation",
            "angle": 45.0,
            "center": {"x": 0.0, "y": 0.0}
        }),
        json!({
            "type": "translation",
            "dx": 10.0,
            "dy": 20.0
        }),
        json!({
            "type": "scaling",
            "factor": 2.0,
            "center": {"x": 5.0, "y": 5.0}
        }),
    ];

    let result = builder.build_tile(54321, &operations);
    assert!(result.is_ok());

    let tile = result.unwrap();
    assert_eq!(tile["seed"], 54321);
    assert_eq!(tile["operations"].as_array().unwrap().len(), 3);
}

#[test]
fn test_tile_builder_name_consistency() {
    let name = "my_builder";
    let builder = DefaultTileBuilder::new(name.to_string());
    assert_eq!(builder.name(), name);
}
