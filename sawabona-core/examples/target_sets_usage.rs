//! Example usage of the target set registry and figure collections

use sawabona_core::targets::builder::DefaultTileBuilder;
use sawabona_core::targets::{
    AdvancedShapes, BasicShapes, ComplexityLevel, Polygons, TargetSetLoader, TargetSetMetadata,
    TargetSetRegistry,
};
use serde_json::json;
use std::sync::Arc;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Create a new registry
    let registry = TargetSetRegistry::new();

    // Register basic shapes
    let basic_metadata = TargetSetMetadata::new(
        "basic_shapes".to_string(),
        "Basic geometric shapes".to_string(),
        4,
        ComplexityLevel::Basic,
    );
    let basic_builder = Arc::new(DefaultTileBuilder::new("basic_shapes".to_string()));
    registry.register(basic_metadata, basic_builder)?;

    // Register polygons
    let poly_metadata = TargetSetMetadata::new(
        "polygons".to_string(),
        "Regular polygons".to_string(),
        3,
        ComplexityLevel::Intermediate,
    );
    let poly_builder = Arc::new(DefaultTileBuilder::new("polygons".to_string()));
    registry.register(poly_metadata, poly_builder)?;

    // Register advanced shapes
    let adv_metadata = TargetSetMetadata::new(
        "advanced_shapes".to_string(),
        "Advanced geometric shapes".to_string(),
        3,
        ComplexityLevel::Advanced,
    );
    let adv_builder = Arc::new(DefaultTileBuilder::new("advanced_shapes".to_string()));
    registry.register(adv_metadata, adv_builder)?;

    // List all registered target sets
    println!("Registered target sets:");
    for name in registry.list()? {
        println!("  - {}", name);
    }

    // Get metadata for a specific target set
    let metadata = registry.get_metadata("basic_shapes")?;
    println!("\nBasic Shapes Metadata:");
    println!("  Name: {}", metadata.name);
    println!("  Description: {}", metadata.description);
    println!("  Figure Count: {}", metadata.figure_count);
    println!("  Complexity: {}", metadata.complexity_level);

    // Build a tile
    let operations = vec![
        json!({"type": "rotation", "angle": 45.0}),
        json!({"type": "scaling", "factor": 1.5}),
    ];
    let tile = registry.build_tile("basic_shapes", 12345, &operations)?;
    println!("\nGenerated Tile:");
    println!("{}", serde_json::to_string_pretty(&tile)?);

    // Use figure collections
    println!("\n--- Figure Collections ---");

    let basic_shapes = BasicShapes::new();
    println!("Basic Shapes: {} figures", basic_shapes.all_shapes().len());

    let polygons = Polygons::new();
    println!("Polygons: {} figures", polygons.all_polygons().len());

    let advanced_shapes = AdvancedShapes::new();
    println!(
        "Advanced Shapes: {} figures",
        advanced_shapes.all_shapes().len()
    );

    // Load from configuration file (if available)
    println!("\n--- Loading from Configuration ---");
    if let Ok(count) =
        TargetSetLoader::load_from_json(&registry, "examples/target_sets_config.json")
    {
        println!("Loaded {} target sets from JSON", count);
    }

    Ok(())
}
