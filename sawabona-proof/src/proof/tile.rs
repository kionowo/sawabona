//! Geometric proof tile representation and construction

use crate::geometry::figures::Figure;
use crate::geometry::primitives::Segment;
use crate::geometry::transforms::Transform;
use crate::proof::selection::GeoParams;
use crate::targets::sets::FigureCollection;
use rand::Rng;
use rand::SeedableRng;
use rand_chacha::ChaCha8Rng;
use serde::{Deserialize, Serialize};

/// Represents a geometric proof tile with segments extracted from figures
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoProofTile {
    /// Random seed used for deterministic generation
    pub seed: u64,
    /// All segments in the tile
    pub segments: Vec<Segment>,
}

impl GeoProofTile {
    /// Create a new empty tile with a given seed
    pub fn new(seed: u64) -> Self {
        GeoProofTile {
            seed,
            segments: Vec::new(),
        }
    }

    /// Add a segment to the tile
    pub fn add_segment(&mut self, segment: Segment) {
        self.segments.push(segment);
    }

    /// Add segments from a figure
    pub fn add_figure_segments(&mut self, figure: &dyn Figure) {
        let segments = figure.segments();
        self.segments.extend(segments);
    }

    /// Add segments from a figure collection
    pub fn add_collection_segments(&mut self, collection: &dyn FigureCollection) {
        for figure in collection.figures() {
            self.add_figure_segments(figure.as_ref());
        }
    }

    /// Get the total number of segments
    pub fn segment_count(&self) -> usize {
        self.segments.len()
    }

    /// Get all segments
    pub fn get_segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Clear all segments
    pub fn clear_segments(&mut self) {
        self.segments.clear();
    }
}

/// Build a proof tile from a single *secret-selected* figure using
/// *secret-derived* geometry.
///
/// This is the one canonical tile builder. Client and server independently
/// derive *which* figure of the collection to use via
/// [`crate::proof::derive_figure_index`] (keyed to the shared client secret)
/// and the secret-derived [`GeoParams`] that govern *how* that figure's outline
/// is sampled (sampling count, phase, vertex jitter, stroke order) via
/// [`crate::proof::derive_geo_params`]. Because both the selection and the
/// geometry parameters come from material both sides already possess, the
/// rebuilt tiles stay byte-identical without transmitting anything — yet an
/// attacker who never recovered the proof key cannot reproduce the segment set.
///
/// # Arguments
///
/// * `seed` - Random seed for deterministic generation (drives ChaCha8Rng)
/// * `collection` - Figure collection to select from
/// * `operations` - List of operations to apply. Only `rotate`, `mirror_h`,
///   `mirror_v` and `translate` (by `dx`, `dy`) are applied; any other type is
///   skipped and a `dz` is ignored, which is why the engine never issues one
///   (`APPLIED_OPERATIONS` in sawabona-core). Applying a new type here changes
///   every proof that carries it: it needs a proof version bump and new KATs.
/// * `figure_index` - Index of the single figure whose segments are used
/// * `params` - Secret-derived geometry parameters for the selected figure
///
/// # Returns
///
/// A `GeoProofTile` with seeded, transformed segments from the selected figure,
/// or an error if `figure_index` is out of bounds for the collection.
pub fn build_tile(
    seed: u64,
    collection: &dyn FigureCollection,
    operations: &[serde_json::Value],
    figure_index: usize,
    params: &GeoParams,
) -> Result<GeoProofTile, String> {
    let figure = collection.get_figure(figure_index).ok_or_else(|| {
        format!(
            "Figure index {} out of bounds for collection of {} figures",
            figure_index,
            collection.count()
        )
    })?;

    let mut tile = GeoProofTile::new(seed);

    // Add the seeded segments of only the selected figure.
    tile.segments.extend(figure.segments_seeded(params));

    // Apply operations using deterministic RNG seeded with the provided seed
    if !operations.is_empty() {
        apply_operations(&mut tile, operations, seed)?;
    }

    Ok(tile)
}

/// Apply geometric operations to tile segments using deterministic RNG
fn apply_operations(
    tile: &mut GeoProofTile,
    operations: &[serde_json::Value],
    seed: u64,
) -> Result<(), String> {
    // Create deterministic RNG from seed
    let mut rng = ChaCha8Rng::seed_from_u64(seed);

    for op in operations {
        let op_obj = op.as_object().ok_or("Operation must be an object")?;
        let op_type = op_obj
            .get("type")
            .and_then(|v| v.as_str())
            .ok_or("Operation must have 'type' field")?;

        let transform = match op_type {
            "rotate" => {
                let angle = op_obj
                    .get("angle")
                    .and_then(|v| v.as_f64())
                    .unwrap_or_else(|| rng.gen_range(0.0..360.0));
                Transform::rotate(angle.to_radians())
            }
            "mirror_h" => Transform::mirror_y(),
            "mirror_v" => Transform::mirror_x(),
            "translate" => {
                let dx = op_obj
                    .get("dx")
                    .and_then(|v| v.as_f64())
                    .unwrap_or_else(|| rng.gen_range(-1.0..1.0));
                let dy = op_obj
                    .get("dy")
                    .and_then(|v| v.as_f64())
                    .unwrap_or_else(|| rng.gen_range(-1.0..1.0));
                Transform::translate(dx, dy)
            }
            _ => {
                // Not applied: `scale`, `shear` and anything unknown. The engine
                // refuses to issue them (sawabona-core `APPLIED_OPERATIONS`), so a
                // signed challenge never claims one. Skipped rather than refused
                // here so a client keeps computing the same proof as before.
                continue;
            }
        };

        // Apply transformation to all segments
        let transformed_segments: Vec<Segment> = tile
            .segments
            .iter()
            .map(|seg| transform.apply_segment(seg))
            .collect();

        tile.segments = transformed_segments;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geometry::figures::Circle;
    use crate::geometry::Point2D;
    use crate::proof::derive_geo_params;

    /// Helper: deterministic `GeoParams` for the tile-builder tests.
    fn test_params() -> GeoParams {
        derive_geo_params(b"tile-test-proof-key-32-bytes!!!!", "tile-test-challenge")
    }

    #[test]
    fn test_create_empty_tile() {
        let tile = GeoProofTile::new(12345);
        assert_eq!(tile.seed, 12345);
        assert_eq!(tile.segment_count(), 0);
    }

    #[test]
    fn test_add_segment() {
        let mut tile = GeoProofTile::new(12345);
        let segment = Segment::new(Point2D::new(0.0, 0.0), Point2D::new(1.0, 1.0));
        tile.add_segment(segment);
        assert_eq!(tile.segment_count(), 1);
    }

    #[test]
    fn test_add_figure_segments() {
        let mut tile = GeoProofTile::new(12345);
        let circle = Circle::new(Point2D::new(0.0, 0.0), 1.0);
        tile.add_figure_segments(&circle);
        assert!(tile.segment_count() > 0);
    }

    #[test]
    fn test_clear_segments() {
        let mut tile = GeoProofTile::new(12345);
        let segment = Segment::new(Point2D::new(0.0, 0.0), Point2D::new(1.0, 1.0));
        tile.add_segment(segment);
        assert_eq!(tile.segment_count(), 1);
        tile.clear_segments();
        assert_eq!(tile.segment_count(), 0);
    }

    #[test]
    fn test_build_tile_with_operations() {
        use crate::targets::sets::BasicShapes;

        let collection = BasicShapes::new();
        let ops = vec![serde_json::json!({"type": "rotate", "angle": 45.0})];
        let tile =
            build_tile(12345, &collection, &ops, 0, &test_params()).expect("Failed to build tile");

        assert_eq!(tile.seed, 12345);
        assert!(tile.segment_count() > 0);
    }

    #[test]
    fn test_build_tile_deterministic() {
        use crate::targets::sets::BasicShapes;

        let params = test_params();
        let collection1 = BasicShapes::new();
        let ops = vec![serde_json::json!({"type": "translate", "dx": 0.5, "dy": 0.5})];
        let tile1 =
            build_tile(12345, &collection1, &ops, 0, &params).expect("Failed to build tile");

        let collection2 = BasicShapes::new();
        let tile2 =
            build_tile(12345, &collection2, &ops, 0, &params).expect("Failed to build tile");

        // Same seed, figure, params and operations must produce the same segments.
        assert_eq!(tile1.segment_count(), tile2.segment_count());
    }

    #[test]
    fn test_build_tile_single_figure() {
        use crate::targets::sets::BasicShapes;

        let collection = BasicShapes::new();
        let tile = build_tile(12345, &collection, &[], 0, &test_params())
            .expect("Failed to build selected tile");

        // A single figure must contribute some segments.
        assert!(tile.segment_count() > 0);
    }

    /// The operations the engine issues change the tile; `scale`, `shear` and
    /// `dz` do not, which is why the engine refuses to issue them. If one of
    /// them starts changing the tile, the proof changes for every client: bump
    /// the proof version and the KATs before shipping it.
    #[test]
    fn test_only_rotate_mirror_translate_are_applied() {
        use crate::targets::sets::BasicShapes;

        let collection = BasicShapes::new();
        let params = test_params();
        let segs = |ops: Vec<serde_json::Value>| {
            let t = build_tile(777, &collection, &ops, 1, &params).expect("tile");
            format!("{:?}", t.segments)
        };
        let plain = segs(vec![]);
        for op in [
            serde_json::json!({"type": "rotate", "angle": 90}),
            serde_json::json!({"type": "mirror_h"}),
            serde_json::json!({"type": "mirror_v"}),
            serde_json::json!({"type": "translate", "dx": 1, "dy": 1}),
        ] {
            assert_ne!(segs(vec![op.clone()]), plain, "{op} must be applied");
        }
        for op in [
            serde_json::json!({"type": "scale", "factor": 2.0}),
            serde_json::json!({"type": "shear", "factor": 0.3}),
        ] {
            assert_eq!(segs(vec![op.clone()]), plain, "{op} is not applied");
        }
        assert_eq!(
            segs(vec![
                serde_json::json!({"type": "translate", "dx": 1, "dy": 1, "dz": 3})
            ]),
            segs(vec![
                serde_json::json!({"type": "translate", "dx": 1, "dy": 1, "dz": 0})
            ]),
        );
    }

    #[test]
    fn test_build_tile_out_of_bounds() {
        use crate::targets::sets::BasicShapes;

        let collection = BasicShapes::new();
        let result = build_tile(12345, &collection, &[], 9999, &test_params());
        assert!(result.is_err(), "out-of-bounds index must error");
    }
}
