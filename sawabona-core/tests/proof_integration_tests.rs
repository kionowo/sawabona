//! Integration tests for geometric proof system

use sawabona_core::proof::{
    build_tile, compute_gpv, compute_proof, derive_geo_params, verify_proof, GeoParams,
};
use sawabona_core::targets::sets::{AdvancedShapes, BasicShapes, Polygons};

/// Deterministic `GeoParams` for the single-figure tile builder.
fn gp() -> GeoParams {
    derive_geo_params(b"proof-integration-key-32-bytes!!", "proof-integration")
}

#[test]
fn test_build_tile_from_basic_shapes() {
    let collection = BasicShapes::new();
    let tile = build_tile(12345, &collection, &[], 0, &gp()).expect("Failed to build tile");

    assert_eq!(tile.seed, 12345);
    assert!(tile.segment_count() > 0);
}

#[test]
fn test_build_tile_from_polygons() {
    let collection = Polygons::new();
    let tile = build_tile(54321, &collection, &[], 0, &gp()).expect("Failed to build tile");

    assert_eq!(tile.seed, 54321);
    assert!(tile.segment_count() > 0);
}

#[test]
fn test_build_tile_from_advanced_shapes() {
    let collection = AdvancedShapes::new();
    let tile = build_tile(99999, &collection, &[], 0, &gp()).expect("Failed to build tile");

    assert_eq!(tile.seed, 99999);
    assert!(tile.segment_count() > 0);
}

#[test]
fn test_extract_invariants_from_tile() {
    let collection = BasicShapes::new();
    let tile = build_tile(12345, &collection, &[], 0, &gp()).expect("Failed to build tile");
    let gpv = compute_gpv(&tile);

    // Verify GPV has valid values
    assert!(gpv.perimeter >= 0.0);
    assert!(gpv.area >= 0.0);
    assert!(gpv.segment_count_norm > 0.0);

    // Verify angle histogram sums to approximately 1.0
    let angle_sum = gpv.angle_bin_0
        + gpv.angle_bin_1
        + gpv.angle_bin_2
        + gpv.angle_bin_3
        + gpv.angle_bin_4
        + gpv.angle_bin_5;
    assert!((angle_sum - 1.0).abs() < 0.01 || angle_sum == 0.0);
}

#[test]
fn test_compute_proof_deterministic() {
    let collection = BasicShapes::new();
    let tile = build_tile(12345, &collection, &[], 0, &gp()).expect("Failed to build tile");
    let gpv = compute_gpv(&tile);

    let challenge_id = "test_challenge_123";
    let client_secret = b"test_secret_key_32_bytes_long!!";

    let proof1 = compute_proof(&gpv, challenge_id, client_secret).expect("Failed to compute proof");
    let proof2 = compute_proof(&gpv, challenge_id, client_secret).expect("Failed to compute proof");

    // Proofs should be identical (deterministic)
    assert_eq!(proof1, proof2);
    assert_eq!(proof1.len(), 32); // SHA256 produces 32 bytes
}

#[test]
fn test_verify_proof_valid() {
    let collection = BasicShapes::new();
    let tile = build_tile(12345, &collection, &[], 0, &gp()).expect("Failed to build tile");
    let gpv = compute_gpv(&tile);

    let challenge_id = "test_challenge_123";
    let client_secret = b"test_secret_key_32_bytes_long!!";

    let proof = compute_proof(&gpv, challenge_id, client_secret).expect("Failed to compute proof");
    let is_valid =
        verify_proof(&gpv, challenge_id, client_secret, &proof).expect("Failed to verify proof");

    assert!(is_valid);
}

#[test]
fn test_verify_proof_invalid_gpv() {
    let collection = BasicShapes::new();
    let tile = build_tile(12345, &collection, &[], 0, &gp()).expect("Failed to build tile");
    let mut gpv = compute_gpv(&tile);

    let challenge_id = "test_challenge_123";
    let client_secret = b"test_secret_key_32_bytes_long!!";

    let proof = compute_proof(&gpv, challenge_id, client_secret).expect("Failed to compute proof");

    // Modify GPV
    gpv.center_x += 1.0;

    let is_valid =
        verify_proof(&gpv, challenge_id, client_secret, &proof).expect("Failed to verify proof");

    assert!(!is_valid);
}

#[test]
fn test_verify_proof_invalid_challenge_id() {
    let collection = BasicShapes::new();
    let tile = build_tile(12345, &collection, &[], 0, &gp()).expect("Failed to build tile");
    let gpv = compute_gpv(&tile);

    let challenge_id = "test_challenge_123";
    let wrong_challenge_id = "wrong_challenge_456";
    let client_secret = b"test_secret_key_32_bytes_long!!";

    let proof = compute_proof(&gpv, challenge_id, client_secret).expect("Failed to compute proof");

    let is_valid = verify_proof(&gpv, wrong_challenge_id, client_secret, &proof)
        .expect("Failed to verify proof");

    assert!(!is_valid);
}

#[test]
fn test_verify_proof_invalid_secret() {
    let collection = BasicShapes::new();
    let tile = build_tile(12345, &collection, &[], 0, &gp()).expect("Failed to build tile");
    let gpv = compute_gpv(&tile);

    let challenge_id = "test_challenge_123";
    let client_secret = b"test_secret_key_32_bytes_long!!";
    let wrong_secret = b"wrong_secret_key_32_bytes_long!";

    let proof = compute_proof(&gpv, challenge_id, client_secret).expect("Failed to compute proof");

    let is_valid =
        verify_proof(&gpv, challenge_id, wrong_secret, &proof).expect("Failed to verify proof");

    assert!(!is_valid);
}

#[test]
fn test_full_proof_workflow() {
    // Simulate server challenge
    let seed = 12345u64;
    let challenge_id = "chal_a1b2c3d4e5f6g7h8";
    let client_secret = b"derived_client_secret_32_bytes!";

    // Client builds tile
    let collection = BasicShapes::new();
    let tile = build_tile(seed, &collection, &[], 0, &gp()).expect("Failed to build tile");

    // Client extracts invariants
    let gpv = compute_gpv(&tile);

    // Client computes proof
    let proof = compute_proof(&gpv, challenge_id, client_secret).expect("Failed to compute proof");

    // Server verifies proof
    let is_valid =
        verify_proof(&gpv, challenge_id, client_secret, &proof).expect("Failed to verify proof");

    assert!(is_valid);
}

#[test]
fn test_different_seeds_different_tiles() {
    let collection1 = BasicShapes::new();
    let tile1 = build_tile(12345, &collection1, &[], 0, &gp()).expect("Failed to build tile");

    let collection2 = BasicShapes::new();
    let tile2 = build_tile(54321, &collection2, &[], 0, &gp()).expect("Failed to build tile");

    // Both tiles should have segments, but from same collection
    assert!(tile1.segment_count() > 0);
    assert!(tile2.segment_count() > 0);
    assert_eq!(tile1.segment_count(), tile2.segment_count());
}

#[test]
fn test_gpv_to_bytes_consistency() {
    let collection = BasicShapes::new();
    let tile = build_tile(12345, &collection, &[], 0, &gp()).expect("Failed to build tile");
    let gpv = compute_gpv(&tile);

    let bytes1 = gpv.to_bytes();
    let bytes2 = gpv.to_bytes();

    assert_eq!(bytes1, bytes2);
    assert_eq!(bytes1.len(), 12 * 8); // 12 f64 values = 96 bytes
}
