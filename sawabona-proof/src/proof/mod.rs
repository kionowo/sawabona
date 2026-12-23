//! Geometric proof challenge-response system
//!
//! This module implements the core cryptographic proof system for geometric challenges.
//! It provides:
//!
//! - **Tile Building**: Extract segments from geometric figures and apply transformations
//! - **Invariant Extraction**: Compute geometric invariants (center of mass, perimeter, angles)
//! - **Proof Generation**: Create HMAC-SHA256 proofs from geometric proof vectors
//! - **Proof Verification**: Verify proofs using constant-time comparison
//!
//! # Example
//!
//! ```ignore
//! use sawabona_core::proof::{
//!     build_tile, compute_gpv, compute_proof, derive_figure_index, derive_target_set,
//!     derive_proof_key, figure_descriptor, derive_geo_params,
//! };
//! use sawabona_core::targets::sets::BasicShapes;
//!
//! let collection = BasicShapes::new();
//!
//! // Both sides derive which figure to use and the descriptor-bound proof key.
//! let figure_index = derive_figure_index(bootstrap_secret, challenge_id, collection.count());
//! let descriptor = figure_descriptor(&collection, figure_index).unwrap();
//! let proof_key = derive_proof_key(bootstrap_secret, challenge_id, &descriptor);
//!
//! // Build the seeded single-figure tile, extract the canonical GPV, sign it.
//! let geo = derive_geo_params(&proof_key, challenge_id);
//! let tile = build_tile(12345, &collection, &[], figure_index, &geo)?;
//! let gpv = compute_gpv(&tile);
//! let proof = compute_proof(&gpv, challenge_id, &proof_key)?;
//! ```

/// Computing and verifying a proof. Named for what it does: a module called
/// `proof` inside a module called `proof` said its own path twice.
pub mod compute;
pub mod invariants;
pub mod selection;
pub mod tile;

pub use compute::{compute_proof, verify_proof};
pub use invariants::{
    canonicalize_segments, compute_gpv, extract_invariants, GeometricProofVector,
};
pub use selection::{
    derive_figure_index, derive_geo_params, derive_proof_key, derive_target_set, figure_descriptor,
    GeoParams,
};
pub use tile::{build_tile, GeoProofTile};
