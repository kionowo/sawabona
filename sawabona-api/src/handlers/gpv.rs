//! Shared GPV (Geometric Proof Vector) verification.
//!
//! Single authoritative tile-rebuild path used by **both** consumer entry
//! points:
//!   - `/geometric-proof/prove` (`handlers::geometric_proof::verify_proof`)
//!   - `/licenses/validate`     (`handlers::licenses::validate_license`, the
//!     path the SDK's `LicenseClient::validate()` drives)
//!
//! Extracted so the figure-selection hardening (`derive_figure_index` +
//! `derive_proof_key` + seeded `build_tile`) cannot drift between the two
//! endpoints.

use serde_json::Value;

use sawabona_core::challenge::Challenge;

use crate::error::ApiError;

/// Convert a stored client-facing `GeometricOp` value (`{op_type, params}`)
/// back into the engine format (`{type, ...params}`) that `build_tile` expects.
/// The single canonical implementation so the `/licenses/validate` and
/// `/geometric-proof/prove` paths rebuild byte-identical tiles.
pub fn geometric_op_to_engine_op(value: &Value) -> Value {
    let obj = match value.as_object() {
        Some(o) => o,
        None => return value.clone(),
    };

    let op_type = obj
        .get("op_type")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");

    let mut engine_op = serde_json::Map::new();
    engine_op.insert("type".to_string(), Value::String(op_type.to_string()));

    if let Some(params) = obj.get("params").and_then(|v| v.as_object()) {
        for (k, v) in params {
            engine_op.insert(k.clone(), v.clone());
        }
    }

    Value::Object(engine_op)
}

/// Rebuild the tile for `challenge` and verify the submitted GPV proof.
///
/// `bootstrap_secret` is the client secret (HKDF over
/// `device_hash:code_hash:challenge_id`). The canonical protocol selects a
/// single figure via `derive_figure_index` (keyed to `bootstrap_secret`), folds
/// that figure's canonical descriptor into the *final* proof key via
/// `derive_proof_key`, derives the secret geometry parameters via
/// `derive_geo_params`, and rebuilds the seeded single-figure tile with
/// `build_tile` — so both the GPV *and* its signing key are keyed to the
/// selected primitive. The GPV is the canonical (quantized) vector, so client
/// and server stay byte-identical across platforms.
///
/// Returns `Ok(true)` when the submitted proof matches the recomputed GPV,
/// `Ok(false)` when it does not, and `Err` only on infrastructure failures
/// (unknown target set, tile rebuild error, verifier error).
pub fn verify_gpv_proof(
    challenge: &Challenge,
    bootstrap_secret: &[u8],
    gpv_proof_bytes: &[u8],
) -> Result<bool, ApiError> {
    // Which family this challenge draws from is derived from the bootstrap
    // secret, not carried in the challenge and never sent to the client. An
    // observer who reads the traffic learns neither the family nor the figure.
    let target_set = sawabona_core::proof::derive_target_set(bootstrap_secret, &challenge.id);
    let collection = sawabona_core::targets::resolve_collection(target_set).ok_or_else(|| {
        ApiError::InternalServerError(format!("Unknown target set: {target_set}"))
    })?;

    // Convert stored ops (GeometricOp format) back to engine format for tile building.
    let engine_ops: Vec<Value> = challenge
        .operations
        .iter()
        .map(geometric_op_to_engine_op)
        .collect();

    // Select the figure from the bootstrap secret, fold its descriptor into the
    // final proof key, derive the secret geometry parameters from that key, and
    // rebuild the seeded single-figure tile. Both the GPV and its signing key are
    // keyed to the selected primitive.
    let figure_index = sawabona_core::proof::derive_figure_index(
        bootstrap_secret,
        &challenge.id,
        collection.count(),
    );
    let descriptor = sawabona_core::proof::figure_descriptor(collection.as_ref(), figure_index)
        .ok_or_else(|| {
            ApiError::InternalServerError(format!(
                "Figure index {} out of bounds for target set {}",
                figure_index, target_set
            ))
        })?;
    let proof_key =
        sawabona_core::proof::derive_proof_key(bootstrap_secret, &challenge.id, &descriptor);
    let geo_params = sawabona_core::proof::derive_geo_params(&proof_key, &challenge.id);
    let tile = sawabona_core::proof::build_tile(
        challenge.seed,
        collection.as_ref(),
        &engine_ops,
        figure_index,
        &geo_params,
    )
    .map_err(|e| ApiError::InternalServerError(format!("Tile rebuild failed: {}", e)))?;

    // Extract the canonical (quantized) GPV and verify the submitted proof.
    let gpv = sawabona_core::proof::compute_gpv(&tile);
    sawabona_core::proof::verify_proof(&gpv, &challenge.id, &proof_key, gpv_proof_bytes)
        .map_err(|e| ApiError::InternalServerError(format!("GPV verification failed: {}", e)))
}
