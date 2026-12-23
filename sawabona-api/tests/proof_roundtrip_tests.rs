//! Integration tests verifying the challenge→prove→validate proof round-trip.
//!
//! These tests ensure that the server-side verification logic hashes the
//! exact same operation bytes that clients (Rust + Python SDKs) produce,
//! catching any serialization format mismatch.

use base64::{engine::general_purpose, Engine};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// GeometricOp — mirrors the API handler struct and the client types.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct GeometricOp {
    op_type: String,
    params: BTreeMap<String, serde_json::Value>,
}

/// Convert engine-internal format to the client-facing GeometricOp (same as
/// `engine_op_to_geometric_op` in the handler).
fn engine_op_to_geometric_op(value: &serde_json::Value) -> GeometricOp {
    let obj = value.as_object();
    let op_type = obj
        .and_then(|m| m.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    let params: BTreeMap<String, serde_json::Value> = obj
        .map(|m| {
            m.iter()
                .filter(|(k, _)| k.as_str() != "type")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();

    GeometricOp { op_type, params }
}

/// Simulate client-side proof computation (mirrors both Rust and Python SDKs).
fn client_compute_proof(
    license_key: &str,
    device_hash: &str,
    challenge_id: &str,
    seed: u64,
    ops: &[GeometricOp],
) -> String {
    let code_hash = sawabona_core::crypto::sha256_hex(b"geometric_proof_core");
    let info = format!("{}:{}:{}", device_hash, code_hash, challenge_id);
    let client_secret =
        sawabona_core::crypto::derive_key(license_key.as_bytes(), info.as_bytes(), 32).unwrap();

    let mut proof_data = Vec::new();
    proof_data.extend_from_slice(&seed.to_le_bytes());
    proof_data.extend_from_slice(challenge_id.as_bytes());

    for op in ops {
        let op_json = serde_json::to_string(op).unwrap();
        let op_sig = sawabona_core::crypto::hmac_sha256(&client_secret, op_json.as_bytes());
        proof_data.extend_from_slice(&op_sig);
    }

    let final_proof = sawabona_core::crypto::hmac_sha256(&client_secret, &proof_data);
    general_purpose::STANDARD.encode(&final_proof)
}

/// Simulate server-side proof verification (mirrors validate_license + verify_proof).
fn server_verify_proof(
    license_key: &str,
    device_hash: &str,
    challenge_id: &str,
    seed: u64,
    stored_ops: &[serde_json::Value], // operations stored in challenge storage
    submitted_proof_b64: &str,
) -> bool {
    let code_hash = sawabona_core::crypto::sha256_hex(b"geometric_proof_core");
    let info = format!("{}:{}:{}", device_hash, code_hash, challenge_id);
    let client_secret =
        sawabona_core::crypto::derive_key(license_key.as_bytes(), info.as_bytes(), 32).unwrap();

    let mut proof_data_bytes = Vec::new();
    proof_data_bytes.extend_from_slice(&seed.to_le_bytes());
    proof_data_bytes.extend_from_slice(challenge_id.as_bytes());

    for op in stored_ops {
        let op_json = serde_json::to_string(op).unwrap();
        let op_sig = sawabona_core::crypto::hmac_sha256(&client_secret, op_json.as_bytes());
        proof_data_bytes.extend_from_slice(&op_sig);
    }

    let expected = sawabona_core::crypto::hmac_sha256(&client_secret, &proof_data_bytes);
    let submitted = general_purpose::STANDARD
        .decode(submitted_proof_b64)
        .unwrap();
    sawabona_core::crypto::constant_time_compare(&expected, &submitted)
}

#[test]
fn test_proof_roundtrip_with_canonical_ops() {
    // --- Simulate generate_challenge: engine produces raw ops ---
    let engine_ops: Vec<serde_json::Value> = vec![
        serde_json::json!({"type": "rotate", "angle": 90}),
        serde_json::json!({"type": "translate", "dx": 1, "dy": -1, "dz": 0}),
    ];

    let challenge_id = "chal_test_roundtrip";
    let seed: u64 = 42;
    let license_key = "test_license_key_123";
    let device_hash = "abcdef1234567890";

    // --- Server transforms ops to client format (GeometricOp) ---
    let client_ops: Vec<GeometricOp> = engine_ops.iter().map(engine_op_to_geometric_op).collect();

    // --- Server stores canonical (client-facing) form ---
    let stored_ops: Vec<serde_json::Value> = client_ops
        .iter()
        .map(|op| serde_json::to_value(op).unwrap())
        .collect();

    // --- Client receives GeometricOps and computes proof ---
    let proof_b64 = client_compute_proof(license_key, device_hash, challenge_id, seed, &client_ops);

    // --- Server verifies proof against stored (canonical) ops ---
    assert!(
        server_verify_proof(
            license_key,
            device_hash,
            challenge_id,
            seed,
            &stored_ops,
            &proof_b64,
        ),
        "Round-trip proof verification must succeed when stored ops use canonical format"
    );
}

#[test]
fn test_proof_fails_with_engine_format_ops() {
    // Demonstrate that storing raw engine ops (the old bug) causes failure.
    let engine_ops: Vec<serde_json::Value> =
        vec![serde_json::json!({"type": "rotate", "angle": 90})];

    let challenge_id = "chal_test_mismatch";
    let seed: u64 = 99;
    let license_key = "key_mismatch_test";
    let device_hash = "device_mismatch";

    // Client receives transformed ops
    let client_ops: Vec<GeometricOp> = engine_ops.iter().map(engine_op_to_geometric_op).collect();

    // Client computes proof from client_ops
    let proof_b64 = client_compute_proof(license_key, device_hash, challenge_id, seed, &client_ops);

    // Server verifies against RAW engine ops (the old broken behavior)
    let valid = server_verify_proof(
        license_key,
        device_hash,
        challenge_id,
        seed,
        &engine_ops, // raw engine format — mismatch!
        &proof_b64,
    );

    assert!(
        !valid,
        "Proof must FAIL when server uses engine-format ops but client signed GeometricOp-format"
    );
}

#[test]
fn test_proof_roundtrip_empty_ops() {
    let challenge_id = "chal_empty";
    let seed: u64 = 1;
    let license_key = "key_empty";
    let device_hash = "dev_empty";

    let client_ops: Vec<GeometricOp> = vec![];
    let stored_ops: Vec<serde_json::Value> = vec![];

    let proof = client_compute_proof(license_key, device_hash, challenge_id, seed, &client_ops);

    assert!(server_verify_proof(
        license_key,
        device_hash,
        challenge_id,
        seed,
        &stored_ops,
        &proof,
    ));
}

#[test]
fn test_proof_roundtrip_multiple_ops() {
    let engine_ops: Vec<serde_json::Value> = vec![
        serde_json::json!({"type": "mirror_h"}),
        serde_json::json!({"type": "scale", "factor": 2.0}),
        serde_json::json!({"type": "shear", "factor": 0.3}),
    ];

    let challenge_id = "chal_multi";
    let seed: u64 = 77777;
    let license_key = "multi_op_key";
    let device_hash = "multi_device";

    let client_ops: Vec<GeometricOp> = engine_ops.iter().map(engine_op_to_geometric_op).collect();
    let stored_ops: Vec<serde_json::Value> = client_ops
        .iter()
        .map(|op| serde_json::to_value(op).unwrap())
        .collect();

    let proof = client_compute_proof(license_key, device_hash, challenge_id, seed, &client_ops);

    assert!(server_verify_proof(
        license_key,
        device_hash,
        challenge_id,
        seed,
        &stored_ops,
        &proof,
    ));
}

#[test]
fn test_wrong_proof_rejected() {
    let engine_ops: Vec<serde_json::Value> =
        vec![serde_json::json!({"type": "rotate", "angle": 45})];

    let challenge_id = "chal_wrong";
    let seed: u64 = 12345;
    let license_key = "wrong_key_test";
    let device_hash = "dev_wrong";

    let client_ops: Vec<GeometricOp> = engine_ops.iter().map(engine_op_to_geometric_op).collect();
    let stored_ops: Vec<serde_json::Value> = client_ops
        .iter()
        .map(|op| serde_json::to_value(op).unwrap())
        .collect();

    // Compute proof with different key
    let bad_proof = client_compute_proof(
        "totally_different_key",
        device_hash,
        challenge_id,
        seed,
        &client_ops,
    );

    assert!(!server_verify_proof(
        license_key,
        device_hash,
        challenge_id,
        seed,
        &stored_ops,
        &bad_proof,
    ));
}

#[test]
fn test_replayed_challenge_different_id_rejected() {
    let engine_ops: Vec<serde_json::Value> =
        vec![serde_json::json!({"type": "rotate", "angle": 90})];

    let seed: u64 = 42;
    let license_key = "replay_key";
    let device_hash = "replay_dev";

    let client_ops: Vec<GeometricOp> = engine_ops.iter().map(engine_op_to_geometric_op).collect();
    let stored_ops: Vec<serde_json::Value> = client_ops
        .iter()
        .map(|op| serde_json::to_value(op).unwrap())
        .collect();

    // Client computes proof for challenge A
    let proof = client_compute_proof(license_key, device_hash, "chal_A", seed, &client_ops);

    // Server tries to verify against challenge B
    assert!(!server_verify_proof(
        license_key,
        device_hash,
        "chal_B",
        seed,
        &stored_ops,
        &proof,
    ));
}
