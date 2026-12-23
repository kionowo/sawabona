//! End-to-end tests for GPV (Geometric Proof Vector) dual-proof verification.
//!
//! Exercises the full challenge → prove → verify flow for the single canonical
//! protocol: secret-derived figure selection (`derive_figure_index`),
//! descriptor-bound proof key (`derive_proof_key`), secret-parameterized seeded
//! geometry (`derive_geo_params` + `build_tile`), and the canonical quantized
//! GPV. Mirrors the runtime in `sawabona-api/src/handlers/{gpv,geometric_proof,
//! licenses}.rs` and `sawabona-client/src/client.rs`.

use base64::Engine;
use sawabona_core::challenge::storage::{ChallengeRepository, ChallengeStorage};
use sawabona_core::challenge::{
    ChallengeConfig, ChallengeEngine, ChallengeParameters, OperationConfig,
};
use sawabona_core::crypto;
use sawabona_core::proof::{
    build_tile, compute_gpv, compute_proof, derive_figure_index, derive_geo_params,
    derive_proof_key, figure_descriptor, verify_proof,
};
use sawabona_core::targets::sets::resolve_collection;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Client-facing GeometricOp (same as sawabona-api/sawabona-client)
#[derive(Debug, Clone, Serialize, Deserialize)]
struct GeometricOp {
    op_type: String,
    params: BTreeMap<String, serde_json::Value>,
}

/// Convert engine format `{"type":"rotate","angle":90}` → GeometricOp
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

/// Convert GeometricOp back to engine format for tile building
fn geometric_op_to_engine_op(value: &serde_json::Value) -> serde_json::Value {
    let obj = match value.as_object() {
        Some(o) => o,
        None => return value.clone(),
    };
    let op_type = obj
        .get("op_type")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let mut engine_op = serde_json::Map::new();
    engine_op.insert(
        "type".to_string(),
        serde_json::Value::String(op_type.to_string()),
    );
    if let Some(params) = obj.get("params").and_then(|v| v.as_object()) {
        for (k, v) in params {
            engine_op.insert(k.clone(), v.clone());
        }
    }
    serde_json::Value::Object(engine_op)
}

fn make_challenge_config() -> ChallengeConfig {
    ChallengeConfig {
        version: "1.0".to_string(),
        challenge_type: "geometric".to_string(),
        target_set: "greek".to_string(),
        parameters: ChallengeParameters {
            max_ops: 4,
            min_ops: 2,
            ttl_seconds: 300,
            seed_range: [1_000_000, 9_999_999],
            proof_version: 1,
        },
        operations: vec![
            OperationConfig {
                r#type: "rotate".to_string(),
                enabled: true,
                weight: 30,
                params: {
                    let mut p = HashMap::new();
                    p.insert("angles".to_string(), serde_json::json!([90, 180, 270]));
                    p
                },
            },
            OperationConfig {
                r#type: "mirror_h".to_string(),
                enabled: true,
                weight: 20,
                params: HashMap::new(),
            },
            OperationConfig {
                r#type: "mirror_v".to_string(),
                enabled: true,
                weight: 20,
                params: HashMap::new(),
            },
            OperationConfig {
                r#type: "translate".to_string(),
                enabled: true,
                weight: 15,
                params: {
                    let mut p = HashMap::new();
                    p.insert("dx_range".to_string(), serde_json::json!([-2, 2]));
                    p.insert("dy_range".to_string(), serde_json::json!([-2, 2]));
                    p.insert("dz_range".to_string(), serde_json::json!([0, 0]));
                    p
                },
            },
        ],
        custom_sequences: Default::default(),
        security: Default::default(),
        monitoring: Default::default(),
    }
}

/// Derive the bootstrap secret exactly as client and server do.
fn bootstrap_secret(license_key: &str, device_hash: &str, challenge_id: &str) -> Vec<u8> {
    let code_hash = crypto::sha256_hex(b"geometric_proof_core");
    let info = format!("{}:{}:{}", device_hash, code_hash, challenge_id);
    crypto::derive_key(license_key.as_bytes(), info.as_bytes(), 32).unwrap()
}

/// Derive the descriptor-bound proof key and the selected figure index for a
/// target set — the way both client and server do.
fn proof_key_and_index(bootstrap: &[u8], challenge_id: &str, target_set: &str) -> (Vec<u8>, usize) {
    let collection = resolve_collection(target_set).expect("resolve collection");
    let figure_index = derive_figure_index(bootstrap, challenge_id, collection.count());
    let descriptor = figure_descriptor(collection.as_ref(), figure_index).expect("descriptor");
    let key = derive_proof_key(bootstrap, challenge_id, &descriptor);
    (key, figure_index)
}

/// Simulate client-side HMAC proof — keyed to the descriptor-bound proof key.
/// Returns the base64 proof and the bootstrap secret.
fn client_compute_hmac_proof(
    license_key: &str,
    device_hash: &str,
    challenge_id: &str,
    seed: u64,
    target_set: &str,
    ops: &[GeometricOp],
) -> (String, Vec<u8>) {
    let bootstrap = bootstrap_secret(license_key, device_hash, challenge_id);
    let (proof_key, _) = proof_key_and_index(&bootstrap, challenge_id, target_set);

    let mut proof_data = Vec::new();
    proof_data.extend_from_slice(&seed.to_le_bytes());
    proof_data.extend_from_slice(challenge_id.as_bytes());
    for op in ops {
        let op_json = serde_json::to_string(op).unwrap();
        let op_sig = crypto::hmac_sha256(&proof_key, op_json.as_bytes());
        proof_data.extend_from_slice(&op_sig);
    }
    let final_proof = crypto::hmac_sha256(&proof_key, &proof_data);
    let b64 = base64::engine::general_purpose::STANDARD.encode(&final_proof);
    (b64, bootstrap)
}

/// Simulate client-side GPV proof — seeded single selected figure, signed under
/// the descriptor-bound proof key over the canonical quantized GPV.
fn client_compute_gpv_proof(
    bootstrap: &[u8],
    challenge_id: &str,
    seed: u64,
    target_set: &str,
    ops_serialized: &[serde_json::Value],
) -> String {
    let collection = resolve_collection(target_set).expect("resolve collection");
    let (proof_key, figure_index) = proof_key_and_index(bootstrap, challenge_id, target_set);
    let engine_ops: Vec<serde_json::Value> = ops_serialized
        .iter()
        .map(geometric_op_to_engine_op)
        .collect();
    let geo_params = derive_geo_params(&proof_key, challenge_id);
    let tile = build_tile(
        seed,
        collection.as_ref(),
        &engine_ops,
        figure_index,
        &geo_params,
    )
    .expect("build seeded tile");
    let gpv = compute_gpv(&tile);
    let proof = compute_proof(&gpv, challenge_id, &proof_key).expect("compute GPV proof");
    base64::engine::general_purpose::STANDARD.encode(&proof)
}

// ─── TESTS ───────────────────────────────────────────────────────────────

#[tokio::test]
async fn test_dual_proof_full_flow() {
    // Full challenge → prove → verify flow: the HMAC proof and the GPV proof are
    // both signed under the descriptor-bound key, and the GPV tile is built from
    // the single *selected* figure with secret-derived geometry.
    let config = make_challenge_config();
    let engine = ChallengeEngine::new(config).unwrap();
    let storage = ChallengeStorage::new();

    let license_key = "SAW-PRO-1234-ABCD-5678";
    let device_hash = "device_fingerprint_abc123";

    // -- 1. Server: generate challenge --
    let mut challenge = engine.generate_challenge().unwrap();
    assert_eq!(
        challenge.proof_version, 1,
        "single canonical protocol is version 1"
    );
    challenge.bound_license_key = Some(license_key.to_string());
    challenge.bound_device_hash = Some(device_hash.to_string());
    challenge.require_gpv = true; // product has GPV enabled

    let geo_ops: Vec<GeometricOp> = challenge
        .operations
        .iter()
        .map(engine_op_to_geometric_op)
        .collect();
    challenge.operations = geo_ops
        .iter()
        .map(|op| serde_json::to_value(op).unwrap())
        .collect();

    let challenge_id = challenge.id.clone();
    let seed = challenge.seed;
    // Derived, not carried: the challenge no longer names a family.
    let bootstrap_for_family = bootstrap_secret(license_key, device_hash, &challenge.id);
    let target_set =
        sawabona_core::proof::derive_target_set(&bootstrap_for_family, &challenge.id).to_string();
    let stored_ops = challenge.operations.clone();
    storage.store(challenge).await.unwrap();

    // -- 2 & 3. Client: HMAC + GPV proofs --
    let (hmac_proof_b64, bootstrap) = client_compute_hmac_proof(
        license_key,
        device_hash,
        &challenge_id,
        seed,
        &target_set,
        &geo_ops,
    );
    let gpv_proof_b64 =
        client_compute_gpv_proof(&bootstrap, &challenge_id, seed, &target_set, &stored_ops);

    // -- 4. Server: re-derive the proof key and verify the HMAC proof --
    let retrieved = storage.get(&challenge_id).await.unwrap().unwrap();
    assert!(retrieved.require_gpv);

    let server_bootstrap = bootstrap_secret(license_key, device_hash, &challenge_id);
    let (server_key, figure_index) =
        proof_key_and_index(&server_bootstrap, &challenge_id, &target_set);

    let mut proof_data_bytes = Vec::new();
    proof_data_bytes.extend_from_slice(&seed.to_le_bytes());
    proof_data_bytes.extend_from_slice(challenge_id.as_bytes());
    for op in &retrieved.operations {
        let op_json = serde_json::to_string(op).unwrap();
        let op_sig = crypto::hmac_sha256(&server_key, op_json.as_bytes());
        proof_data_bytes.extend_from_slice(&op_sig);
    }
    let expected_proof = crypto::hmac_sha256(&server_key, &proof_data_bytes);
    let submitted_hmac = base64::engine::general_purpose::STANDARD
        .decode(&hmac_proof_b64)
        .unwrap();
    assert!(
        crypto::constant_time_compare(&expected_proof, &submitted_hmac),
        "HMAC proof must be valid under the descriptor-bound key"
    );

    // The descriptor-bound key must differ from the raw bootstrap secret.
    assert_ne!(
        server_key, server_bootstrap,
        "proof key must be descriptor-bound"
    );

    // -- 5. Server: rebuild the seeded SELECTED-figure tile and verify the GPV --
    let collection = resolve_collection(&target_set).expect("resolve target set");
    let engine_ops: Vec<serde_json::Value> = retrieved
        .operations
        .iter()
        .map(geometric_op_to_engine_op)
        .collect();
    let geo_params = derive_geo_params(&server_key, &challenge_id);
    let tile = build_tile(
        seed,
        collection.as_ref(),
        &engine_ops,
        figure_index,
        &geo_params,
    )
    .expect("rebuild seeded tile");
    let gpv = compute_gpv(&tile);
    let gpv_proof_bytes = base64::engine::general_purpose::STANDARD
        .decode(&gpv_proof_b64)
        .unwrap();
    assert!(
        verify_proof(&gpv, &challenge_id, &server_key, &gpv_proof_bytes).unwrap(),
        "GPV proof must be valid"
    );

    // -- 6. Consume challenge --
    storage.remove(&challenge_id).await.unwrap();
    assert!(storage.get(&challenge_id).await.unwrap().is_none());
}

#[tokio::test]
async fn test_gpv_proof_rejected_when_wrong_secret() {
    let config = make_challenge_config();
    let engine = ChallengeEngine::new(config).unwrap();

    let license_key = "SAW-PRO-WRONG-KEY-9999";
    let device_hash = "device_abc";

    let mut challenge = engine.generate_challenge().unwrap();
    challenge.bound_license_key = Some(license_key.to_string());
    challenge.bound_device_hash = Some(device_hash.to_string());
    challenge.require_gpv = true;

    let geo_ops: Vec<GeometricOp> = challenge
        .operations
        .iter()
        .map(engine_op_to_geometric_op)
        .collect();
    challenge.operations = geo_ops
        .iter()
        .map(|op| serde_json::to_value(op).unwrap())
        .collect();
    // Derived, not carried: the challenge no longer names a family.
    let bootstrap_for_family = bootstrap_secret(license_key, device_hash, &challenge.id);
    let target_set =
        sawabona_core::proof::derive_target_set(&bootstrap_for_family, &challenge.id).to_string();

    let (_, bootstrap) = client_compute_hmac_proof(
        license_key,
        device_hash,
        &challenge.id,
        challenge.seed,
        &target_set,
        &geo_ops,
    );
    let gpv_proof_b64 = client_compute_gpv_proof(
        &bootstrap,
        &challenge.id,
        challenge.seed,
        &target_set,
        &challenge.operations,
    );

    // Server rebuilds with a DIFFERENT bootstrap secret (wrong license key).
    let wrong_bootstrap = b"totally_wrong_secret_32_bytes!!!".to_vec();
    let (wrong_key, wrong_idx) = proof_key_and_index(&wrong_bootstrap, &challenge.id, &target_set);
    let collection = resolve_collection(&target_set).unwrap();
    let engine_ops: Vec<serde_json::Value> = challenge
        .operations
        .iter()
        .map(geometric_op_to_engine_op)
        .collect();
    let geo_params = derive_geo_params(&wrong_key, &challenge.id);
    let tile = build_tile(
        challenge.seed,
        collection.as_ref(),
        &engine_ops,
        wrong_idx,
        &geo_params,
    )
    .unwrap();
    let gpv = compute_gpv(&tile);
    let gpv_proof_bytes = base64::engine::general_purpose::STANDARD
        .decode(&gpv_proof_b64)
        .unwrap();
    assert!(
        !verify_proof(&gpv, &challenge.id, &wrong_key, &gpv_proof_bytes).unwrap(),
        "GPV proof must fail with wrong secret"
    );
}

#[tokio::test]
async fn test_gpv_proof_rejected_when_tampered_ops() {
    let config = make_challenge_config();
    let engine = ChallengeEngine::new(config).unwrap();

    let license_key = "SAW-TAMPER-TEST";
    let device_hash = "device_tamper";

    let mut challenge = engine.generate_challenge().unwrap();
    challenge.bound_license_key = Some(license_key.to_string());
    challenge.bound_device_hash = Some(device_hash.to_string());
    challenge.require_gpv = true;

    let geo_ops: Vec<GeometricOp> = challenge
        .operations
        .iter()
        .map(engine_op_to_geometric_op)
        .collect();
    challenge.operations = geo_ops
        .iter()
        .map(|op| serde_json::to_value(op).unwrap())
        .collect();
    // Derived, not carried: the challenge no longer names a family.
    let bootstrap_for_family = bootstrap_secret(license_key, device_hash, &challenge.id);
    let target_set =
        sawabona_core::proof::derive_target_set(&bootstrap_for_family, &challenge.id).to_string();

    // Client computes GPV proof with the real ops.
    let (_, bootstrap) = client_compute_hmac_proof(
        license_key,
        device_hash,
        &challenge.id,
        challenge.seed,
        &target_set,
        &geo_ops,
    );
    let gpv_proof_b64 = client_compute_gpv_proof(
        &bootstrap,
        &challenge.id,
        challenge.seed,
        &target_set,
        &challenge.operations,
    );

    // Server rebuilds the tile with TAMPERED ops (extra rotate).
    let mut tampered_ops = challenge.operations.clone();
    tampered_ops.push(serde_json::json!({"op_type": "rotate", "params": {"angle": 45}}));

    let (server_key, figure_index) = proof_key_and_index(&bootstrap, &challenge.id, &target_set);
    let collection = resolve_collection(&target_set).unwrap();
    let engine_ops: Vec<serde_json::Value> =
        tampered_ops.iter().map(geometric_op_to_engine_op).collect();
    let geo_params = derive_geo_params(&server_key, &challenge.id);
    let tile = build_tile(
        challenge.seed,
        collection.as_ref(),
        &engine_ops,
        figure_index,
        &geo_params,
    )
    .unwrap();
    let gpv = compute_gpv(&tile);
    let gpv_proof_bytes = base64::engine::general_purpose::STANDARD
        .decode(&gpv_proof_b64)
        .unwrap();
    assert!(
        !verify_proof(&gpv, &challenge.id, &server_key, &gpv_proof_bytes).unwrap(),
        "GPV proof must fail when ops are tampered"
    );
}

#[tokio::test]
async fn test_hmac_only_when_gpv_not_required() {
    let config = make_challenge_config();
    let engine = ChallengeEngine::new(config).unwrap();
    let storage = ChallengeStorage::new();

    let license_key = "SAW-HMAC-ONLY";
    let device_hash = "device_hmac";

    let mut challenge = engine.generate_challenge().unwrap();
    challenge.bound_license_key = Some(license_key.to_string());
    challenge.bound_device_hash = Some(device_hash.to_string());
    challenge.require_gpv = false; // GPV NOT required

    let geo_ops: Vec<GeometricOp> = challenge
        .operations
        .iter()
        .map(engine_op_to_geometric_op)
        .collect();
    challenge.operations = geo_ops
        .iter()
        .map(|op| serde_json::to_value(op).unwrap())
        .collect();

    let challenge_id = challenge.id.clone();
    let seed = challenge.seed;
    // Derived, not carried: the challenge no longer names a family.
    let bootstrap_for_family = bootstrap_secret(license_key, device_hash, &challenge.id);
    let target_set =
        sawabona_core::proof::derive_target_set(&bootstrap_for_family, &challenge.id).to_string();
    storage.store(challenge).await.unwrap();

    // Client computes only the HMAC proof (no GPV).
    let (hmac_proof_b64, _) = client_compute_hmac_proof(
        license_key,
        device_hash,
        &challenge_id,
        seed,
        &target_set,
        &geo_ops,
    );

    // Server verifies HMAC only.
    let retrieved = storage.get(&challenge_id).await.unwrap().unwrap();
    assert!(!retrieved.require_gpv);

    let server_bootstrap = bootstrap_secret(license_key, device_hash, &challenge_id);
    let (server_key, _) = proof_key_and_index(&server_bootstrap, &challenge_id, &target_set);

    let mut proof_data_bytes = Vec::new();
    proof_data_bytes.extend_from_slice(&seed.to_le_bytes());
    proof_data_bytes.extend_from_slice(challenge_id.as_bytes());
    for op in &retrieved.operations {
        let op_json = serde_json::to_string(op).unwrap();
        let op_sig = crypto::hmac_sha256(&server_key, op_json.as_bytes());
        proof_data_bytes.extend_from_slice(&op_sig);
    }
    let expected_proof = crypto::hmac_sha256(&server_key, &proof_data_bytes);
    let submitted = base64::engine::general_purpose::STANDARD
        .decode(&hmac_proof_b64)
        .unwrap();
    assert!(
        crypto::constant_time_compare(&expected_proof, &submitted),
        "HMAC-only flow must still work when GPV not required"
    );
}

#[test]
fn test_resolve_collection_all_sets() {
    let sets = [
        "greek",
        "zodiac",
        "geometric_forms",
        "basic_shapes",
        "polygons",
        "advanced_shapes",
        "extended_polygons",
        "stars",
        "quadrilaterals",
        "composite_forms",
    ];
    for name in &sets {
        let coll = resolve_collection(name);
        assert!(
            coll.is_some(),
            "resolve_collection('{}') must succeed",
            name
        );
        let coll = coll.unwrap();
        assert!(coll.count() > 0, "'{}' must have figures", name);
    }
    assert!(resolve_collection("nonexistent").is_none());
}

#[test]
fn test_gpv_deterministic_across_rebuilds() {
    // Same bootstrap + challenge id + seed + ops → same selected figure, same
    // geometry params, same GPV, same proof.
    let bootstrap = b"deterministic-bootstrap-32-bytes";
    let challenge_id = "det-challenge";
    let seed = 7654321u64;
    let target_set = "greek";
    let ops = vec![
        serde_json::json!({"type": "rotate", "angle": 90}),
        serde_json::json!({"type": "mirror_h"}),
    ];

    let collection = resolve_collection(target_set).unwrap();
    let (key, idx) = proof_key_and_index(bootstrap, challenge_id, target_set);
    let geo = derive_geo_params(&key, challenge_id);

    let tile1 = build_tile(seed, collection.as_ref(), &ops, idx, &geo).unwrap();
    let tile2 = build_tile(seed, collection.as_ref(), &ops, idx, &geo).unwrap();
    assert_eq!(
        compute_gpv(&tile1).to_bytes(),
        compute_gpv(&tile2).to_bytes(),
        "GPV must be deterministic"
    );
}

#[test]
fn test_changing_figure_changes_proof() {
    // Two distinct selected figures of the same collection must produce
    // different proof keys AND different GPV proof bytes — the user-visible
    // security property (flipping the chosen primitive changes the proof).
    let bootstrap = b"divergence-bootstrap-32-bytes!!!";
    let challenge_id = "divergence-challenge";
    let target_set = "geometric_forms";
    let seed = 13579u64;

    let collection = resolve_collection(target_set).unwrap();
    let idx_a = 19usize; // Parallelogram
    let idx_b = 20usize; // Cross
    let desc_a = figure_descriptor(collection.as_ref(), idx_a).unwrap();
    let desc_b = figure_descriptor(collection.as_ref(), idx_b).unwrap();
    assert_ne!(desc_a, desc_b, "selected descriptors must differ");

    let key_a = derive_proof_key(bootstrap, challenge_id, &desc_a);
    let key_b = derive_proof_key(bootstrap, challenge_id, &desc_b);
    assert_ne!(key_a, key_b, "different figures must derive different keys");

    let geo_a = derive_geo_params(&key_a, challenge_id);
    let geo_b = derive_geo_params(&key_b, challenge_id);
    let tile_a = build_tile(seed, collection.as_ref(), &[], idx_a, &geo_a).unwrap();
    let tile_b = build_tile(seed, collection.as_ref(), &[], idx_b, &geo_b).unwrap();
    let proof_a = compute_proof(&compute_gpv(&tile_a), challenge_id, &key_a).unwrap();
    let proof_b = compute_proof(&compute_gpv(&tile_b), challenge_id, &key_b).unwrap();
    assert_ne!(
        proof_a, proof_b,
        "different figures must yield different proofs"
    );
}

#[test]
fn test_gpv_proof_rejected_when_wrong_figure_index() {
    // Attacker scenario: the verifier guesses the wrong figure. A proof keyed to
    // the correct figure must NOT verify against a tile/key derived from a
    // different (off-by-one) figure index.
    let bootstrap = b"wrong-figure-bootstrap-32-bytes!";
    let challenge_id = "chal_wrongfig_0000001";
    let seed = 112233u64;
    let target_set = "geometric_forms";
    let ops = vec![serde_json::json!({"type": "mirror_h"})];

    let collection = resolve_collection(target_set).unwrap();
    let count = collection.count();

    // Correct proof.
    let correct_idx = derive_figure_index(bootstrap, challenge_id, count);
    let correct_desc = figure_descriptor(collection.as_ref(), correct_idx).unwrap();
    let correct_key = derive_proof_key(bootstrap, challenge_id, &correct_desc);
    let correct_geo = derive_geo_params(&correct_key, challenge_id);
    let correct_tile =
        build_tile(seed, collection.as_ref(), &ops, correct_idx, &correct_geo).unwrap();
    let proof = compute_proof(&compute_gpv(&correct_tile), challenge_id, &correct_key).unwrap();

    // Verifier guesses the WRONG (off-by-one) figure index.
    let wrong_idx = (correct_idx + 1) % count;
    assert_ne!(
        correct_idx, wrong_idx,
        "off-by-one index must actually differ"
    );
    let wrong_desc = figure_descriptor(collection.as_ref(), wrong_idx).unwrap();
    let wrong_key = derive_proof_key(bootstrap, challenge_id, &wrong_desc);
    let wrong_geo = derive_geo_params(&wrong_key, challenge_id);
    let wrong_tile = build_tile(seed, collection.as_ref(), &ops, wrong_idx, &wrong_geo).unwrap();
    let wrong_gpv = compute_gpv(&wrong_tile);
    assert!(
        !verify_proof(&wrong_gpv, challenge_id, &wrong_key, &proof).unwrap(),
        "GPV proof must be rejected when the verifier uses the wrong figure index"
    );
}

// ─── KNOWN-ANSWER VECTOR ───────────────────────────────────────────────────
//
// Pins the canonical wire format to fixed, hard-coded proof bytes computed from
// frozen inputs (license key, device hash, challenge id, seed, ops, target set)
// so that ANY change to the build/invariant/proof pipeline — segment ordering,
// quantization, figure selection, descriptor binding, seeded geometry — surfaces
// here as a failed assertion rather than as a silent wire incompatibility.

/// Golden GPV proof for the fixed inputs in `test_gpv_known_answer_vector`.
const EXPECTED_KAT_PROOF_HEX: &str =
    "433b67c2c12e1d10ec6851de975731af7b5dd74e525c2428257b0a9ef9ddad9e";

#[test]
fn test_gpv_known_answer_vector() {
    // Frozen inputs — never change these without regenerating the constant.
    let license_key = "SAW-KAT-FIXED-KEY";
    let device_hash = "kat-device-hash";
    let challenge_id = "chal_kat0000000001";
    let seed = 7654321u64;
    let target_set = "geometric_forms";
    let ops = vec![serde_json::json!({"type": "rotate", "angle": 180})];

    // Canonical derivation chain: bootstrap → figure index → descriptor →
    // descriptor-bound proof key → secret-derived GeoParams → seeded single
    // selected-figure tile → canonical (quantized) GPV → proof.
    let bootstrap = bootstrap_secret(license_key, device_hash, challenge_id);
    let collection = resolve_collection(target_set).unwrap();
    let figure_index = derive_figure_index(&bootstrap, challenge_id, collection.count());
    let descriptor = figure_descriptor(collection.as_ref(), figure_index).unwrap();
    let proof_key = derive_proof_key(&bootstrap, challenge_id, &descriptor);
    let geo_params = derive_geo_params(&proof_key, challenge_id);
    let tile = build_tile(seed, collection.as_ref(), &ops, figure_index, &geo_params).unwrap();
    let gpv = compute_gpv(&tile);
    let proof = compute_proof(&gpv, challenge_id, &proof_key).unwrap();

    assert_eq!(
        hex::encode(&proof),
        EXPECTED_KAT_PROOF_HEX,
        "GPV proof drifted from the pinned known-answer vector"
    );
}
