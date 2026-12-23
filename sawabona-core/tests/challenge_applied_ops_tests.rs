//! A signed challenge only carries operations the geometric proof applies.
//!
//! `scale` and `shear` were issued (`scale` on by default) while
//! `sawabona_proof::proof::build_tile` skipped them, and a translate's `dz` was
//! issued while the figures are flat: a signed challenge claimed operations
//! that changed nothing. The engine now refuses them at config load and at
//! generation. These tests pin both halves: what the engine refuses, and that
//! the kernel really does apply every operation the engine may still issue.

use sawabona_core::challenge::config::{
    ChallengeConfig, ChallengeParameters, CustomSequences, OperationConfig, OperationSequence,
    APPLIED_OPERATIONS,
};
use sawabona_core::challenge::ChallengeEngine;
use sawabona_proof::proof::{build_tile, derive_geo_params};
use sawabona_proof::targets::sets::BasicShapes;
use serde_json::json;
use std::collections::HashMap;

fn op(kind: &str, enabled: bool, params: serde_json::Value) -> OperationConfig {
    OperationConfig {
        r#type: kind.to_string(),
        enabled,
        weight: 10,
        params: serde_json::from_value::<HashMap<String, serde_json::Value>>(params).unwrap(),
    }
}

fn config_with(extra: Vec<OperationConfig>) -> ChallengeConfig {
    let mut ops = vec![op("rotate", true, json!({"angles": [90, 180, 270]}))];
    ops.extend(extra);
    ChallengeConfig {
        version: "1.0".to_string(),
        challenge_type: "geometric".to_string(),
        target_set: "greek".to_string(),
        parameters: ChallengeParameters {
            max_ops: 5,
            min_ops: 2,
            ttl_seconds: 300,
            seed_range: [1, 1_000_000],
            proof_version: 1,
        },
        operations: ops,
        custom_sequences: CustomSequences::default(),
        security: Default::default(),
        monitoring: Default::default(),
    }
}

fn refusal(cfg: &ChallengeConfig) -> String {
    cfg.validate()
        .expect_err("this configuration must be refused")
        .to_string()
}

#[test]
fn an_enabled_scale_is_refused_at_load() {
    let cfg = config_with(vec![op(
        "scale",
        true,
        json!({"scale_factors": [0.5, 2.0]}),
    )]);
    assert!(refusal(&cfg).contains("'scale' is not applied"));
    // And the engine cannot be built from it.
    assert!(ChallengeEngine::new(cfg).is_err());
}

#[test]
fn an_enabled_shear_is_refused_at_load() {
    let cfg = config_with(vec![op("shear", true, json!({"shear_range": [-0.5, 0.5]}))]);
    assert!(refusal(&cfg).contains("'shear' is not applied"));
    assert!(ChallengeEngine::new(cfg).is_err());
}

#[test]
fn an_enabled_unknown_operation_is_refused_at_load() {
    // It used to pass validation and fail every challenge at generation.
    let cfg = config_with(vec![op("skew", true, json!({}))]);
    assert!(refusal(&cfg).contains("'skew' is not applied"));
}

#[test]
fn a_disabled_scale_or_shear_is_never_issued_and_may_stay() {
    let cfg = config_with(vec![
        op("scale", false, json!({"scale_factors": [2.0]})),
        op("shear", false, json!({"shear_range": [-0.5, 0.5]})),
    ]);
    cfg.validate()
        .expect("a disabled entry is documentation, not an operation");
}

#[test]
fn a_non_zero_dz_range_is_refused_at_load() {
    for dz in [
        json!([-1, 1]),
        json!([0, 1]),
        json!([1, 1]),
        json!([0]),
        json!("0"),
    ] {
        let cfg = config_with(vec![op(
            "translate",
            true,
            json!({"dx_range": [-2, 2], "dy_range": [-2, 2], "dz_range": dz}),
        )]);
        assert!(
            refusal(&cfg).contains("dz_range' must be [0, 0]"),
            "dz_range {dz} must be refused"
        );
    }
    let flat = config_with(vec![op(
        "translate",
        true,
        json!({"dx_range": [-2, 2], "dy_range": [-2, 2], "dz_range": [0, 0]}),
    )]);
    flat.validate()
        .expect("dz_range [0, 0] is the flat translation");
}

#[test]
fn a_custom_sequence_is_held_to_the_same_rule() {
    let mut cfg = config_with(vec![]);
    cfg.custom_sequences = CustomSequences {
        enabled: true,
        sequences: vec![OperationSequence {
            name: "zoom".to_string(),
            ops: vec![
                json!({"type": "rotate", "angle": 90}),
                json!({"type": "scale", "factor": 2.0}),
            ],
        }],
    };
    assert!(refusal(&cfg).contains("'scale' is not applied"));

    cfg.custom_sequences.sequences[0].ops =
        vec![json!({"type": "translate", "dx": 1, "dy": 1, "dz": 1})];
    assert!(refusal(&cfg).contains("non-zero dz"));
}

#[test]
fn the_shipped_defaults_issue_only_applied_operations() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config/challenges");
    let shipped = [
        ("production_default", ChallengeConfig::production_default()),
        (
            "default.yaml",
            ChallengeConfig::from_yaml_file(dir.join("default.yaml")).expect("default.yaml loads"),
        ),
        (
            "advanced.yaml",
            ChallengeConfig::from_yaml_file(dir.join("advanced.yaml"))
                .expect("advanced.yaml loads"),
        ),
    ];
    for (name, cfg) in shipped {
        for o in cfg.operations.iter().filter(|o| o.enabled) {
            assert!(
                APPLIED_OPERATIONS.contains(&o.r#type.as_str()),
                "{name} enables '{}', which the proof does not apply",
                o.r#type
            );
        }
        // And what they generate, over many draws.
        let engine = ChallengeEngine::new(cfg).unwrap();
        for _ in 0..300 {
            for issued in engine.generate_challenge().unwrap().operations {
                let kind = issued["type"].as_str().unwrap();
                assert!(APPLIED_OPERATIONS.contains(&kind), "{name} issued '{kind}'");
                if kind == "translate" {
                    assert_eq!(issued["dz"], json!(0), "{name} issued a non-zero dz");
                }
            }
        }
    }
}

/// The other half: the kernel the client and the server share really does
/// change the tile for every operation the engine may issue, and really does
/// skip `scale`, `shear` and `dz`. If the kernel ever starts applying one of
/// them, this fails — and the operation may only come back with a proof
/// version bump and new test vectors (see `APPLIED_OPERATIONS`).
#[test]
fn the_kernel_applies_every_issued_operation_and_skips_the_refused_ones() {
    let shapes = BasicShapes::new();
    let params = derive_geo_params(b"applied-ops-test-proof-key-32b!!", "chal_applied_ops");
    let tile = |ops: Vec<serde_json::Value>| {
        let t = build_tile(424242, &shapes, &ops, 1, &params).expect("tile builds");
        format!("{:?}", t.segments)
    };
    let plain = tile(vec![]);

    let issued = [
        json!({"type": "rotate", "angle": 90}),
        json!({"type": "mirror_h"}),
        json!({"type": "mirror_v"}),
        json!({"type": "translate", "dx": 1, "dy": -1, "dz": 0}),
    ];
    assert_eq!(issued.len(), APPLIED_OPERATIONS.len());
    for o in issued {
        assert_ne!(tile(vec![o.clone()]), plain, "{o} must change the tile");
    }

    for o in [
        json!({"type": "scale", "factor": 2.0}),
        json!({"type": "shear", "factor": 0.3}),
    ] {
        assert_eq!(
            tile(vec![o.clone()]),
            plain,
            "{o} is skipped by the kernel; if this changed, see APPLIED_OPERATIONS"
        );
    }
    assert_eq!(
        tile(vec![
            json!({"type": "translate", "dx": 1, "dy": -1, "dz": 5})
        ]),
        tile(vec![
            json!({"type": "translate", "dx": 1, "dy": -1, "dz": 0})
        ]),
        "dz is ignored by the kernel (flat figures), which is why only 0 is issued"
    );
}
