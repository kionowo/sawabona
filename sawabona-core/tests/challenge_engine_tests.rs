use sawabona_core::challenge::{
    ChallengeConfig, ChallengeEngine, ChallengeParameters, OperationConfig,
};
use std::collections::HashMap;

fn create_test_config_for(target_set: &str) -> ChallengeConfig {
    ChallengeConfig {
        version: "1.0".to_string(),
        challenge_type: "geometric".to_string(),
        target_set: target_set.to_string(),
        parameters: ChallengeParameters {
            max_ops: 5,
            min_ops: 1,
            ttl_seconds: 120,
            seed_range: [1, 1000000],
            proof_version: 1,
        },
        operations: vec![
            OperationConfig {
                r#type: "rotate".to_string(),
                enabled: true,
                weight: 25,
                params: {
                    let mut m = HashMap::new();
                    m.insert("angles".to_string(), serde_json::json!([45, 90, 135, 180]));
                    m
                },
            },
            OperationConfig {
                r#type: "mirror_h".to_string(),
                enabled: true,
                weight: 25,
                params: HashMap::new(),
            },
            OperationConfig {
                r#type: "mirror_v".to_string(),
                enabled: true,
                weight: 25,
                params: HashMap::new(),
            },
            OperationConfig {
                r#type: "translate".to_string(),
                enabled: true,
                weight: 25,
                params: {
                    let mut m = HashMap::new();
                    m.insert("dx_range".to_string(), serde_json::json!([-1, 1]));
                    m.insert("dy_range".to_string(), serde_json::json!([-1, 1]));
                    m.insert("dz_range".to_string(), serde_json::json!([0, 0]));
                    m
                },
            },
        ],
        custom_sequences: Default::default(),
        security: Default::default(),
        monitoring: Default::default(),
    }
}

fn create_test_config() -> ChallengeConfig {
    ChallengeConfig {
        version: "1.0".to_string(),
        challenge_type: "geometric".to_string(),
        target_set: "greek".to_string(),
        parameters: ChallengeParameters {
            max_ops: 5,
            min_ops: 1,
            ttl_seconds: 120,
            seed_range: [1, 1000000],
            proof_version: 1,
        },
        operations: vec![
            OperationConfig {
                r#type: "rotate".to_string(),
                enabled: true,
                weight: 25,
                params: {
                    let mut m = HashMap::new();
                    m.insert("angles".to_string(), serde_json::json!([45, 90, 135, 180]));
                    m
                },
            },
            OperationConfig {
                r#type: "mirror_h".to_string(),
                enabled: true,
                weight: 25,
                params: HashMap::new(),
            },
            OperationConfig {
                r#type: "translate".to_string(),
                enabled: true,
                weight: 25,
                params: {
                    let mut m = HashMap::new();
                    m.insert("dx_range".to_string(), serde_json::json!([-1, 1]));
                    m.insert("dy_range".to_string(), serde_json::json!([-1, 1]));
                    m.insert("dz_range".to_string(), serde_json::json!([0, 0]));
                    m
                },
            },
        ],
        custom_sequences: Default::default(),
        security: Default::default(),
        monitoring: Default::default(),
    }
}

#[test]
fn test_engine_creation() {
    let config = create_test_config();
    let engine = ChallengeEngine::new(config);
    assert!(engine.is_ok());
}

#[test]
fn test_engine_creation_invalid_config() {
    let mut config = create_test_config();
    config.parameters.min_ops = 10;
    config.parameters.max_ops = 5; // Invalid: min > max

    let engine = ChallengeEngine::new(config);
    assert!(engine.is_err());
}

#[test]
fn test_challenge_generation() {
    let config = create_test_config();
    let engine = ChallengeEngine::new(config).unwrap();

    let challenge = engine.generate_challenge();
    assert!(challenge.is_ok());

    let challenge = challenge.unwrap();
    assert!(!challenge.id.is_empty());
    assert!(challenge.seed > 0);
    assert!(!challenge.operations.is_empty());
    // The challenge carries no family at all: it is derived from the
    // bootstrap secret on both sides, which the challenge does not have.
}

#[test]
fn test_challenge_operations_count() {
    let config = create_test_config();
    let engine = ChallengeEngine::new(config).unwrap();

    for _ in 0..10 {
        let challenge = engine.generate_challenge().unwrap();
        assert!(!challenge.operations.is_empty());
        assert!(challenge.operations.len() <= 5);
    }
}

#[test]
fn test_challenge_seed_range() {
    let config = create_test_config();
    let engine = ChallengeEngine::new(config).unwrap();

    for _ in 0..20 {
        let challenge = engine.generate_challenge().unwrap();
        assert!(challenge.seed >= 1);
        assert!(challenge.seed <= 1000000);
    }
}

#[test]
fn test_challenge_expiration() {
    let config = create_test_config();
    let engine = ChallengeEngine::new(config).unwrap();

    let challenge = engine.generate_challenge().unwrap();
    assert!(!challenge.is_expired().unwrap());
}

#[test]
fn test_challenge_id_uniqueness() {
    let config = create_test_config();
    let engine = ChallengeEngine::new(config).unwrap();

    let mut ids = std::collections::HashSet::new();
    for _ in 0..100 {
        let challenge = engine.generate_challenge().unwrap();
        assert!(
            ids.insert(challenge.id.clone()),
            "Duplicate challenge ID generated"
        );
    }
}

#[test]
fn test_target_set_from_config() {
    let config = create_test_config();
    let engine = ChallengeEngine::new(config).unwrap();

    assert_eq!(engine.configured_target_set(), "greek");
}

#[test]
fn test_parameters_from_engine() {
    let config = create_test_config();
    let engine = ChallengeEngine::new(config).unwrap();

    let params = engine.parameters();
    assert_eq!(params.max_ops, 5);
    assert_eq!(params.min_ops, 1);
    assert_eq!(params.ttl_seconds, 120);
}

#[test]
fn test_operation_types_in_challenge() {
    let config = create_test_config();
    let engine = ChallengeEngine::new(config).unwrap();

    let challenge = engine.generate_challenge().unwrap();
    for op in &challenge.operations {
        let op_type = op.get("type").and_then(|v| v.as_str());
        assert!(op_type.is_some());
        let op_type = op_type.unwrap();
        assert!(
            matches!(op_type, "rotate" | "mirror_h" | "mirror_v" | "translate"),
            "Unexpected operation type: {}",
            op_type
        );
    }
}

#[test]
fn test_rotate_operation_has_angle() {
    let config = create_test_config();
    let engine = ChallengeEngine::new(config).unwrap();

    for _ in 0..20 {
        let challenge = engine.generate_challenge().unwrap();
        for op in &challenge.operations {
            if op.get("type").and_then(|v| v.as_str()) == Some("rotate") {
                assert!(op.get("angle").is_some(), "Rotate operation missing angle");
            }
        }
    }
}

#[test]
fn test_translate_operation_has_coordinates() {
    let config = create_test_config();
    let engine = ChallengeEngine::new(config).unwrap();

    for _ in 0..20 {
        let challenge = engine.generate_challenge().unwrap();
        for op in &challenge.operations {
            if op.get("type").and_then(|v| v.as_str()) == Some("translate") {
                assert!(op.get("dx").is_some(), "Translate operation missing dx");
                assert!(op.get("dy").is_some(), "Translate operation missing dy");
                assert!(op.get("dz").is_some(), "Translate operation missing dz");
            }
        }
    }
}

// ============================================================
// Zodiac target set tests
// ============================================================

#[test]
fn test_zodiac_engine_creation() {
    let config = create_test_config_for("zodiac");
    let engine = ChallengeEngine::new(config);
    assert!(engine.is_ok(), "Engine should accept zodiac target set");
}

#[test]
fn test_zodiac_target_set_from_config() {
    let config = create_test_config_for("zodiac");
    let engine = ChallengeEngine::new(config).unwrap();
    assert_eq!(engine.configured_target_set(), "zodiac");
}

#[test]
fn test_zodiac_challenge_generation() {
    let config = create_test_config_for("zodiac");
    let engine = ChallengeEngine::new(config).unwrap();

    let challenge = engine.generate_challenge();
    assert!(
        challenge.is_ok(),
        "Zodiac challenge generation should succeed"
    );

    let challenge = challenge.unwrap();
    assert!(!challenge.id.is_empty());
    assert!(challenge.seed > 0);
    assert!(!challenge.operations.is_empty());
    // The challenge carries no family at all: it is derived from the
    // bootstrap secret on both sides, which the challenge does not have.
}

#[test]
fn test_zodiac_challenge_operations_count() {
    let config = create_test_config_for("zodiac");
    let engine = ChallengeEngine::new(config).unwrap();

    for _ in 0..10 {
        let challenge = engine.generate_challenge().unwrap();
        assert!(!challenge.operations.is_empty());
        assert!(challenge.operations.len() <= 5);
    }
}

#[test]
fn test_zodiac_challenge_seed_range() {
    let config = create_test_config_for("zodiac");
    let engine = ChallengeEngine::new(config).unwrap();

    for _ in 0..20 {
        let challenge = engine.generate_challenge().unwrap();
        assert!(challenge.seed >= 1);
        assert!(challenge.seed <= 1000000);
    }
}

#[test]
fn test_zodiac_challenge_not_expired() {
    let config = create_test_config_for("zodiac");
    let engine = ChallengeEngine::new(config).unwrap();

    let challenge = engine.generate_challenge().unwrap();
    assert!(!challenge.is_expired().unwrap());
}

#[test]
fn test_zodiac_challenge_id_uniqueness() {
    let config = create_test_config_for("zodiac");
    let engine = ChallengeEngine::new(config).unwrap();

    let mut ids = std::collections::HashSet::new();
    for _ in 0..50 {
        let challenge = engine.generate_challenge().unwrap();
        assert!(
            ids.insert(challenge.id.clone()),
            "Duplicate zodiac challenge ID"
        );
    }
}

#[test]
fn test_zodiac_operation_types_valid() {
    let config = create_test_config_for("zodiac");
    let engine = ChallengeEngine::new(config).unwrap();

    let challenge = engine.generate_challenge().unwrap();
    for op in &challenge.operations {
        let op_type = op.get("type").and_then(|v| v.as_str()).unwrap();
        assert!(
            matches!(op_type, "rotate" | "mirror_h" | "mirror_v" | "translate"),
            "Unexpected operation in zodiac challenge: {}",
            op_type
        );
    }
}

// ============================================================
// Cross-target-set comparison tests
// ============================================================

#[test]
fn test_the_three_families_are_three_collections() {
    // What this test was always trying to say, and could not: the three names
    // resolved to one collection, so "different target sets" was false however
    // it was configured. Configuration no longer decides anyway — the family is
    // derived from the bootstrap secret, per challenge.
    let names = ["greek", "zodiac", "geometric_forms"];
    let collections: Vec<_> = names
        .iter()
        .map(|n| sawabona_core::targets::resolve_collection(n).expect("resolves"))
        .collect();
    for (name, c) in names.iter().zip(&collections) {
        assert_eq!(&c.name(), name, "{name} must be its own collection");
        assert_eq!(c.count(), 24, "{name} must hold 24 figures");
    }
}

#[test]
fn test_geometric_forms_as_target() {
    // Unified geometric_forms target set (24 figures combined)
    let engine = ChallengeEngine::new(create_test_config_for("geometric_forms")).unwrap();
    assert_eq!(engine.configured_target_set(), "geometric_forms");

    let challenge = engine.generate_challenge().unwrap();
    assert!(!challenge.id.is_empty());
    assert!(challenge.seed >= 1);
    assert!(!challenge.operations.is_empty());
    // The challenge carries no family at all: it is derived from the
    // bootstrap secret on both sides, which the challenge does not have.
    assert!(!challenge.is_expired().unwrap());
}

#[test]
fn test_all_three_target_sets_generate_valid_challenges() {
    // All 3 target set families: greek (24), zodiac (24), geometric_forms (24)
    let all_targets = ["greek", "zodiac", "geometric_forms"];
    for target in &all_targets {
        let engine = ChallengeEngine::new(create_test_config_for(target)).unwrap();
        for _ in 0..5 {
            let c = engine.generate_challenge().unwrap();
            assert!(!c.id.is_empty(), "{} challenge missing id", target);
            assert!(c.seed >= 1, "{} challenge seed out of range", target);
            assert!(!c.operations.is_empty(), "{} challenge has no ops", target);
            assert!(
                !c.is_expired().unwrap(),
                "{} challenge already expired",
                target
            );
        }
    }
}
