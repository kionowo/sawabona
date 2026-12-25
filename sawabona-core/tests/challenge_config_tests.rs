use sawabona_core::challenge::config::*;
use serde_json::json;
use std::collections::HashMap;

/// Read a configuration the way the engine does: from a file, through
/// `ChallengeConfig::from_yaml_file`, which also validates it.
fn read_yaml(yaml: &str) -> ChallengeConfig {
    let path = std::env::temp_dir().join(format!(
        "sawabona-challenge-config-test-{}-{}.yaml",
        std::process::id(),
        yaml.len()
    ));
    std::fs::write(&path, yaml).unwrap();
    let config = ChallengeConfig::from_yaml_file(&path);
    let _ = std::fs::remove_file(&path);
    config.unwrap()
}

#[test]
fn test_challenge_config_validation_valid() {
    let mut params = HashMap::new();
    params.insert("angles".to_string(), json!([45.0, 90.0, 180.0]));

    let config = ChallengeConfig {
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
        operations: vec![OperationConfig {
            r#type: "rotate".to_string(),
            enabled: true,
            weight: 25,
            params,
        }],
        custom_sequences: CustomSequences::default(),
        security: SecuritySettings::default(),
        monitoring: MonitoringSettings::default(),
    };

    assert!(config.validate().is_ok());
}

#[test]
fn test_challenge_config_validation_min_greater_than_max() {
    let config = ChallengeConfig {
        version: "1.0".to_string(),
        challenge_type: "geometric".to_string(),
        target_set: "greek".to_string(),
        parameters: ChallengeParameters {
            max_ops: 3,
            min_ops: 5, // Invalid: min > max
            ttl_seconds: 120,
            seed_range: [1, 1000000],
            proof_version: 1,
        },
        operations: vec![OperationConfig {
            r#type: "rotate".to_string(),
            enabled: true,
            weight: 25,
            params: HashMap::new(),
        }],
        custom_sequences: CustomSequences::default(),
        security: SecuritySettings::default(),
        monitoring: MonitoringSettings::default(),
    };

    assert!(config.validate().is_err());
}

#[test]
fn test_challenge_config_validation_invalid_seed_range() {
    let config = ChallengeConfig {
        version: "1.0".to_string(),
        challenge_type: "geometric".to_string(),
        target_set: "greek".to_string(),
        parameters: ChallengeParameters {
            max_ops: 5,
            min_ops: 1,
            ttl_seconds: 120,
            seed_range: [1000000, 1], // Invalid: min >= max
            proof_version: 1,
        },
        operations: vec![OperationConfig {
            r#type: "rotate".to_string(),
            enabled: true,
            weight: 25,
            params: HashMap::new(),
        }],
        custom_sequences: CustomSequences::default(),
        security: SecuritySettings::default(),
        monitoring: MonitoringSettings::default(),
    };

    assert!(config.validate().is_err());
}

#[test]
fn test_challenge_config_validation_no_operations() {
    let config = ChallengeConfig {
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
        operations: vec![], // Invalid: no operations
        custom_sequences: CustomSequences::default(),
        security: SecuritySettings::default(),
        monitoring: MonitoringSettings::default(),
    };

    assert!(config.validate().is_err());
}

#[test]
fn test_default_target_set() {
    let yaml = r#"
version: "1.0"
challenge_type: "geometric"
parameters:
  max_ops: 5
  min_ops: 1
  ttl_seconds: 120
  seed_range: [1, 1000000]
operations:
  - type: "rotate"
    enabled: true
    weight: 25
    params:
      angles: [90]
"#;

    let config = read_yaml(yaml);
    assert_eq!(config.target_set, "greek");
}

#[test]
fn test_operation_config_serialization() {
    let mut params = HashMap::new();
    params.insert("angles".to_string(), serde_json::json!([45, 90, 180]));

    let op = OperationConfig {
        r#type: "rotate".to_string(),
        enabled: true,
        weight: 25,
        params,
    };

    let json = serde_json::to_string(&op).unwrap();
    let deserialized: OperationConfig = serde_json::from_str(&json).unwrap();

    assert_eq!(deserialized.r#type, "rotate");
    assert!(deserialized.enabled);
    assert_eq!(deserialized.weight, 25);
}

#[test]
fn test_yaml_deserialization() {
    let yaml = r#"
version: "1.0"
challenge_type: "geometric"
target_set: "zodiac"
parameters:
  max_ops: 8
  min_ops: 3
  ttl_seconds: 60
  seed_range: [1, 10000000]
operations:
  - type: "rotate"
    enabled: true
    weight: 20
    params:
      angles: [30, 45, 90, 180]
  - type: "mirror_h"
    enabled: true
    weight: 15
    params: {}
custom_sequences:
  enabled: false
  sequences: []
security:
  require_signature: false
  signature_key_env: "SAWABONA_CONFIG_KEY"
  encrypt_params: false
  encryption_key_env: "SAWABONA_ENCRYPT_KEY"
  check_permissions: false
  required_permissions: "0600"
monitoring:
  log_challenge_generation: true
  log_config_loads: true
  alert_on_config_change: true
"#;

    let config = read_yaml(yaml);
    assert_eq!(config.version, "1.0");
    assert_eq!(config.challenge_type, "geometric");
    assert_eq!(config.target_set, "zodiac");
    assert_eq!(config.parameters.max_ops, 8);
    assert_eq!(config.parameters.min_ops, 3);
    assert_eq!(config.operations.len(), 2);
}

#[test]
fn test_production_default_validates() {
    let cfg = ChallengeConfig::production_default();
    cfg.validate().expect("production_default must validate");
    assert_eq!(cfg.parameters.seed_range, [1_000_000, 9_999_999]);
    assert_eq!(cfg.parameters.min_ops, 2);
    assert_eq!(cfg.parameters.max_ops, 5);
    assert_eq!(cfg.parameters.ttl_seconds, 300);
    assert_eq!(cfg.target_set, "greek");
    let types: Vec<&str> = cfg.operations.iter().map(|o| o.r#type.as_str()).collect();
    assert!(types.contains(&"rotate"));
    assert!(types.contains(&"mirror_h"));
    assert!(types.contains(&"mirror_v"));
    assert!(types.contains(&"translate"));
    // Not applied by the proof, so never issued (APPLIED_OPERATIONS).
    assert!(!types.contains(&"scale"));
    assert!(!types.contains(&"shear"));
}

#[test]
fn test_from_yaml_file_loads_shipped_default() {
    // The YAML at config/challenges/default.yaml is the documented mirror
    // of production_default(). Loading it must succeed and validate.
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("config/challenges/default.yaml");
    let cfg = ChallengeConfig::from_yaml_file(&path)
        .expect("shipped default YAML must load and validate");
    assert_eq!(cfg.parameters.seed_range, [1_000_000, 9_999_999]);
    assert_eq!(cfg.parameters.min_ops, 2);
    assert_eq!(cfg.target_set, "greek");
}

#[test]
fn test_from_yaml_file_missing_file_errors() {
    let result = ChallengeConfig::from_yaml_file("/nonexistent/challenge.yaml");
    assert!(
        result.is_err(),
        "missing file must error, not silently default"
    );
}
