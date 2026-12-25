//! Challenge configuration structures
//!
//! Provides serde-based configuration for challenge generation including
//! operation definitions, parameters, and security settings.
//!
//! A configuration file is YAML, read by `serde-saphyr` (pure Rust, YAML 1.2)
//! configured by `yaml_options` to read every file exactly as `serde_yaml` 0.9
//! did when it was core's YAML library. `tests/yaml_reading.rs` pins that, case
//! by case, against what `serde_yaml` produced.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

/// How a challenge configuration file is read: the rules of `serde_yaml` 0.9.
///
/// The same rules as the proof kernel's target-set reader
/// (`sawabona-proof/src/targets/config.rs`, which documents each one), plus
/// those that only matter for the field types a challenge configuration has
/// and a target set does not — `bool`, and the untyped `serde_json::Value` of
/// `params` and custom sequences. Duplicated rather than shared so the
/// published kernel does not expose `serde-saphyr` in its API; keep the two in
/// step.
///
/// `serde-saphyr`'s defaults differ from `serde_yaml` in ways that change what
/// a file means, so each departure is switched off here:
///
/// * a repeated key is handed to the visitor, as `serde_yaml` did: a repeated
///   field is refused, a repeated `params` key keeps the last value;
/// * `<<` is an ordinary key, never a merge (`serde_yaml` did not merge);
/// * a plain `~`, `null` or empty value read into a string is that text;
/// * an integer with a leading zero (`030`), an underscore (`1_000`) or an
///   upper-case radix prefix (`0X18`) is not a number;
/// * a `!!binary` value read into a string is its text, not decoded;
/// * a standard tag on a field name (`!!str version:`) is accepted, and a
///   block scalar without an indentation indicator needs at least one column,
///   as in libyaml;
/// * only `true`/`false` (in three casings) are booleans: `yes`, `no`, `on`,
///   `off` are refused for a `bool` and stay text in a `serde_json::Value`;
/// * a tag `serde-saphyr` does not know (`!foo`) is refused, as `serde_yaml`
///   refused it in `params` and custom sequences, rather than dropped.
///
/// What no option reproduces is refused instead of read differently:
///
/// * `.inf`, `.nan` and a number too large for `f64` (`1e999`) in a
///   `serde_json::Value`: `serde_yaml` read the first two as `null` and the
///   last as the text `"1e999"`, and no policy gives both;
/// * U+0085, U+2028 and U+2029 written raw, and a U+FEFF anywhere but at the
///   start of the file before a blank or comment line
///   (`refuse_ambiguous_characters`).
fn yaml_options() -> serde_saphyr::Options {
    // `Options` is non-exhaustive: set fields on the default.
    let mut options = serde_saphyr::Options::default();
    options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::PassThrough;
    options.merge_keys = serde_saphyr::MergeKeyPolicy::AsOrdinary;
    options.null_as_string = true;
    options.leading_zero_numbers_as_strings = true;
    options.allow_numeric_underscores = false;
    options.lowercase_radix_prefixes_only = true;
    options.ignore_binary_tag_for_string = true;
    options.reject_tagged_field_names = false;
    options.block_scalar_indent_at_least_one = true;
    options.strict_booleans = true;
    options.non_finite_float_policy = serde_saphyr::NonFiniteFloatPolicy::Reject;
    options.reject_unsupported_tags = true;
    options
}

/// Refuse the characters YAML readers disagree on (see `yaml_options`).
///
/// U+0085, U+2028 and U+2029 are line breaks to YAML 1.1 (libyaml, under
/// `serde_yaml`) and ordinary characters to YAML 1.2. Their escapes (`"\N"`,
/// `"\L"`, `"\P"`) mean the same to both and are fine.
///
/// A byte-order mark is skipped by `serde-saphyr`, but libyaml counted the one
/// at the start of a file as a column of the first line, so a file whose
/// first line holds content could be misread or refused. It is accepted only where
/// both agree — once, at the start, before a blank or comment line, as an
/// editor writes it above a commented file — and refused anywhere else.
fn refuse_ambiguous_characters(content: &str) -> Result<(), String> {
    if let Some(c) = content
        .chars()
        .find(|c| matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}'))
    {
        return Err(format!(
            "raw U+{:04X} is a line break to some YAML readers and an ordinary character \
             to others; write a line break, or escape it in a double-quoted string",
            c as u32
        ));
    }
    let body = content.strip_prefix('\u{feff}').unwrap_or(content);
    let first_line = body.split(['\n', '\r']).next().unwrap_or("");
    let leading_bom_is_harmless = body.len() == content.len()
        || matches!(
            first_line.trim_start_matches([' ', '\t']).chars().next(),
            None | Some('#')
        );
    if body.contains('\u{feff}') || !leading_bom_is_harmless {
        return Err(
            "a byte-order mark (U+FEFF) is read differently by different YAML readers; \
             remove it, or keep a single one at the start of the file above a comment line"
                .to_string(),
        );
    }
    Ok(())
}

/// Challenge configuration loaded from YAML
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeConfig {
    /// Configuration version
    pub version: String,

    /// Challenge type (e.g., "geometric")
    pub challenge_type: String,

    /// Target set name (e.g., "greek", "zodiac")
    #[serde(default = "default_target_set")]
    pub target_set: String,

    /// Challenge parameters
    pub parameters: ChallengeParameters,

    /// Operation configurations
    pub operations: Vec<OperationConfig>,

    /// Custom operation sequences
    #[serde(default)]
    pub custom_sequences: CustomSequences,

    /// Security settings
    #[serde(default)]
    pub security: SecuritySettings,

    /// Monitoring settings
    #[serde(default)]
    pub monitoring: MonitoringSettings,
}

/// Challenge generation parameters
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChallengeParameters {
    /// Maximum number of operations per challenge
    pub max_ops: usize,

    /// Minimum number of operations
    pub min_ops: usize,

    /// Challenge time-to-live in seconds
    pub ttl_seconds: u64,

    /// Random seed range [min, max]
    pub seed_range: [u64; 2],

    /// Proof protocol version stamped on generated challenges. Version `1` is
    /// the only supported value (validated in [`ChallengeConfig::validate`]) and
    /// already includes secret-derived figure selection, descriptor-bound proof
    /// keying and the optional GPV dual-proof. No version 2 exists yet — kept as
    /// a forward-evolution hook only.
    #[serde(default = "default_proof_version")]
    pub proof_version: u8,
}

fn default_proof_version() -> u8 {
    1
}

/// The operations the geometric proof actually applies to the tile.
///
/// `sawabona_proof::proof::build_tile` applies these four and nothing else; any
/// other `type` is skipped there, and a `translate`'s `dz` is ignored because
/// the figures are flat. A challenge is signed, so every operation it carries
/// is a claim that the proof depends on it. An operation the tile builder
/// skips would be a claim that is false — the proof would come out the same
/// with or without it.
///
/// So the engine issues these and only these: [`ChallengeConfig::validate`]
/// refuses an enabled `scale`, `shear` or unknown operation, and a `dz_range`
/// other than `[0, 0]`, at config load, and the generator refuses them again.
///
/// Adding an operation here means implementing it in `build_tile` first — in
/// the kernel every SDK links — with a proof version bump and new KATs, so an
/// old client and a new server can never silently compute different proofs.
pub const APPLIED_OPERATIONS: &[&str] = &["rotate", "mirror_h", "mirror_v", "translate"];

/// Why an operation type is refused, in the words the operator reads.
fn not_applied(op_type: &str) -> crate::Error {
    crate::Error::invalid_challenge_config(format!(
        "operation '{op_type}' is not applied by the geometric proof: the tile builder \
         applies only rotate, mirror_h, mirror_v and translate. A signed challenge must \
         not claim an operation that changes nothing — disable it or remove it."
    ))
}

/// A `dz_range`, if given, must be `[0, 0]`: the figures are flat, so a non-zero
/// `dz` would be signed into the challenge and change nothing.
fn check_dz_range(params: &HashMap<String, serde_json::Value>) -> crate::Result<()> {
    let Some(dz_range) = params.get("dz_range") else {
        return Ok(());
    };
    let flat = dz_range
        .as_array()
        .is_some_and(|r| r.len() == 2 && r.iter().all(|v| v.as_f64() == Some(0.0)));
    if flat {
        Ok(())
    } else {
        Err(crate::Error::invalid_challenge_config(
            "translate operation 'dz_range' must be [0, 0]: the figures are flat, so a \
             non-zero dz is not applied by the geometric proof",
        ))
    }
}

/// Operation configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationConfig {
    /// Operation type. Only [`APPLIED_OPERATIONS`] may be enabled.
    pub r#type: String,

    /// Whether this operation is enabled
    pub enabled: bool,

    /// Probability weight for weighted random selection
    pub weight: u32,

    /// Operation-specific parameters
    #[serde(default)]
    pub params: HashMap<String, serde_json::Value>,
}

/// Custom operation sequences
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CustomSequences {
    /// Whether custom sequences are enabled
    #[serde(default)]
    pub enabled: bool,

    /// List of predefined sequences
    #[serde(default)]
    pub sequences: Vec<OperationSequence>,
}

/// A predefined sequence of operations
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperationSequence {
    /// Sequence name
    pub name: String,

    /// Operations in this sequence
    pub ops: Vec<serde_json::Value>,
}

/// Security settings
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecuritySettings {
    /// Require HMAC signature on config file
    #[serde(default)]
    pub require_signature: bool,

    /// Environment variable for signature key
    #[serde(default)]
    pub signature_key_env: String,

    /// Encrypt sensitive config values
    #[serde(default)]
    pub encrypt_params: bool,

    /// Environment variable for encryption key
    #[serde(default)]
    pub encryption_key_env: String,

    /// Check file permissions (Unix only)
    #[serde(default)]
    pub check_permissions: bool,

    /// Required file permissions
    #[serde(default)]
    pub required_permissions: String,
}

/// Monitoring settings
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MonitoringSettings {
    /// Log challenge generation
    #[serde(default)]
    pub log_challenge_generation: bool,

    /// Log config loads
    #[serde(default)]
    pub log_config_loads: bool,

    /// Alert on config changes
    #[serde(default)]
    pub alert_on_config_change: bool,
}

fn default_target_set() -> String {
    "greek".to_string()
}

impl ChallengeConfig {
    /// Built-in production defaults.
    ///
    /// Single source of truth for the challenge generation parameters
    /// shipped with the API server. Mirror this in YAML when overriding
    /// via `Config.challenge.config_path`.
    pub fn production_default() -> Self {
        ChallengeConfig {
            version: "1.0".to_string(),
            challenge_type: "geometric".to_string(),
            target_set: "greek".to_string(),
            parameters: ChallengeParameters {
                max_ops: 5,
                min_ops: 2,
                ttl_seconds: 300,
                seed_range: [1_000_000, 9_999_999],
                // proof_version: the protocol version stamped on every generated
                // challenge. Version 1 is the ONLY supported value (enforced by
                // ChallengeConfig::validate) and already includes secret-derived
                // figure selection, descriptor-bound proof keying and the optional
                // GPV dual-proof second factor. No version 2 exists yet — this is
                // a forward-evolution hook only.
                proof_version: 1,
            },
            operations: vec![
                OperationConfig {
                    r#type: "rotate".to_string(),
                    enabled: true,
                    weight: 30,
                    params: [("angles".to_string(), serde_json::json!([90, 180, 270]))]
                        .into_iter()
                        .collect(),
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
                    params: [
                        ("dx_range".to_string(), serde_json::json!([-2, 2])),
                        ("dy_range".to_string(), serde_json::json!([-2, 2])),
                        ("dz_range".to_string(), serde_json::json!([0, 0])),
                    ]
                    .into_iter()
                    .collect(),
                },
                // No `scale` and no `shear`: the proof does not apply them
                // (see APPLIED_OPERATIONS), so a challenge must not claim them.
            ],
            custom_sequences: CustomSequences::default(),
            security: SecuritySettings::default(),
            monitoring: MonitoringSettings::default(),
        }
    }

    /// Load a challenge configuration from a YAML file.
    ///
    /// Hard-fails on missing file, invalid YAML, or invalid config —
    /// challenge generation is security-critical, no silent fallback.
    pub fn from_yaml_file(path: impl AsRef<Path>) -> crate::Result<Self> {
        let path = path.as_ref();
        let content = std::fs::read_to_string(path).map_err(|e| {
            crate::Error::config(format!(
                "Failed to read challenge config at {}: {}",
                path.display(),
                e
            ))
        })?;
        let config: ChallengeConfig = refuse_ambiguous_characters(&content)
            .and_then(|()| {
                serde_saphyr::from_str_with_options(&content, yaml_options())
                    .map_err(|e| e.to_string())
            })
            .map_err(|e| {
                crate::Error::config(format!(
                    "Failed to parse challenge config at {}: {}",
                    path.display(),
                    e
                ))
            })?;
        config.validate()?;
        Ok(config)
    }

    /// Validate the configuration
    pub fn validate(&self) -> crate::Result<()> {
        if self.parameters.min_ops > self.parameters.max_ops {
            return Err(crate::Error::invalid_challenge_config(
                "min_ops cannot be greater than max_ops",
            ));
        }

        if self.parameters.seed_range[0] >= self.parameters.seed_range[1] {
            return Err(crate::Error::invalid_challenge_config(
                "seed_range[0] must be less than seed_range[1]",
            ));
        }

        if self.operations.is_empty() {
            return Err(crate::Error::invalid_challenge_config(
                "at least one operation must be defined",
            ));
        }

        // There is a single proof protocol version. `1` denotes the canonical
        // protocol (secret-derived figure selection + descriptor-bound proof key
        // + secret-parameterized seeded geometry + canonical quantized GPV). The
        // field is kept as a forward-evolution hook, but any value other than 1
        // is rejected rather than silently stamped onto challenges.
        if self.parameters.proof_version != 1 {
            return Err(crate::Error::invalid_challenge_config(
                "proof_version must be 1 (the only supported protocol version)",
            ));
        }

        // Validate that enabled operations have positive total weight, and one
        // the engine's weighted draw can hold. Summed as u64: the u32 sum of a
        // few large weights overflowed (a panic in a debug build, a wrapped total
        // in release), and the engine sums them as u32 when it draws.
        let total_weight: u64 = self
            .operations
            .iter()
            .filter(|op| op.enabled)
            .map(|op| u64::from(op.weight))
            .sum();

        if total_weight > u64::from(u32::MAX) {
            return Err(crate::Error::invalid_challenge_config(format!(
                "the enabled operations' weights add up to {total_weight}, more than {}",
                u32::MAX
            )));
        }

        if total_weight == 0 {
            return Err(crate::Error::invalid_challenge_config(
                "enabled operations must have positive total weight",
            ));
        }

        // Validate operation-specific parameters
        for op in &self.operations {
            self.validate_operation(op)?;
        }

        // A custom sequence is a list of operations issued as written, so it
        // is held to the same rule: only what the proof applies.
        if self.custom_sequences.enabled {
            for seq in &self.custom_sequences.sequences {
                for op in &seq.ops {
                    let op_type = op.get("type").and_then(|v| v.as_str()).unwrap_or("");
                    if !APPLIED_OPERATIONS.contains(&op_type) {
                        return Err(not_applied(op_type));
                    }
                    if op
                        .get("dz")
                        .and_then(|v| v.as_f64())
                        .is_some_and(|dz| dz != 0.0)
                    {
                        return Err(crate::Error::invalid_challenge_config(format!(
                            "custom sequence '{}' translates by a non-zero dz, which the \
                             geometric proof does not apply",
                            seq.name
                        )));
                    }
                }
            }
        }

        Ok(())
    }

    /// Validate operation-specific parameters
    fn validate_operation(&self, op: &OperationConfig) -> crate::Result<()> {
        // An enabled operation the proof does not apply is refused outright —
        // `scale` and `shear` included, whatever their parameters. A disabled
        // entry is never issued, so it may stay in a file as documentation.
        if op.enabled && !APPLIED_OPERATIONS.contains(&op.r#type.as_str()) {
            return Err(not_applied(&op.r#type));
        }
        match op.r#type.as_str() {
            "rotate" => {
                let angles = op
                    .params
                    .get("angles")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        crate::Error::invalid_challenge_config(
                            "rotate operation requires 'angles' array parameter",
                        )
                    })?;

                if angles.is_empty() {
                    return Err(crate::Error::invalid_challenge_config(
                        "rotate operation 'angles' array must have at least one element",
                    ));
                }
            }
            "scale" => {
                let factors = op
                    .params
                    .get("scale_factors")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        crate::Error::invalid_challenge_config(
                            "scale operation requires 'scale_factors' array parameter",
                        )
                    })?;

                if factors.is_empty() {
                    return Err(crate::Error::invalid_challenge_config(
                        "scale operation 'scale_factors' array must have at least one element",
                    ));
                }
            }
            "translate" => {
                // Check dx_range
                if let Some(dx_range) = op.params.get("dx_range").and_then(|v| v.as_array()) {
                    if dx_range.len() < 2 {
                        return Err(crate::Error::invalid_challenge_config(
                            "translate operation 'dx_range' must be an array of length at least 2",
                        ));
                    }
                }

                // Check dy_range
                if let Some(dy_range) = op.params.get("dy_range").and_then(|v| v.as_array()) {
                    if dy_range.len() < 2 {
                        return Err(crate::Error::invalid_challenge_config(
                            "translate operation 'dy_range' must be an array of length at least 2",
                        ));
                    }
                }

                // Check dz_range: flat figures, so only [0, 0].
                check_dz_range(&op.params)?;
            }
            "shear" => {
                let shear_range = op
                    .params
                    .get("shear_range")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| {
                        crate::Error::invalid_challenge_config(
                            "shear operation requires 'shear_range' array parameter",
                        )
                    })?;

                if shear_range.len() < 2 {
                    return Err(crate::Error::invalid_challenge_config(
                        "shear operation 'shear_range' must be an array of length at least 2",
                    ));
                }
            }
            "mirror_h" | "mirror_v" => {
                // No parameters required for mirror operations
            }
            _ => {
                // Unknown and disabled: never issued. Enabled was refused above.
            }
        }

        Ok(())
    }
}
