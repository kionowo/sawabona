//! Challenge generation engine
//!
//! Generates geometric challenges using weighted random operation selection
//! with cryptographically secure random seeds.

use crate::challenge::config::{ChallengeConfig, OperationConfig};
use crate::Result;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Challenge generation engine
#[derive(Debug, Clone)]
pub struct ChallengeEngine {
    config: ChallengeConfig,
}

/// Generated challenge with operations and metadata
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Challenge {
    /// Unique challenge identifier
    pub id: String,

    /// Cryptographically secure random seed
    pub seed: u64,

    /// Generated operations
    pub operations: Vec<Value>,

    /// Target set for this challenge

    /// Challenge creation timestamp (Unix seconds)
    pub created_at: u64,

    /// Challenge expiration timestamp (Unix seconds)
    pub expires_at: u64,

    /// Bound license key (set when challenge is issued for a specific license)
    #[serde(default)]
    pub bound_license_key: Option<String>,

    /// Bound product slug
    #[serde(default)]
    pub bound_product_slug: Option<String>,

    /// Bound device hash
    #[serde(default)]
    pub bound_device_hash: Option<String>,

    /// Whether this challenge requires GPV (Geometric Proof Vector) verification
    /// in addition to HMAC proof. Set at challenge generation time based on
    /// product and global config.
    #[serde(default)]
    pub require_gpv: bool,

    /// Proof protocol version. 1 = current HMAC-only / dual-proof behavior.
    /// Future versions gate additional security mechanisms.
    #[serde(default = "default_proof_version")]
    pub proof_version: u8,
}

fn default_proof_version() -> u8 {
    1
}

impl ChallengeEngine {
    /// Create a new challenge engine from configuration
    pub fn new(config: ChallengeConfig) -> Result<Self> {
        config.validate()?;
        Ok(ChallengeEngine { config })
    }

    /// Generate a new challenge
    pub fn generate_challenge(&self) -> Result<Challenge> {
        let mut rng = rand::thread_rng();

        // Generate cryptographically secure seed
        let seed_range = self.config.parameters.seed_range;
        let seed = rng.gen_range(seed_range[0]..=seed_range[1]);

        // Generate operations
        let operations = self.generate_operations(&mut rng)?;

        // Generate challenge ID
        let uuid_str = uuid::Uuid::new_v4().to_string().replace("-", "");
        let id = format!("chal_{}", &uuid_str[..16]);

        // Calculate timestamps
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| crate::Error::internal(format!("Failed to get current time: {}", e)))?
            .as_secs();

        let expires_at = now + self.config.parameters.ttl_seconds;

        Ok(Challenge {
            id,
            seed,
            operations,
            created_at: now,
            expires_at,
            bound_license_key: None,
            bound_product_slug: None,
            bound_device_hash: None,
            require_gpv: false,
            proof_version: self.config.parameters.proof_version,
        })
    }

    /// Generate random operations using weighted selection
    fn generate_operations<R: Rng>(&self, rng: &mut R) -> Result<Vec<Value>> {
        let enabled_ops: Vec<_> = self
            .config
            .operations
            .iter()
            .filter(|op| op.enabled)
            .collect();

        if enabled_ops.is_empty() {
            return Err(crate::Error::challenge(
                "No enabled operations in configuration",
            ));
        }

        // Calculate total weight
        let total_weight: u32 = enabled_ops.iter().map(|op| op.weight).sum();

        // Prevent gen_range(0..0) panic
        if total_weight == 0 {
            return Err(crate::Error::challenge(
                "enabled operations must have positive total weight",
            ));
        }

        // Generate random number of operations
        let num_ops =
            rng.gen_range(self.config.parameters.min_ops..=self.config.parameters.max_ops);

        let mut operations = Vec::new();
        for _ in 0..num_ops {
            let op = self.weighted_choice(rng, &enabled_ops, total_weight)?;
            let op_value = self.generate_operation(rng, op)?;
            operations.push(op_value);
        }

        Ok(operations)
    }

    /// Select operation using weighted random choice
    fn weighted_choice<'a, R: Rng>(
        &self,
        rng: &mut R,
        operations: &[&'a OperationConfig],
        total_weight: u32,
    ) -> Result<&'a OperationConfig> {
        let rand_val = rng.gen_range(0..total_weight);
        let mut cumulative = 0;

        for op in operations {
            cumulative += op.weight;
            if rand_val < cumulative {
                return Ok(op);
            }
        }

        // Fallback (should never happen)
        Ok(operations[operations.len() - 1])
    }

    /// Generate a single operation
    fn generate_operation<R: Rng>(
        &self,
        rng: &mut R,
        op_config: &OperationConfig,
    ) -> Result<Value> {
        match op_config.r#type.as_str() {
            "rotate" => self.generate_rotate(rng, op_config),
            "mirror_h" => Ok(json!({"type": "mirror_h"})),
            "mirror_v" => Ok(json!({"type": "mirror_v"})),
            "translate" => self.generate_translate(rng, op_config),
            // `scale` and `shear` are not applied by the geometric proof, so a
            // challenge never carries them. `validate` refuses them at load;
            // this is the same rule for a config that skipped it.
            "scale" | "shear" => Err(crate::Error::challenge(format!(
                "operation '{}' is not applied by the geometric proof and is never issued",
                op_config.r#type
            ))),
            _ => Err(crate::Error::challenge(format!(
                "Unknown operation type: {}",
                op_config.r#type
            ))),
        }
    }

    fn generate_rotate<R: Rng>(&self, rng: &mut R, op_config: &OperationConfig) -> Result<Value> {
        let angles = op_config
            .params
            .get("angles")
            .and_then(|v| v.as_array())
            .ok_or_else(|| crate::Error::challenge("Missing 'angles' parameter for rotate"))?;

        if angles.is_empty() {
            return Err(crate::Error::challenge(
                "rotate operation 'angles' array is empty",
            ));
        }

        let angle = angles
            .get(rng.gen_range(0..angles.len()))
            .ok_or_else(|| crate::Error::challenge("Failed to select angle"))?;

        Ok(json!({"type": "rotate", "angle": angle}))
    }

    fn generate_translate<R: Rng>(
        &self,
        rng: &mut R,
        op_config: &OperationConfig,
    ) -> Result<Value> {
        let dx_range = self.get_range(op_config, "dx_range", [-1, 1])?;
        let dy_range = self.get_range(op_config, "dy_range", [-1, 1])?;
        let dz_range = self.get_range(op_config, "dz_range", [0, 0])?;

        // Validate ranges are valid
        if dx_range[0] > dx_range[1] {
            return Err(crate::Error::challenge(
                "translate operation 'dx_range' min must be <= max",
            ));
        }
        if dy_range[0] > dy_range[1] {
            return Err(crate::Error::challenge(
                "translate operation 'dy_range' min must be <= max",
            ));
        }
        // The figures are flat: a non-zero dz would be signed and not applied.
        // `validate` refuses it at load; refuse it here too.
        if dz_range != [0, 0] {
            return Err(crate::Error::challenge(
                "translate operation 'dz_range' must be [0, 0]",
            ));
        }

        let dx = rng.gen_range(dx_range[0]..=dx_range[1]);
        let dy = rng.gen_range(dy_range[0]..=dy_range[1]);
        // `dz` stays in the operation, always 0: clients sign the operation as
        // sent, and an SDK that reads it must keep finding it.
        let dz = 0;

        Ok(json!({"type": "translate", "dx": dx, "dy": dy, "dz": dz}))
    }

    fn get_range(
        &self,
        op_config: &OperationConfig,
        key: &str,
        default: [i32; 2],
    ) -> Result<[i32; 2]> {
        match op_config.params.get(key) {
            Some(v) => {
                let arr = v.as_array().ok_or_else(|| {
                    crate::Error::challenge(format!("'{}' must be an array", key))
                })?;
                Ok([
                    arr[0].as_i64().unwrap_or(default[0] as i64) as i32,
                    arr[1].as_i64().unwrap_or(default[1] as i64) as i32,
                ])
            }
            None => Ok(default),
        }
    }

    /// Get the target set
    /// The families a challenge may draw from.
    ///
    /// **They must all hold the same number of figures.** The figure is chosen
    /// by index over the collection, so drawing a smaller family shrinks the
    /// unknown: `geometric_forms` holds 24 figures and the seven sub-collections
    /// hold three or four each. A draw across all eight — which is what the
    /// first version of this did — made seven challenges out of eight *weaker*,
    /// not stronger, which is the opposite of the point.
    ///
    /// The family named in configuration.
    ///
    /// **Informational only.** Which family a challenge draws from is derived
    /// from the bootstrap secret by `derive_target_set`, on both sides, and is
    /// never carried in the challenge or sent to the client. Configuration
    /// cannot pin it: a deployment that could would be announcing its choice to
    /// anyone who read the config.
    pub fn configured_target_set(&self) -> &str {
        &self.config.target_set
    }

    /// Get configuration parameters
    pub fn parameters(&self) -> &crate::challenge::config::ChallengeParameters {
        &self.config.parameters
    }
}

impl Challenge {
    /// Check if challenge has expired
    pub fn is_expired(&self) -> Result<bool> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| crate::Error::internal(format!("Failed to get current time: {}", e)))?
            .as_secs();

        Ok(now > self.expires_at)
    }
}
