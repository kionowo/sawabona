//! Challenge generation and management system
//!
//! Provides a pluggable challenge engine for generating geometric proof challenges
//! with weighted random operation selection, TTL-based storage, and YAML configuration.
//!
//! # Features
//!
//! - **Weighted Operation Selection**: Probabilistic selection of operations based on configured weights
//! - **Cryptographically Secure Seeds**: Uses `rand::thread_rng()` for secure random seed generation
//! - **TTL Support**: Automatic challenge expiration with cleanup
//! - **YAML Configuration**: Load challenge configurations from YAML files
//! - **Thread-Safe Storage**: In-memory cache with Arc<RwLock> for concurrent access
//! - **Trait-Based Storage**: Pluggable storage backends (in-memory, Redis)
//! - **Comprehensive Validation**: Configuration and challenge validation
//!
//! # Example
//!
//! ```ignore
//! use sawabona_core::challenge::{ChallengeEngine, ChallengeStorage};
//! use sawabona_core::challenge::config::ChallengeConfig;
//!
//! // Load configuration from YAML
//! let config = ChallengeConfig::from_yaml_file("config/challenges/default.yaml")?;
//! let engine = ChallengeEngine::new(config)?;
//!
//! // Generate a challenge
//! let challenge = engine.generate_challenge()?;
//!
//! // Store and retrieve with in-memory storage
//! let storage = ChallengeStorage::new();
//! storage.store(challenge.clone()).await?;
//! let retrieved = storage.get(&challenge.id).await?;
//!
//! // Or use Redis storage
//! let redis_storage = sawabona_core::challenge::storage::RedisChallengeStorage::new(
//!     "redis://localhost:6379",
//!     "challenges"
//! ).await?;
//! redis_storage.store(challenge).await?;
//! ```

pub mod config;
pub mod engine;
pub mod storage;

pub use config::{
    ChallengeConfig, ChallengeParameters, CustomSequences, MonitoringSettings, OperationConfig,
    OperationSequence, SecuritySettings,
};
pub use engine::{Challenge, ChallengeEngine};
pub use storage::{
    ChallengeRepository, ChallengeStorage, InMemoryChallengeStorage, RedisChallengeStorage,
};
