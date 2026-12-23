//! Challenge storage with TTL support
//!
//! Provides trait-based storage abstraction with in-memory and Redis implementations.
//! Supports automatic expiration checking and concurrent access.

use crate::challenge::engine::Challenge;
use crate::Result;
use async_trait::async_trait;
use serde_json;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

/// Trait for challenge storage backends
#[async_trait]
pub trait ChallengeRepository: Send + Sync {
    /// Store a challenge
    async fn store(&self, challenge: Challenge) -> Result<()>;

    /// Retrieve a challenge by ID
    async fn get(&self, id: &str) -> Result<Option<Challenge>>;

    /// Validate a challenge exists and is not expired
    async fn validate(&self, id: &str) -> Result<bool>;

    /// Remove a challenge by ID
    async fn remove(&self, id: &str) -> Result<()>;

    /// Atomically retrieve **and** remove a challenge ("consume" it), returning
    /// it only if it was present and unexpired.
    ///
    /// This is the single-use primitive for the proof flow. Implementors MUST
    /// make it atomic: a non-atomic get-then-remove lets two concurrent `prove`
    /// requests both observe the same live challenge before either removal
    /// lands, so a valid proof could be accepted more than once within the TTL.
    /// The default below is a non-atomic get-then-remove provided only so
    /// non-concurrent backends compile; the production backends override it.
    async fn take(&self, id: &str) -> Result<Option<Challenge>> {
        let challenge = self.get(id).await?;
        if challenge.is_some() {
            self.remove(id).await?;
        }
        Ok(challenge)
    }

    /// Clean up expired challenges
    async fn cleanup_expired(&self) -> Result<usize>;

    /// Get number of stored challenges
    async fn count(&self) -> Result<usize>;

    /// Clear all challenges
    async fn clear(&self) -> Result<()>;
}

/// In-memory challenge storage with TTL support
#[derive(Clone)]
pub struct InMemoryChallengeStorage {
    challenges: Arc<RwLock<HashMap<String, Challenge>>>,
}

impl InMemoryChallengeStorage {
    /// Create a new in-memory challenge storage
    pub fn new() -> Self {
        InMemoryChallengeStorage {
            challenges: Arc::new(RwLock::new(HashMap::new())),
        }
    }
}

#[async_trait]
impl ChallengeRepository for InMemoryChallengeStorage {
    async fn store(&self, challenge: Challenge) -> Result<()> {
        let mut challenges = self.challenges.write().await;
        challenges.insert(challenge.id.clone(), challenge);
        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<Challenge>> {
        let challenges = self.challenges.read().await;

        match challenges.get(id) {
            Some(challenge) => {
                // Check if expired
                if challenge.is_expired()? {
                    return Ok(None);
                }
                Ok(Some(challenge.clone()))
            }
            None => Ok(None),
        }
    }

    async fn validate(&self, id: &str) -> Result<bool> {
        match self.get(id).await? {
            Some(_) => Ok(true),
            None => Ok(false),
        }
    }

    async fn remove(&self, id: &str) -> Result<()> {
        let mut challenges = self.challenges.write().await;
        challenges.remove(id);
        Ok(())
    }

    async fn take(&self, id: &str) -> Result<Option<Challenge>> {
        // Atomic consume: hold the write lock across remove + expiry check so a
        // concurrent caller cannot observe the same challenge. `HashMap::remove`
        // returns the value, so the get and the delete are a single operation.
        let mut challenges = self.challenges.write().await;
        match challenges.remove(id) {
            Some(challenge) => {
                if challenge.is_expired()? {
                    Ok(None)
                } else {
                    Ok(Some(challenge))
                }
            }
            None => Ok(None),
        }
    }

    async fn cleanup_expired(&self) -> Result<usize> {
        let mut challenges = self.challenges.write().await;
        let initial_count = challenges.len();

        challenges.retain(|_, challenge| {
            // Keep challenges that haven't expired
            !challenge.is_expired().unwrap_or(true)
        });

        Ok(initial_count - challenges.len())
    }

    async fn count(&self) -> Result<usize> {
        let challenges = self.challenges.read().await;
        Ok(challenges.len())
    }

    async fn clear(&self) -> Result<()> {
        let mut challenges = self.challenges.write().await;
        challenges.clear();
        Ok(())
    }
}

impl Default for InMemoryChallengeStorage {
    fn default() -> Self {
        Self::new()
    }
}

/// Backward compatibility alias for in-memory storage
pub type ChallengeStorage = InMemoryChallengeStorage;

/// Redis-backed challenge storage
pub struct RedisChallengeStorage {
    client: redis::aio::ConnectionManager,
    key_prefix: String,
}

impl RedisChallengeStorage {
    /// Create a new Redis-backed challenge storage
    pub async fn new(redis_url: &str, key_prefix: &str) -> Result<Self> {
        let client = redis::Client::open(redis_url)
            .map_err(|e| crate::Error::internal(format!("Failed to create Redis client: {}", e)))?;

        let connection_manager = client
            .get_connection_manager()
            .await
            .map_err(|e| crate::Error::internal(format!("Failed to connect to Redis: {}", e)))?;

        Ok(RedisChallengeStorage {
            client: connection_manager,
            key_prefix: key_prefix.to_string(),
        })
    }

    fn make_key(&self, id: &str) -> String {
        format!("{}:{}", self.key_prefix, id)
    }
}

#[async_trait]
impl ChallengeRepository for RedisChallengeStorage {
    async fn store(&self, challenge: Challenge) -> Result<()> {
        let key = self.make_key(&challenge.id);
        let json = serde_json::to_string(&challenge)
            .map_err(|e| crate::Error::internal(format!("Failed to serialize challenge: {}", e)))?;

        let ttl = challenge.expires_at.saturating_sub(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| crate::Error::internal(format!("Failed to get current time: {}", e)))?
                .as_secs(),
        );

        redis::cmd("SET")
            .arg(&key)
            .arg(&json)
            .arg("EX")
            .arg(ttl)
            .query_async::<()>(&mut self.client.clone())
            .await
            .map_err(|e| {
                crate::Error::internal(format!("Failed to store challenge in Redis: {}", e))
            })?;

        Ok(())
    }

    async fn get(&self, id: &str) -> Result<Option<Challenge>> {
        let key = self.make_key(id);

        let json: Option<String> = redis::cmd("GET")
            .arg(&key)
            .query_async(&mut self.client.clone())
            .await
            .map_err(|e| {
                crate::Error::internal(format!("Failed to retrieve challenge from Redis: {}", e))
            })?;

        match json {
            Some(json_str) => {
                let challenge: Challenge = serde_json::from_str(&json_str).map_err(|e| {
                    crate::Error::internal(format!("Failed to deserialize challenge: {}", e))
                })?;

                // Check if expired
                if challenge.is_expired()? {
                    // Delete expired challenge
                    let _ = self.remove(id).await;
                    return Ok(None);
                }

                Ok(Some(challenge))
            }
            None => Ok(None),
        }
    }

    async fn validate(&self, id: &str) -> Result<bool> {
        match self.get(id).await? {
            Some(_) => Ok(true),
            None => Ok(false),
        }
    }

    async fn remove(&self, id: &str) -> Result<()> {
        let key = self.make_key(id);

        redis::cmd("DEL")
            .arg(&key)
            .query_async::<()>(&mut self.client.clone())
            .await
            .map_err(|e| {
                crate::Error::internal(format!("Failed to remove challenge from Redis: {}", e))
            })?;

        Ok(())
    }

    async fn take(&self, id: &str) -> Result<Option<Challenge>> {
        // Atomic consume via GETDEL (Redis 6.2+): the server returns the value
        // and deletes the key in one round-trip, so only one of N concurrent
        // callers receives the challenge — the rest get nil. Replaces a racy
        // GET-then-DEL.
        let key = self.make_key(id);

        let json: Option<String> = redis::cmd("GETDEL")
            .arg(&key)
            .query_async(&mut self.client.clone())
            .await
            .map_err(|e| {
                crate::Error::internal(format!("Failed to GETDEL challenge from Redis: {}", e))
            })?;

        match json {
            Some(json_str) => {
                let challenge: Challenge = serde_json::from_str(&json_str).map_err(|e| {
                    crate::Error::internal(format!("Failed to deserialize challenge: {}", e))
                })?;
                if challenge.is_expired()? {
                    Ok(None)
                } else {
                    Ok(Some(challenge))
                }
            }
            None => Ok(None),
        }
    }

    async fn cleanup_expired(&self) -> Result<usize> {
        // Redis automatically removes expired keys, so we just return 0
        // In a real implementation, you might scan for expired keys and remove them
        Ok(0)
    }

    async fn count(&self) -> Result<usize> {
        let pattern = format!("{}:*", self.key_prefix);

        let keys: Vec<String> = redis::cmd("KEYS")
            .arg(&pattern)
            .query_async(&mut self.client.clone())
            .await
            .map_err(|e| {
                crate::Error::internal(format!("Failed to count challenges in Redis: {}", e))
            })?;

        Ok(keys.len())
    }

    async fn clear(&self) -> Result<()> {
        let pattern = format!("{}:*", self.key_prefix);

        let keys: Vec<String> = redis::cmd("KEYS")
            .arg(&pattern)
            .query_async(&mut self.client.clone())
            .await
            .map_err(|e| {
                crate::Error::internal(format!("Failed to list challenges in Redis: {}", e))
            })?;

        if !keys.is_empty() {
            redis::cmd("DEL")
                .arg(&keys)
                .query_async::<()>(&mut self.client.clone())
                .await
                .map_err(|e| {
                    crate::Error::internal(format!("Failed to clear challenges in Redis: {}", e))
                })?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_store_and_retrieve() {
        let storage = ChallengeStorage::new();
        let challenge = Challenge {
            id: "test_1".to_string(),
            seed: 12345,
            operations: vec![],
            created_at: 0,
            expires_at: u64::MAX,
            bound_license_key: None,
            bound_product_slug: None,
            bound_device_hash: None,
            require_gpv: false,
            proof_version: 1,
        };

        storage.store(challenge.clone()).await.unwrap();
        let retrieved = storage.get("test_1").await.unwrap();
        assert!(retrieved.is_some());
        assert_eq!(retrieved.unwrap().id, "test_1");
    }

    #[tokio::test]
    async fn test_remove() {
        let storage = ChallengeStorage::new();
        let challenge = Challenge {
            id: "test_2".to_string(),
            seed: 12345,
            operations: vec![],
            created_at: 0,
            expires_at: u64::MAX,
            bound_license_key: None,
            bound_product_slug: None,
            bound_device_hash: None,
            require_gpv: false,
            proof_version: 1,
        };

        storage.store(challenge).await.unwrap();
        assert!(storage.validate("test_2").await.unwrap());

        storage.remove("test_2").await.unwrap();
        assert!(!storage.validate("test_2").await.unwrap());
    }

    #[tokio::test]
    async fn test_take_is_single_use() {
        let storage = ChallengeStorage::new();
        let challenge = Challenge {
            id: "take_1".to_string(),
            seed: 12345,
            operations: vec![],
            created_at: 0,
            expires_at: u64::MAX,
            bound_license_key: None,
            bound_product_slug: None,
            bound_device_hash: None,
            require_gpv: false,
            proof_version: 1,
        };
        storage.store(challenge).await.unwrap();

        // First take consumes it...
        let first = storage.take("take_1").await.unwrap();
        assert!(first.is_some());
        // ...the second take finds nothing (single-use).
        let second = storage.take("take_1").await.unwrap();
        assert!(second.is_none());
        assert!(!storage.validate("take_1").await.unwrap());
    }

    #[tokio::test]
    async fn test_count() {
        let storage = ChallengeStorage::new();

        for i in 0..5 {
            let challenge = Challenge {
                id: format!("test_{}", i),
                seed: 12345,
                operations: vec![],
                created_at: 0,
                expires_at: u64::MAX,
                bound_license_key: None,
                bound_product_slug: None,
                bound_device_hash: None,
                require_gpv: false,
                proof_version: 1,
            };
            storage.store(challenge).await.unwrap();
        }

        assert_eq!(storage.count().await.unwrap(), 5);
    }

    #[tokio::test]
    async fn test_clear() {
        let storage = ChallengeStorage::new();

        for i in 0..3 {
            let challenge = Challenge {
                id: format!("test_{}", i),
                seed: 12345,
                operations: vec![],
                created_at: 0,
                expires_at: u64::MAX,
                bound_license_key: None,
                bound_product_slug: None,
                bound_device_hash: None,
                require_gpv: false,
                proof_version: 1,
            };
            storage.store(challenge).await.unwrap();
        }

        storage.clear().await.unwrap();
        assert_eq!(storage.count().await.unwrap(), 0);
    }
}
