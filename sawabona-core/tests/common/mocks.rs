//! Mock service builders for testing
//!
//! This module provides mock implementations of external services.
#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// Mock Redis client for testing
pub struct MockRedisClient {
    data: Arc<Mutex<HashMap<String, String>>>,
}

impl MockRedisClient {
    /// Create a new mock Redis client
    pub fn new() -> Self {
        Self {
            data: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Get a value from the mock cache
    pub async fn get(&self, key: &str) -> Result<Option<String>, String> {
        let data = self.data.lock().unwrap();
        Ok(data.get(key).cloned())
    }

    /// Set a value in the mock cache
    pub async fn set(&self, key: &str, value: &str, _ttl: u64) -> Result<(), String> {
        let mut data = self.data.lock().unwrap();
        data.insert(key.to_string(), value.to_string());
        Ok(())
    }

    /// Delete a value from the mock cache
    pub async fn delete(&self, key: &str) -> Result<(), String> {
        let mut data = self.data.lock().unwrap();
        data.remove(key);
        Ok(())
    }

    /// Clear all data from the mock cache
    pub async fn clear(&self) -> Result<(), String> {
        let mut data = self.data.lock().unwrap();
        data.clear();
        Ok(())
    }
}

impl Default for MockRedisClient {
    fn default() -> Self {
        Self::new()
    }
}

/// Mock challenge storage for testing
pub struct MockChallengeStorage {
    challenges: Arc<Mutex<HashMap<String, String>>>,
}

impl MockChallengeStorage {
    /// Create a new mock challenge storage
    pub fn new() -> Self {
        Self {
            challenges: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Store a challenge
    pub async fn store(&self, id: &str, challenge: &str) -> Result<(), String> {
        let mut challenges = self.challenges.lock().unwrap();
        challenges.insert(id.to_string(), challenge.to_string());
        Ok(())
    }

    /// Retrieve a challenge
    pub async fn retrieve(&self, id: &str) -> Result<Option<String>, String> {
        let challenges = self.challenges.lock().unwrap();
        Ok(challenges.get(id).cloned())
    }

    /// Delete a challenge
    pub async fn delete(&self, id: &str) -> Result<(), String> {
        let mut challenges = self.challenges.lock().unwrap();
        challenges.remove(id);
        Ok(())
    }
}

impl Default for MockChallengeStorage {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mock_redis_client() {
        let client = MockRedisClient::new();

        // Test set and get
        client.set("key1", "value1", 3600).await.unwrap();
        let result = client.get("key1").await.unwrap();
        assert_eq!(result, Some("value1".to_string()));

        // Test delete
        client.delete("key1").await.unwrap();
        let result = client.get("key1").await.unwrap();
        assert_eq!(result, None);
    }

    #[tokio::test]
    async fn test_mock_challenge_storage() {
        let storage = MockChallengeStorage::new();

        // Test store and retrieve
        storage.store("challenge1", "data1").await.unwrap();
        let result = storage.retrieve("challenge1").await.unwrap();
        assert_eq!(result, Some("data1".to_string()));

        // Test delete
        storage.delete("challenge1").await.unwrap();
        let result = storage.retrieve("challenge1").await.unwrap();
        assert_eq!(result, None);
    }
}
