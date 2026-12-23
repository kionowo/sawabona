use sawabona_core::challenge::{Challenge, ChallengeRepository, ChallengeStorage};

fn create_test_challenge(id: &str) -> Challenge {
    Challenge {
        id: id.to_string(),
        seed: 12345,
        operations: vec![],
        created_at: 0,
        expires_at: u64::MAX,
        bound_license_key: None,
        bound_product_slug: None,
        bound_device_hash: None,
        require_gpv: false,
        proof_version: 1,
    }
}

#[tokio::test]
async fn test_storage_creation() {
    let storage = ChallengeStorage::new();
    assert_eq!(storage.count().await.unwrap(), 0);
}

#[tokio::test]
async fn test_store_and_retrieve() {
    let storage = ChallengeStorage::new();
    let challenge = create_test_challenge("test_1");

    storage.store(challenge.clone()).await.unwrap();
    let retrieved = storage.get("test_1").await.unwrap();

    assert!(retrieved.is_some());
    assert_eq!(retrieved.unwrap().id, "test_1");
}

#[tokio::test]
async fn test_retrieve_nonexistent() {
    let storage = ChallengeStorage::new();
    let retrieved = storage.get("nonexistent").await.unwrap();
    assert!(retrieved.is_none());
}

#[tokio::test]
async fn test_validate_existing() {
    let storage = ChallengeStorage::new();
    let challenge = create_test_challenge("test_2");

    storage.store(challenge).await.unwrap();
    assert!(storage.validate("test_2").await.unwrap());
}

#[tokio::test]
async fn test_validate_nonexistent() {
    let storage = ChallengeStorage::new();
    assert!(!storage.validate("nonexistent").await.unwrap());
}

#[tokio::test]
async fn test_remove() {
    let storage = ChallengeStorage::new();
    let challenge = create_test_challenge("test_3");

    storage.store(challenge).await.unwrap();
    assert!(storage.validate("test_3").await.unwrap());

    storage.remove("test_3").await.unwrap();
    assert!(!storage.validate("test_3").await.unwrap());
}

#[tokio::test]
async fn test_count() {
    let storage = ChallengeStorage::new();

    for i in 0..5 {
        let challenge = create_test_challenge(&format!("test_{}", i));
        storage.store(challenge).await.unwrap();
    }

    assert_eq!(storage.count().await.unwrap(), 5);
}

#[tokio::test]
async fn test_clear() {
    let storage = ChallengeStorage::new();

    for i in 0..3 {
        let challenge = create_test_challenge(&format!("test_{}", i));
        storage.store(challenge).await.unwrap();
    }

    assert_eq!(storage.count().await.unwrap(), 3);
    storage.clear().await.unwrap();
    assert_eq!(storage.count().await.unwrap(), 0);
}

#[tokio::test]
async fn test_multiple_stores_same_id() {
    let storage = ChallengeStorage::new();

    let challenge1 = Challenge {
        id: "test_4".to_string(),
        seed: 111,
        operations: vec![],
        created_at: 0,
        expires_at: u64::MAX,
        bound_license_key: None,
        bound_product_slug: None,
        bound_device_hash: None,
        require_gpv: false,
        proof_version: 1,
    };

    let challenge2 = Challenge {
        id: "test_4".to_string(),
        seed: 222,
        operations: vec![],
        created_at: 0,
        expires_at: u64::MAX,
        bound_license_key: None,
        bound_product_slug: None,
        bound_device_hash: None,
        require_gpv: false,
        proof_version: 1,
    };

    storage.store(challenge1).await.unwrap();
    storage.store(challenge2).await.unwrap();

    let retrieved = storage.get("test_4").await.unwrap().unwrap();
    assert_eq!(retrieved.seed, 222); // Should be the second one
}

#[tokio::test]
async fn test_concurrent_access() {
    let storage = ChallengeStorage::new();

    let mut handles = vec![];

    for i in 0..10 {
        let storage_clone = storage.clone();
        let handle = tokio::spawn(async move {
            let challenge = create_test_challenge(&format!("concurrent_{}", i));
            storage_clone.store(challenge).await.unwrap();
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.await.unwrap();
    }

    assert_eq!(storage.count().await.unwrap(), 10);
}

#[tokio::test]
async fn test_cleanup_expired() {
    let storage = ChallengeStorage::new();

    // Store non-expired challenge
    let challenge1 = Challenge {
        id: "valid".to_string(),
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

    // Store expired challenge
    let challenge2 = Challenge {
        id: "expired".to_string(),
        seed: 12345,
        operations: vec![],
        created_at: 0,
        expires_at: 0, // Already expired
        bound_license_key: None,
        bound_product_slug: None,
        bound_device_hash: None,
        require_gpv: false,
        proof_version: 1,
    };

    storage.store(challenge1).await.unwrap();
    storage.store(challenge2).await.unwrap();

    assert_eq!(storage.count().await.unwrap(), 2);

    let removed = storage.cleanup_expired().await.unwrap();
    assert_eq!(removed, 1);
    assert_eq!(storage.count().await.unwrap(), 1);

    // Verify the valid one is still there
    assert!(storage.validate("valid").await.unwrap());
    assert!(!storage.validate("expired").await.unwrap());
}

#[tokio::test]
async fn test_default_creation() {
    let storage = ChallengeStorage::default();
    assert_eq!(storage.count().await.unwrap(), 0);
}

#[tokio::test]
async fn test_cleanup_loop_purges_expired_in_background() {
    // Validates that calling cleanup_expired() on a stale storage
    // actually frees entries. This is the exact contract the API
    // server relies on for its background task.
    use std::time::{SystemTime, UNIX_EPOCH};
    let storage = sawabona_core::challenge::InMemoryChallengeStorage::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    let stale = sawabona_core::challenge::Challenge {
        id: "stale".to_string(),
        seed: 1,
        operations: vec![],
        created_at: now - 1000,
        expires_at: now - 1, // already expired
        bound_license_key: None,
        bound_product_slug: None,
        bound_device_hash: None,
        require_gpv: false,
        proof_version: 1,
    };
    let fresh = sawabona_core::challenge::Challenge {
        id: "fresh".to_string(),
        expires_at: now + 600,
        ..stale.clone()
    };

    use sawabona_core::challenge::ChallengeRepository;
    storage.store(stale).await.unwrap();
    storage.store(fresh).await.unwrap();
    assert_eq!(storage.count().await.unwrap(), 2);

    let purged = storage.cleanup_expired().await.unwrap();
    assert_eq!(purged, 1, "exactly one expired entry should be purged");
    assert_eq!(storage.count().await.unwrap(), 1);
    assert!(storage.get("fresh").await.unwrap().is_some());
}
