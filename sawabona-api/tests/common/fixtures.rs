//! Test fixtures for API tests
#![allow(dead_code)]

use serde_json::json;

/// Create a test license request payload
pub fn create_test_license_request() -> serde_json::Value {
    json!({
        "key": "test-license-key-12345",
        "product_id": "product-123",
        "plan_id": "plan-123",
        "max_activations": 5,
        "duration_days": 365
    })
}

/// Create a test challenge request payload
pub fn create_test_challenge_request() -> serde_json::Value {
    json!({
        "difficulty": "medium",
        "figure_set": "basic_shapes"
    })
}

/// Create a test proof request payload
pub fn create_test_proof_request() -> serde_json::Value {
    json!({
        "challenge_id": "challenge-123",
        "proof": "proof-data-12345",
        "timestamp": "2024-01-01T00:00:00Z"
    })
}

/// Create a test product request payload
pub fn create_test_product_request() -> serde_json::Value {
    json!({
        "name": "Test Product",
        "version": "1.0.0",
        "features": ["feature1", "feature2"]
    })
}

/// Create a test device request payload
pub fn create_test_device_request() -> serde_json::Value {
    json!({
        "fingerprint": "device-fingerprint-12345",
        "device_type": "desktop",
        "os": "linux"
    })
}

/// Create a test authentication header value
pub fn create_test_auth_header() -> String {
    "Bearer test-token-12345".to_string()
}

/// Create a test API key
pub fn create_test_api_key() -> String {
    "sk_test_12345abcde".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_license_request_has_required_fields() {
        let req = create_test_license_request();
        assert!(req.get("key").is_some());
        assert!(req.get("product_id").is_some());
        assert!(req.get("plan_id").is_some());
        assert!(req.get("max_activations").is_some());
        assert!(req.get("duration_days").is_some());
    }

    #[test]
    fn test_challenge_request_has_required_fields() {
        let req = create_test_challenge_request();
        assert!(req.get("difficulty").is_some());
        assert!(req.get("figure_set").is_some());
    }

    #[test]
    fn test_proof_request_has_required_fields() {
        let req = create_test_proof_request();
        assert!(req.get("challenge_id").is_some());
        assert!(req.get("proof").is_some());
        assert!(req.get("timestamp").is_some());
    }
}
