//! Helper functions for API tests
#![allow(dead_code)]

use actix_web::test::TestRequest;
use serde_json::Value;

/// Create a test request with JSON body and auth header
pub fn create_authenticated_request(
    method: &str,
    uri: &str,
    body: Value,
    auth_token: &str,
) -> TestRequest {
    let req = match method {
        "GET" => TestRequest::get(),
        "POST" => TestRequest::post(),
        "PUT" => TestRequest::put(),
        "DELETE" => TestRequest::delete(),
        "PATCH" => TestRequest::patch(),
        _ => TestRequest::get(),
    };

    req.uri(uri)
        .insert_header(("Authorization", format!("Bearer {}", auth_token)))
        .set_json(&body)
}

/// Create a test request with JSON body
pub fn create_json_request(method: &str, uri: &str, body: Value) -> TestRequest {
    let req = match method {
        "GET" => TestRequest::get(),
        "POST" => TestRequest::post(),
        "PUT" => TestRequest::put(),
        "DELETE" => TestRequest::delete(),
        "PATCH" => TestRequest::patch(),
        _ => TestRequest::get(),
    };

    req.uri(uri).set_json(&body)
}

/// Assert that a response status is success (2xx)
pub fn assert_success(status: actix_web::http::StatusCode) {
    assert!(
        status.is_success(),
        "Expected success status, got {}",
        status
    );
}

/// Assert that a response status is client error (4xx)
pub fn assert_client_error(status: actix_web::http::StatusCode) {
    assert!(
        status.is_client_error(),
        "Expected client error status, got {}",
        status
    );
}

/// Assert that a response status is server error (5xx)
pub fn assert_server_error(status: actix_web::http::StatusCode) {
    assert!(
        status.is_server_error(),
        "Expected server error status, got {}",
        status
    );
}

/// Assert that a JSON response contains a specific field
pub fn assert_json_field_exists(json: &Value, field: &str) {
    assert!(
        json.get(field).is_some(),
        "Expected field '{}' in response",
        field
    );
}

/// Assert that a JSON response field has a specific value
pub fn assert_json_field_equals(json: &Value, field: &str, expected: &Value) {
    let actual = json.get(field).unwrap_or(&Value::Null);
    assert_eq!(
        actual, expected,
        "Field '{}' has value {:?}, expected {:?}",
        field, actual, expected
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_assert_success() {
        assert_success(actix_web::http::StatusCode::OK);
        assert_success(actix_web::http::StatusCode::CREATED);
    }

    #[test]
    #[should_panic]
    fn test_assert_success_fails() {
        assert_success(actix_web::http::StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_assert_json_field_exists() {
        let json = json!({ "key": "value" });
        assert_json_field_exists(&json, "key");
    }

    #[test]
    #[should_panic]
    fn test_assert_json_field_exists_fails() {
        let json = json!({ "key": "value" });
        assert_json_field_exists(&json, "missing");
    }

    #[test]
    fn test_assert_json_field_equals() {
        let json = json!({ "status": "active" });
        assert_json_field_equals(&json, "status", &json!("active"));
    }

    #[test]
    #[should_panic]
    fn test_assert_json_field_equals_fails() {
        let json = json!({ "status": "active" });
        assert_json_field_equals(&json, "status", &json!("inactive"));
    }
}
