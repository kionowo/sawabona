//! Error handling for Sawabona Core
//!
//! Provides comprehensive error types using `thiserror` for domain-specific errors
//! and `anyhow` for context-rich error handling.

use thiserror::Error;

#[cfg(feature = "miette")]
use miette::Diagnostic;

/// Result type alias for Sawabona operations
pub type Result<T> = std::result::Result<T, Error>;

/// Sawabona Core error types
#[derive(Error, Debug)]
#[cfg_attr(feature = "miette", derive(Diagnostic))]
pub enum Error {
    #[error("Configuration error: {0}")]
    ConfigError(String),

    #[error("Database error: {0}")]
    DatabaseError(#[from] sqlx::Error),

    #[error("License not found: {0}")]
    LicenseNotFound(String),

    #[error("License expired")]
    LicenseExpired,

    #[error("License invalid: {0}")]
    LicenseInvalid(String),

    #[error("Product not found: {0}")]
    ProductNotFound(String),

    #[error("Plan not found: {0}")]
    PlanNotFound(String),

    #[error("Tenant not found: {0}")]
    TenantNotFound(String),

    #[error("Device not found: {0}")]
    DeviceNotFound(String),

    #[error("Not found: {0}")]
    NotFound(String),

    /// A uniqueness or state invariant the caller can resolve by changing its
    /// request — a slug already taken, a plan name reused within a product.
    /// Distinct from ValidationError: the input is well-formed, the world
    /// disagrees with it.
    #[error("Conflict: {0}")]
    Conflict(String),

    /// Syntactically fine, semantically refused — metadata that does not match
    /// the product's published schema. Distinct from ValidationError so the
    /// edge can keep answering 422 rather than 400: the request was understood,
    /// and rejected on its content.
    #[error("Unprocessable: {0}")]
    Unprocessable(String),

    #[error("Quota exceeded: {0}")]
    QuotaExceeded(String),

    #[error("Feature not available: {0}")]
    FeatureNotAvailable(String),

    #[error("Feature not enabled: {0}")]
    FeatureNotEnabled(String),

    #[error("Validation error: {0}")]
    ValidationError(String),

    #[error("Authentication error: {0}")]
    AuthenticationError(String),

    #[error("Authorization error: {0}")]
    AuthorizationError(String),

    #[error("Internal server error: {0}")]
    InternalError(String),

    #[error("IO error: {0}")]
    IoError(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    SerializationError(#[from] serde_json::Error),

    #[error("Redis error: {0}")]
    RedisError(#[from] redis::RedisError),

    #[error("Challenge error: {0}")]
    ChallengeError(String),

    #[error("Challenge expired")]
    ChallengeExpired,

    #[error("Challenge not found: {0}")]
    ChallengeNotFound(String),

    #[error("Invalid challenge configuration: {0}")]
    InvalidChallengeConfig(String),

    #[error("API key error: {0}")]
    ApiKeyError(String),

    #[error("Payment provider error: {0}")]
    PaymentProviderError(String),

    #[error("Webhook verification failed: {0}")]
    WebhookVerificationFailed(String),

    #[error("Provider not configured: {0}")]
    ProviderNotConfigured(String),

    /// A payment account that exists and is switched off. Not the same as one
    /// that is missing: nothing may fall back past it, and it collects nothing.
    #[error("Payment account disabled: {0}")]
    ProviderDisabled(String),

    #[error("Subscription not found: {0}")]
    SubscriptionNotFound(String),

    #[error("Unknown error: {0}")]
    Unknown(String),
}

impl From<crate::security::api_keys::ApiKeyError> for Error {
    fn from(err: crate::security::api_keys::ApiKeyError) -> Self {
        Error::ApiKeyError(err.to_string())
    }
}

impl Error {
    /// Create a configuration error
    pub fn config(msg: impl Into<String>) -> Self {
        Error::ConfigError(msg.into())
    }

    /// Create a validation error
    pub fn validation(msg: impl Into<String>) -> Self {
        Error::ValidationError(msg.into())
    }

    /// Create an internal error
    pub fn internal(msg: impl Into<String>) -> Self {
        Error::InternalError(msg.into())
    }

    /// Create a challenge error
    pub fn challenge(msg: impl Into<String>) -> Self {
        Error::ChallengeError(msg.into())
    }

    /// Create an invalid challenge config error
    pub fn invalid_challenge_config(msg: impl Into<String>) -> Self {
        Error::InvalidChallengeConfig(msg.into())
    }

    /// Get HTTP status code for this error
    pub fn status_code(&self) -> u16 {
        match self {
            Error::ValidationError(_) => 400,
            Error::ProviderDisabled(_) => 409,
            Error::AuthenticationError(_) => 401,
            Error::AuthorizationError(_) => 403,
            Error::LicenseNotFound(_)
            | Error::ProductNotFound(_)
            | Error::PlanNotFound(_)
            | Error::TenantNotFound(_)
            | Error::DeviceNotFound(_)
            | Error::ChallengeNotFound(_) => 404,
            Error::DatabaseError(_) => 500,
            Error::ConfigError(_) | Error::InternalError(_) => 500,
            _ => 500,
        }
    }
}

/// Implement ResponseError for Actix-web integration
#[cfg(feature = "actix-web")]
impl actix_web::error::ResponseError for Error {
    fn error_response(&self) -> actix_web::HttpResponse {
        let status = match self.status_code() {
            400 => actix_web::http::StatusCode::BAD_REQUEST,
            401 => actix_web::http::StatusCode::UNAUTHORIZED,
            403 => actix_web::http::StatusCode::FORBIDDEN,
            404 => actix_web::http::StatusCode::NOT_FOUND,
            _ => actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
        };

        actix_web::HttpResponse::build(status).json(serde_json::json!({
            "error": self.to_string(),
            "status": status.as_u16(),
        }))
    }

    fn status_code(&self) -> actix_web::http::StatusCode {
        match self.status_code() {
            400 => actix_web::http::StatusCode::BAD_REQUEST,
            401 => actix_web::http::StatusCode::UNAUTHORIZED,
            403 => actix_web::http::StatusCode::FORBIDDEN,
            404 => actix_web::http::StatusCode::NOT_FOUND,
            _ => actix_web::http::StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}
