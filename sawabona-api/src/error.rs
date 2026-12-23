//! API error handling

use actix_web::{error::ResponseError, http::StatusCode, HttpResponse};
use serde::Serialize;
use std::fmt;

/// API error response
#[derive(Debug, Serialize)]
pub struct ErrorResponse {
    pub error: String,
    pub message: String,
    pub status: u16,
    /// Which refusal this is, as a stable machine-readable code.
    ///
    /// `message` is for a person and may be reworded; this is what a client
    /// branches on. Absent on every error that is not a licence refusal, so
    /// nothing that reads the envelope today sees a change.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// When the refusal lifts by itself, as RFC 3339. Only on
    /// `quota_exhausted`, where it is the end of the billing period the
    /// allowance was counted in. Absent everywhere else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resets_at: Option<String>,
}

/// Why a licence was refused.
///
/// **The whole point is that these were one message.** `is_active()` is
/// `status == Active && !is_expired()`, and every failing branch answered
/// "License is not active" — so a customer could not tell renewing from
/// calling their supplier from acknowledging a rotated key. Three different
/// actions behind one sentence.
///
/// The activation-limit refusal was already right — it says the situation, the
/// numbers and the gesture. This makes the others match it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LicenseRefusal {
    /// The period ran out. The customer renews; nobody has done anything wrong.
    Expired,
    /// We cut it off — a reversal, a cancelled subscription, an operator.
    /// **The cause is deliberately not stated.** On a vendor's licence the
    /// holder may be the vendor's own end user, and "revoked after a payment
    /// reversal" tells them about a dispute that is not theirs.
    Revoked,
    /// Held, not ended. Their supplier can lift it.
    Suspended,
    /// A minted replacement nobody has acknowledged yet. Nothing is wrong and
    /// the fix is one call — which the old message could not say.
    PendingActivation,
    /// No licence carries this key here.
    NotFound,
    /// The licence is fine; its PRODUCT is switched off. One flag withdraws a
    /// whole product — offboarding sets it when the publisher stops paying —
    /// and nothing the holder does changes it. The same code the usage-right
    /// answer already uses for the same state.
    ProductDeactivated,
    /// The plan's usage allowance for the current billing period is used up.
    /// **Permanent for the event that was refused**: sending it again, now or
    /// later, cannot succeed in this period, and in the next one it would be
    /// counted against an allowance it was never part of. A client drops the
    /// event. Distinct from a throttle (`rate_limited` with no `reason`), which
    /// is worth retrying.
    QuotaExhausted,
    /// The licence token no longer names the licence's current key — the key
    /// was rotated after the token was minted — or predates the check and
    /// names none. Either way the token proves nothing about the key the
    /// licence has NOW. The fix is one call: validate again with the current
    /// key, and act with the token that returns. Answered 401, as a token
    /// that does not authenticate.
    TokenStale,
    /// The holder asked for an offline token and the licence's plan does not
    /// let a holder fetch one (`metadata.offline_self_service_days`). Nothing
    /// is wrong with the licence; the supplier issues the token file instead.
    OfflineSelfServiceOff,
}

impl LicenseRefusal {
    /// The stable code. Never reworded — a client branches on it.
    pub fn code(self) -> &'static str {
        match self {
            LicenseRefusal::Expired => "license_expired",
            LicenseRefusal::Revoked => "license_revoked",
            LicenseRefusal::Suspended => "license_suspended",
            LicenseRefusal::PendingActivation => "license_pending_activation",
            LicenseRefusal::NotFound => "license_not_found",
            LicenseRefusal::ProductDeactivated => "product_deactivated",
            LicenseRefusal::QuotaExhausted => "quota_exhausted",
            LicenseRefusal::TokenStale => "license_token_stale",
            LicenseRefusal::OfflineSelfServiceOff => "offline_self_service_off",
        }
    }

    /// The status each refusal keeps. **Unchanged from before**, deliberately:
    /// the Python SDK treats 400/401/403/404 as an authoritative denial and
    /// moving one between those buckets would change behaviour nobody asked to
    /// change. What is new is the code and the sentence, not the status.
    fn status(self) -> StatusCode {
        match self {
            LicenseRefusal::NotFound => StatusCode::NOT_FOUND,
            // The status an over-quota usage call always answered.
            LicenseRefusal::QuotaExhausted => StatusCode::TOO_MANY_REQUESTS,
            // A token that does not authenticate; new with the code, so no
            // client ever saw it under another status.
            LicenseRefusal::TokenStale => StatusCode::UNAUTHORIZED,
            _ => StatusCode::BAD_REQUEST,
        }
    }
}

/// The envelope's `error` kind for a status, so a coded refusal keeps the kind
/// its status always had and anything switching on `error` keeps working.
fn kind_of(status: StatusCode) -> &'static str {
    match status {
        StatusCode::NOT_FOUND => "not_found",
        StatusCode::UNAUTHORIZED => "unauthorized",
        StatusCode::CONFLICT => "conflict",
        StatusCode::TOO_MANY_REQUESTS => "rate_limited",
        StatusCode::FORBIDDEN => "forbidden",
        // Both were answering `bad_request`, which told a caller to fix its
        // request: one is the server saying "not now", the other is a request
        // that parsed and was refused on its contents. Neither is the same
        // remedy, and `ApiError`'s own match has always separated them.
        StatusCode::SERVICE_UNAVAILABLE => "service_unavailable",
        StatusCode::UNPROCESSABLE_ENTITY => "unprocessable_entity",
        _ => "bad_request",
    }
}

/// What a refusal's `error` field carries: the generic code for its status
/// (`true`), or the same sentence as `message` (`false`).
///
/// **The move to one error envelope was done in two steps**, because live
/// clients read `error` and some of them displayed it:
///
/// 1. *53bdb83.* Every hand-written refusal went through [`refusal`], which
///    added `message` and `status` beside the `error` it always had, still
///    holding the sentence. Our gateways, their portals and consoles, and the
///    SDKs moved to reading `message`, and were deployed.
/// 2. *Now.* `error` is the generic code for the status ([`error_code`]:
///    `bad_request`, `not_found`, ...), the field [`ApiError`] has always
///    answered, and the two envelopes are one.
pub const ERROR_FIELD_IS_CODE: bool = true;

/// The generic `error` code for a status: the vocabulary [`ApiError`]
/// answers, extended to the statuses only hand-written refusals use (402, 501,
/// 502). A client switches on this; `reason` is what carries the detail.
pub fn error_code(status: StatusCode) -> &'static str {
    match status {
        StatusCode::BAD_REQUEST => "bad_request",
        StatusCode::UNAUTHORIZED => "unauthorized",
        StatusCode::PAYMENT_REQUIRED => "payment_required",
        StatusCode::FORBIDDEN => "forbidden",
        StatusCode::NOT_FOUND => "not_found",
        StatusCode::CONFLICT => "conflict",
        StatusCode::UNPROCESSABLE_ENTITY => "unprocessable_entity",
        StatusCode::TOO_MANY_REQUESTS => "rate_limited",
        StatusCode::INTERNAL_SERVER_ERROR => "internal_error",
        StatusCode::NOT_IMPLEMENTED => "not_implemented",
        StatusCode::BAD_GATEWAY => "bad_gateway",
        StatusCode::SERVICE_UNAVAILABLE => "service_unavailable",
        s if s.is_server_error() => "internal_error",
        _ => "bad_request",
    }
}

/// The body [`refusal`] writes: the fields of [`ErrorResponse`], in its order.
#[derive(Serialize)]
struct RefusalBody<'a> {
    error: String,
    message: String,
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a str>,
    #[serde(flatten)]
    extra: serde_json::Map<String, serde_json::Value>,
}

/// **The one way a handler writes a refusal by hand.**
///
/// For a handler that answers `HttpResponse` rather than raising an
/// [`ApiError`]. The body is `{"error", "message", "status", "reason"?}`, the
/// envelope `ApiError` answers, with `reason` left out when `None`. Until
/// step 2 (see [`ERROR_FIELD_IS_CODE`]) `error` repeats `message`.
///
/// A `json!({"error": …})` written anywhere else in `src/` fails
/// `tests::no_refusal_is_written_by_hand`.
pub fn refusal(
    status: StatusCode,
    reason: Option<&str>,
    message: impl Into<String>,
) -> HttpResponse {
    refusal_with(status, reason, message, &[])
}

/// [`refusal`], plus fields a route already answered beside the envelope
/// (`event_id` on a webhook refusal, say). An extra never replaces one of the
/// envelope's own fields.
pub fn refusal_with(
    status: StatusCode,
    reason: Option<&str>,
    message: impl Into<String>,
    extra: &[(&str, serde_json::Value)],
) -> HttpResponse {
    let message = message.into();
    // Step 2 is this one condition: see `ERROR_FIELD_IS_CODE`.
    let error = if ERROR_FIELD_IS_CODE {
        error_code(status).to_string()
    } else {
        message.clone()
    };
    let extra = extra
        .iter()
        .filter(|(k, _)| !matches!(*k, "error" | "message" | "status" | "reason"))
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    HttpResponse::build(status).json(RefusalBody {
        error,
        message,
        status: status.as_u16(),
        reason,
        extra,
    })
}

/// API error types
#[derive(Debug)]
pub enum ApiError {
    NotFound(String),
    BadRequest(String),
    Unauthorized(String),
    Forbidden(String),
    Conflict(String),
    UnprocessableEntity(String),
    InternalError(String),
    InternalServerError(String),
    RateLimited(String),
    ValidationError(String),
    ServiceUnavailable(String),
    /// A licence was refused, and WHICH refusal it was is the point.
    LicenseRefused(LicenseRefusal, String),
    /// A coded refusal whose status the route fixed before the code existed —
    /// rotating a licence that is not active always answered 409 — or that
    /// says when it lifts (`resets_at`, on `quota_exhausted`). The status is
    /// carried, never derived, so adding the code moved no status.
    ///
    /// **The code is a string, not a [`LicenseRefusal`].** It was that enum,
    /// which made this variant unusable for any refusal that is not about a
    /// licence: refusing to delete a plan that licences still point at is a
    /// different question, and forcing its code into a licence vocabulary
    /// would publish it as one. A licence caller passes `refusal.code()`; the
    /// other vocabularies pass their own constant. Every code reaching here is
    /// checked against `docs/reference/REFUSAL-CODES.md` by
    /// `tests/refusal_codes_are_published.rs`.
    Refused {
        reason: &'static str,
        status: StatusCode,
        message: String,
        resets_at: Option<chrono::DateTime<chrono::Utc>>,
    },
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApiError::NotFound(msg) => write!(f, "Not Found: {}", msg),
            ApiError::BadRequest(msg) => write!(f, "Bad Request: {}", msg),
            ApiError::Unauthorized(msg) => write!(f, "Unauthorized: {}", msg),
            ApiError::Forbidden(msg) => write!(f, "Forbidden: {}", msg),
            ApiError::Conflict(msg) => write!(f, "Conflict: {}", msg),
            ApiError::UnprocessableEntity(msg) => write!(f, "Unprocessable Entity: {}", msg),
            ApiError::InternalError(msg) => write!(f, "Internal Error: {}", msg),
            ApiError::InternalServerError(msg) => write!(f, "Internal Server Error: {}", msg),
            ApiError::RateLimited(msg) => write!(f, "Rate Limited: {}", msg),
            ApiError::ValidationError(msg) => write!(f, "Validation Error: {}", msg),
            ApiError::ServiceUnavailable(msg) => write!(f, "Service Unavailable: {}", msg),
            // No prefix: this message is written to be read by the person
            // holding the key, and "Bad Request: " in front of it helps nobody.
            ApiError::LicenseRefused(_, msg) => write!(f, "{}", msg),
            ApiError::Refused { message, .. } => write!(f, "{}", message),
        }
    }
}

impl ResponseError for ApiError {
    fn status_code(&self) -> StatusCode {
        match self {
            ApiError::NotFound(_) => StatusCode::NOT_FOUND,
            ApiError::BadRequest(_) => StatusCode::BAD_REQUEST,
            ApiError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            ApiError::Forbidden(_) => StatusCode::FORBIDDEN,
            ApiError::Conflict(_) => StatusCode::CONFLICT,
            ApiError::UnprocessableEntity(_) => StatusCode::UNPROCESSABLE_ENTITY,
            ApiError::InternalError(_) => StatusCode::INTERNAL_SERVER_ERROR,
            ApiError::InternalServerError(_) => StatusCode::INTERNAL_SERVER_ERROR,
            ApiError::RateLimited(_) => StatusCode::TOO_MANY_REQUESTS,
            ApiError::ValidationError(_) => StatusCode::BAD_REQUEST,
            ApiError::ServiceUnavailable(_) => StatusCode::SERVICE_UNAVAILABLE,
            ApiError::LicenseRefused(reason, _) => reason.status(),
            ApiError::Refused { status, .. } => *status,
        }
    }

    fn error_response(&self) -> HttpResponse {
        let status = self.status_code();
        let error_type = match self {
            ApiError::NotFound(_) => "not_found",
            ApiError::BadRequest(_) => "bad_request",
            ApiError::Unauthorized(_) => "unauthorized",
            ApiError::Forbidden(_) => "forbidden",
            ApiError::Conflict(_) => "conflict",
            ApiError::UnprocessableEntity(_) => "unprocessable_entity",
            ApiError::InternalError(_) => "internal_error",
            ApiError::InternalServerError(_) => "internal_server_error",
            ApiError::RateLimited(_) => "rate_limited",
            ApiError::ValidationError(_) => "validation_error",
            ApiError::ServiceUnavailable(_) => "service_unavailable",
            // The kind stays what it was, so anything switching on `error`
            // keeps working; `reason` below is what carries the detail.
            ApiError::LicenseRefused(r, _) => kind_of(r.status()),
            ApiError::Refused { status, .. } => kind_of(*status),
        };

        let response = ErrorResponse {
            error: error_type.to_string(),
            message: self.to_string(),
            status: status.as_u16(),
            reason: match self {
                ApiError::LicenseRefused(r, _) => Some(r.code().to_string()),
                ApiError::Refused { reason, .. } => Some(reason.to_string()),
                _ => None,
            },
            resets_at: match self {
                ApiError::Refused {
                    resets_at: Some(t), ..
                } => Some(t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)),
                _ => None,
            },
        };

        HttpResponse::build(status).json(response)
    }
}

impl From<sawabona_core::Error> for ApiError {
    /// Translate a core error to the status it actually means.
    ///
    /// Every variant used to collapse to 500. That was survivable only because
    /// the invariants lived in the handlers, which raised their own ApiError —
    /// the moment a rule moves down into a service, a caller mistake starts
    /// coming back as "the server is broken", and the client's retry makes it
    /// worse. Moving rules down is precisely what this mapping unblocks.
    ///
    /// Anything genuinely internal — I/O, serialization, Redis, the database —
    /// stays a 500, because it is one.
    fn from(err: sawabona_core::Error) -> Self {
        use sawabona_core::Error as CoreError;
        match err {
            // The caller asked for something that is not there.
            CoreError::LicenseNotFound(m)
            | CoreError::ProductNotFound(m)
            | CoreError::PlanNotFound(m)
            | CoreError::TenantNotFound(m)
            | CoreError::DeviceNotFound(m)
            | CoreError::ChallengeNotFound(m)
            | CoreError::SubscriptionNotFound(m)
            | CoreError::NotFound(m) => ApiError::NotFound(m),

            // Well-formed request, but the world disagrees with it.
            CoreError::Conflict(m) => ApiError::Conflict(m),
            CoreError::Unprocessable(m) => ApiError::UnprocessableEntity(m),

            // The request itself is wrong.
            CoreError::ValidationError(m)
            | CoreError::LicenseInvalid(m)
            | CoreError::InvalidChallengeConfig(m)
            | CoreError::ChallengeError(m) => ApiError::BadRequest(m),

            CoreError::AuthenticationError(m) | CoreError::ApiKeyError(m) => {
                ApiError::Unauthorized(m)
            }
            CoreError::AuthorizationError(m) => ApiError::Forbidden(m),

            // A limit the caller reached, not a fault.
            CoreError::QuotaExceeded(m) => ApiError::RateLimited(m),
            CoreError::FeatureNotAvailable(m) | CoreError::FeatureNotEnabled(m) => {
                ApiError::Forbidden(m)
            }

            // A provider is configured wrong or is refusing us: ours to fix,
            // and a client retry cannot help.
            // An account switched off is a state of the world, not our fault.
            CoreError::ProviderDisabled(m) => ApiError::Conflict(m),
            CoreError::ProviderNotConfigured(m) | CoreError::ConfigError(m) => {
                ApiError::InternalServerError(m)
            }
            CoreError::WebhookVerificationFailed(m) => ApiError::BadRequest(m),
            CoreError::PaymentProviderError(m) => ApiError::ServiceUnavailable(m),

            // Genuinely internal.
            other => ApiError::InternalServerError(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::error::ResponseError;

    #[test]
    fn test_status_code_not_found() {
        let err = ApiError::NotFound("item".into());
        assert_eq!(err.status_code(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn test_status_code_bad_request() {
        let err = ApiError::BadRequest("bad".into());
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_status_code_unauthorized() {
        let err = ApiError::Unauthorized("no auth".into());
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn test_status_code_forbidden() {
        let err = ApiError::Forbidden("denied".into());
        assert_eq!(err.status_code(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn test_status_code_conflict() {
        let err = ApiError::Conflict("dup".into());
        assert_eq!(err.status_code(), StatusCode::CONFLICT);
    }

    #[test]
    fn test_status_code_internal_error() {
        let err = ApiError::InternalError("oops".into());
        assert_eq!(err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn test_status_code_rate_limited() {
        let err = ApiError::RateLimited("slow down".into());
        assert_eq!(err.status_code(), StatusCode::TOO_MANY_REQUESTS);
    }

    /// A coded refusal keeps the status and the `error` kind its route always
    /// answered; only `reason` (and `resets_at`, where certain) are new.
    #[actix_web::test]
    async fn a_coded_refusal_keeps_its_status_and_kind() {
        let at = chrono::DateTime::parse_from_rfc3339("2026-11-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let quota = ApiError::Refused {
            reason: LicenseRefusal::QuotaExhausted.code(),
            status: StatusCode::TOO_MANY_REQUESTS,
            message: "used up".into(),
            resets_at: Some(at),
        };
        let resp = quota.error_response();
        assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(resp.headers().get("Retry-After").is_none());
        let body = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"], "rate_limited");
        assert_eq!(v["reason"], "quota_exhausted");
        assert_eq!(v["resets_at"], "2026-11-01T00:00:00Z");

        let rotate = ApiError::Refused {
            reason: LicenseRefusal::Expired.code(),
            status: StatusCode::CONFLICT,
            message: "expired".into(),
            resets_at: None,
        };
        let resp = rotate.error_response();
        assert_eq!(resp.status(), StatusCode::CONFLICT);
        let body = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["error"], "conflict");
        assert_eq!(v["reason"], "license_expired");
        assert!(v.get("resets_at").is_none());

        let product = ApiError::LicenseRefused(LicenseRefusal::ProductDeactivated, "off".into());
        assert_eq!(product.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_status_code_validation_error() {
        let err = ApiError::ValidationError("invalid".into());
        assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn test_display_contains_message() {
        let err = ApiError::NotFound("user 42".into());
        assert!(err.to_string().contains("user 42"));

        let err = ApiError::BadRequest("missing field".into());
        assert!(err.to_string().contains("missing field"));

        let err = ApiError::InternalServerError("db down".into());
        assert!(err.to_string().contains("db down"));
    }

    /// Every core variant a caller can provoke must come back as ITS status,
    /// not as 500. A rule that lives in a service is worth nothing if the edge
    /// reports "the server is broken" when the caller is the one at fault —
    /// and the client then retries, which cannot help and often hurts.
    #[test]
    fn core_errors_map_to_the_status_they_mean() {
        use sawabona_core::Error as CoreError;
        let cases: Vec<(CoreError, StatusCode)> = vec![
            (
                CoreError::ProductNotFound("p".into()),
                StatusCode::NOT_FOUND,
            ),
            (CoreError::PlanNotFound("p".into()), StatusCode::NOT_FOUND),
            (
                CoreError::LicenseNotFound("l".into()),
                StatusCode::NOT_FOUND,
            ),
            (CoreError::NotFound("x".into()), StatusCode::NOT_FOUND),
            (
                CoreError::Conflict("slug taken".into()),
                StatusCode::CONFLICT,
            ),
            (
                CoreError::ValidationError("bad".into()),
                StatusCode::BAD_REQUEST,
            ),
            (
                CoreError::LicenseInvalid("bad".into()),
                StatusCode::BAD_REQUEST,
            ),
            (
                CoreError::AuthenticationError("no".into()),
                StatusCode::UNAUTHORIZED,
            ),
            (
                CoreError::AuthorizationError("no".into()),
                StatusCode::FORBIDDEN,
            ),
            (
                CoreError::FeatureNotEnabled("f".into()),
                StatusCode::FORBIDDEN,
            ),
        ];
        for (core, expected) in cases {
            let rendered = core.to_string();
            let api: ApiError = core.into();
            assert_eq!(api.status_code(), expected, "for {rendered}");
        }
    }

    /// The other half of the same contract: what IS internal must stay 500.
    /// A mapping that turns a database outage into a 400 tells the caller to
    /// fix a request that was fine.
    #[test]
    fn genuinely_internal_errors_stay_internal() {
        use sawabona_core::Error as CoreError;
        for core in [
            CoreError::InternalError("boom".into()),
            CoreError::ConfigError("missing key".into()),
            CoreError::Unknown("?".into()),
        ] {
            let api: ApiError = core.into();
            assert_eq!(api.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        }
    }

    #[test]
    fn test_from_core_error() {
        let core_err = sawabona_core::Error::InternalError("core failure".to_string());
        let api_err: ApiError = core_err.into();
        assert_eq!(api_err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
        assert!(api_err.to_string().contains("core failure"));
    }

    async fn refusal_body(resp: HttpResponse) -> serde_json::Value {
        let body = actix_web::body::to_bytes(resp.into_body()).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    /// One envelope: `error` is the generic code, as `ApiError` answers it,
    /// and the sentence is in `message`.
    #[actix_web::test]
    async fn a_refusal_carries_the_code_the_sentence_and_the_status() {
        let resp = refusal(
            StatusCode::NOT_FOUND,
            Some("no_subscription"),
            "No subscription found for this tenant",
        );
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let v = refusal_body(resp).await;
        assert_eq!(v["error"], "not_found");
        assert_eq!(v["message"], "No subscription found for this tenant");
        assert_eq!(v["status"], 404);
        assert_eq!(v["reason"], "no_subscription");
        assert_eq!(v.as_object().unwrap().len(), 4, "{v}");

        let v = refusal_body(refusal(
            StatusCode::FORBIDDEN,
            None,
            "Admin-tier API key required",
        ))
        .await;
        assert!(v.get("reason").is_none(), "no reason, no field: {v}");
        assert_eq!(v["status"], 403);

        let v = refusal_body(refusal_with(
            StatusCode::SERVICE_UNAVAILABLE,
            Some("event_in_flight"),
            "This event is being processed; please retry",
            &[
                ("event_id", serde_json::json!("evt_1")),
                ("status", serde_json::json!("ignored")),
            ],
        ))
        .await;
        assert_eq!(v["event_id"], "evt_1");
        assert_eq!(
            v["status"], 503,
            "an extra never replaces the envelope: {v}"
        );
    }

    /// The step-2 vocabulary is `ApiError`'s, so flipping the switch makes the
    /// two envelopes one.
    #[test]
    fn the_generic_codes_are_the_ones_api_error_answers() {
        for (err, status) in [
            (ApiError::BadRequest(String::new()), StatusCode::BAD_REQUEST),
            (ApiError::NotFound(String::new()), StatusCode::NOT_FOUND),
            (
                ApiError::Unauthorized(String::new()),
                StatusCode::UNAUTHORIZED,
            ),
            (ApiError::Forbidden(String::new()), StatusCode::FORBIDDEN),
            (ApiError::Conflict(String::new()), StatusCode::CONFLICT),
            (
                ApiError::ServiceUnavailable(String::new()),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                ApiError::RateLimited(String::new()),
                StatusCode::TOO_MANY_REQUESTS,
            ),
            (
                ApiError::InternalError(String::new()),
                StatusCode::INTERNAL_SERVER_ERROR,
            ),
        ] {
            assert_eq!(err.status_code(), status);
            let kind = format!("{err:?}");
            let code = error_code(status);
            // `ApiError`'s own match spells the same kind for the same status.
            let expected = match err {
                ApiError::BadRequest(_) => "bad_request",
                ApiError::NotFound(_) => "not_found",
                ApiError::Unauthorized(_) => "unauthorized",
                ApiError::Forbidden(_) => "forbidden",
                ApiError::Conflict(_) => "conflict",
                ApiError::ServiceUnavailable(_) => "service_unavailable",
                ApiError::RateLimited(_) => "rate_limited",
                _ => "internal_error",
            };
            assert_eq!(code, expected, "{kind}");
        }
        assert_eq!(error_code(StatusCode::PAYMENT_REQUIRED), "payment_required");
        assert_eq!(error_code(StatusCode::NOT_IMPLEMENTED), "not_implemented");
        assert_eq!(error_code(StatusCode::BAD_GATEWAY), "bad_gateway");
    }

    /// Where the matching close of the bracket opened at `open` ends.
    /// String literals (plain and raw) are skipped, so a `{` in a sentence or a
    /// format string does not count.
    fn bracketed_end(src: &str, open: usize) -> usize {
        let bytes = src.as_bytes();
        let mut depth = 0usize;
        let mut i = open;
        while i < bytes.len() {
            let c = bytes[i];
            let raw = c == b'r'
                && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
                && {
                    let mut j = i + 1;
                    while j < bytes.len() && bytes[j] == b'#' {
                        j += 1;
                    }
                    j < bytes.len() && bytes[j] == b'"'
                };
            if raw {
                let mut j = i + 1;
                while bytes[j] == b'#' {
                    j += 1;
                }
                let terminator = format!("\"{}", "#".repeat(j - i - 1));
                i = match src[j + 1..].find(&terminator) {
                    Some(at) => j + 1 + at + terminator.len(),
                    None => return src.len(),
                };
                continue;
            }
            match c {
                b'"' => {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'"' {
                        i += if bytes[i] == b'\\' { 2 } else { 1 };
                    }
                }
                b'{' | b'(' | b'[' => depth += 1,
                b'}' | b')' | b']' => {
                    depth -= 1;
                    if depth == 0 {
                        return i + 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        src.len()
    }

    /// Every `json!({ … })` in `src` with an `"error"` key, as (line, body
    /// count). The second number is how many `json!({` bodies were read at all,
    /// so a scanner that stopped matching cannot pass by finding nothing.
    fn hand_written_error_bodies(src: &str) -> (Vec<usize>, usize) {
        let mut found = Vec::new();
        let mut bodies = 0;
        let mut from = 0;
        while let Some(at) = src[from..].find("json!(") {
            let after = from + at + "json!(".len();
            from = after;
            let rest = src[after..].trim_start();
            if !rest.starts_with('{') {
                continue;
            }
            bodies += 1;
            let open = after + (src[after..].len() - rest.len());
            let body = &src[open..bracketed_end(src, open)];
            let keyed = body.match_indices("\"error\"").any(|(at, _)| {
                (at == 0 || body.as_bytes()[at - 1] != b'\\')
                    && body[at + "\"error\"".len()..].trim_start().starts_with(':')
            });
            if keyed {
                found.push(src[..open].matches('\n').count() + 1);
            }
        }
        (found, bodies)
    }

    #[test]
    fn the_scanner_sees_a_hand_written_refusal() {
        let src = "fn a() {\n    HttpResponse::BadRequest().json(json!({\n        \
                   \"reason\": \"x\",\n        \"error\" : format!(\"{y} }}\")\n    }))\n}\n\
                   fn b() { HttpResponse::Ok().json(json!({\"ok\": \"{\\\"error\\\": 1}\"})) }\n\
                   fn c() { refusal(StatusCode::BAD_REQUEST, None, \"error\") }\n";
        let (found, bodies) = hand_written_error_bodies(src);
        assert_eq!(found, vec![2]);
        assert_eq!(bodies, 2);
    }

    /// **Every refusal written by hand goes through [`refusal`].**
    ///
    /// The engine answered errors in two shapes: `ApiError`'s envelope, and
    /// about a hundred bodies written inline as `{"error": <sentence>}` with no
    /// `message` and no `status`. They were all moved onto one constructor;
    /// this keeps a new one from being written beside it. A `json!` body with
    /// an `"error"` key anywhere in `src/` outside this file fails, success
    /// bodies included, since a 2xx carrying `error` is no better.
    #[test]
    fn no_refusal_is_written_by_hand() {
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        walk(&root, &mut files);

        let mut offenders = Vec::new();
        let mut bodies = 0;
        for path in &files {
            // The constructor's own file: this test's fixtures live here.
            if path.ends_with("src/error.rs") {
                continue;
            }
            let src = std::fs::read_to_string(path).unwrap();
            let (found, seen) = hand_written_error_bodies(&src);
            bodies += seen;
            for line in found {
                offenders.push(format!("{}:{line}", path.display()));
            }
        }
        assert!(
            files.len() > 20 && bodies > 100,
            "read {} files and {bodies} json! bodies; the scan has stopped \
             matching and proves nothing",
            files.len()
        );
        assert!(
            offenders.is_empty(),
            "a refusal is written by hand; use crate::error::refusal so it \
             carries `message` and `status`:\n  {}",
            offenders.join("\n  ")
        );
    }
}
