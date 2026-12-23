//! Read-token admin handlers.
//!
//! Read tokens gate the catalog snapshot endpoint when
//! ``catalog.read_token_required = true``.  Only the SHA-256 hash of
//! each token is stored in the database; the plaintext is shown to
//! the operator exactly once at creation and is never recoverable
//! from the server (FU2 doctrine — same hash-only contract as
//! ``licenses.key_hash``).
//!
//! These endpoints live under ``/api/v1/admin/read-tokens`` and require
//! an unconfined operator key (``Authorization: ApiKey <admin_api_key>``).

use actix_web::{web, HttpRequest, HttpResponse};
use actix_web_validator::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use uuid::Uuid;
use validator::Validate;

use crate::error::ApiError;
use crate::middleware::auth::require_operator;
use crate::state::AppState;

/// Request body for ``POST /api/v1/admin/read-tokens``.
#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct CreateReadTokenRequest {
    /// Human-readable name (e.g. ``"gateway-prod"``,
    /// ``"customer-acme-sovereignty"``).  Surfaces in admin tooling
    /// and audit logs.
    #[validate(length(min = 1, max = 255))]
    pub name: String,
    /// Optional free-form description.
    #[validate(length(max = 1000))]
    pub description: Option<String>,
    /// Days until the token expires.  Default 365.  Hard cap at 3650
    /// (10 years) — anything longer should be a key-rotation policy
    /// problem, not a single token.
    #[validate(range(min = 1, max = 3650))]
    pub ttl_days: Option<i64>,
}

/// Response body — plaintext is delivered EXACTLY ONCE here, then
/// becomes unrecoverable from the server.
#[derive(Debug, Serialize, ToSchema)]
pub struct CreateReadTokenResponse {
    pub id: Uuid,
    pub name: String,
    /// The plaintext token to show to the operator / customer.
    /// Format: ``sawreadtok_<43-char-base64url>`` (255-bit entropy).
    /// Store it now — it cannot be recovered later.
    pub token_plaintext: String,
    pub expires_at: DateTime<Utc>,
}

/// Mint a new read token.
///
/// Generates 32 random bytes, encodes them as URL-safe base64 (no
/// padding) prefixed by ``sawreadtok_``, hashes with SHA-256, stores
/// only the hash, and returns the plaintext exactly once.
#[utoipa::path(
    post,
    path = "/api/v1/admin/read-tokens",
    request_body = CreateReadTokenRequest,
    responses(
        (status = 201, description = "Read token minted (plaintext returned ONCE)"),
        (status = 400, description = "Invalid request body"),
    )
)]
pub async fn create_read_token(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    req: Json<CreateReadTokenRequest>,
) -> Result<HttpResponse, ApiError> {
    require_operator(&http_req)?;
    let mut buf = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut buf);
    let token_plaintext = format!("sawreadtok_{}", B64URL.encode(buf));

    let mut h = Sha256::new();
    h.update(token_plaintext.as_bytes());
    let token_hash = hex::encode(h.finalize());

    let id = Uuid::new_v4();
    let now = Utc::now();
    let ttl_days = req.ttl_days.unwrap_or(365);
    let expires_at = now + Duration::days(ttl_days);

    sqlx::query(
        "INSERT INTO read_tokens (id, token_hash, name, description, expires_at, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(id)
    .bind(&token_hash)
    .bind(&req.name)
    .bind(&req.description)
    .bind(expires_at)
    .bind(now)
    .execute(state.db())
    .await
    .map_err(|e| ApiError::InternalError(format!("Failed to insert read token: {e}")))?;

    Ok(HttpResponse::Created().json(CreateReadTokenResponse {
        id,
        name: req.name.clone(),
        token_plaintext,
        expires_at,
    }))
}

/// Sanitised public projection of a read token (no plaintext, no hash).
#[derive(Debug, Serialize, ToSchema)]
pub struct ReadTokenInfo {
    pub id: Uuid,
    pub name: String,
    pub description: Option<String>,
    pub expires_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Default page size when the caller omits `?limit=`.
const LIST_READ_TOKENS_DEFAULT_LIMIT: i64 = 50;
/// Hard ceiling on `?limit=` — clamped, not rejected, so a listing can never
/// return the whole table at once.
const LIST_READ_TOKENS_MAX_LIMIT: i64 = 200;

#[derive(Debug, Deserialize)]
pub struct ListReadTokensQuery {
    /// Page size. Defaults to 50, clamped to [1, 200].
    #[serde(default)]
    pub limit: Option<i64>,
    /// Opaque cursor from the previous response's `next_cursor`.
    #[serde(default)]
    pub cursor: Option<String>,
}

/// Cursor-paginated page of read tokens.
#[derive(Debug, Serialize, ToSchema)]
pub struct ReadTokenListResponse {
    pub items: Vec<ReadTokenInfo>,
    pub limit: i64,
    pub next_cursor: Option<String>,
}

/// List read tokens (active + revoked), newest first with cursor pagination —
/// `(created_at DESC, id DESC)` so concurrent inserts never shift rows already
/// paged through.
#[utoipa::path(
    get,
    path = "/api/v1/admin/read-tokens",
    params(
        ("limit" = Option<i64>, Query, description = "Page size (default 50, max 200)"),
        ("cursor" = Option<String>, Query, description = "Opaque cursor from the previous response's next_cursor"),
    ),
    responses((status = 200, description = "List of read tokens", body = ReadTokenListResponse))
)]
pub async fn list_read_tokens(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<ListReadTokensQuery>,
) -> Result<HttpResponse, ApiError> {
    use crate::handlers::pagination::{decode_cursor, encode_cursor, ListCursorPayload};
    require_operator(&http_req)?;

    let limit = query
        .limit
        .unwrap_or(LIST_READ_TOKENS_DEFAULT_LIMIT)
        .clamp(1, LIST_READ_TOKENS_MAX_LIMIT);
    let cursor = match query.cursor.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => {
            let c = decode_cursor(raw)?;
            Some((c.created_at, c.id))
        }
        None => None,
    };

    #[allow(clippy::type_complexity)]
    let rows: Vec<(
        Uuid,
        String,
        Option<String>,
        DateTime<Utc>,
        DateTime<Utc>,
        Option<DateTime<Utc>>,
    )> = if let Some((ca, id)) = cursor {
        sqlx::query_as(
            "SELECT id, name, description, expires_at, created_at, revoked_at
             FROM read_tokens WHERE (created_at, id) < ($1, $2)
             ORDER BY created_at DESC, id DESC LIMIT $3",
        )
        .bind(ca)
        .bind(id)
        .bind(limit)
        .fetch_all(state.db())
        .await
    } else {
        sqlx::query_as(
            "SELECT id, name, description, expires_at, created_at, revoked_at
             FROM read_tokens ORDER BY created_at DESC, id DESC LIMIT $1",
        )
        .bind(limit)
        .fetch_all(state.db())
        .await
    }
    .map_err(|e| ApiError::InternalError(format!("DB error listing read tokens: {e}")))?;

    let next_cursor = if (rows.len() as i64) == limit {
        rows.last().map(|(id, _, _, _, created_at, _)| {
            encode_cursor(&ListCursorPayload {
                created_at: *created_at,
                id: *id,
            })
        })
    } else {
        None
    };

    let items: Vec<ReadTokenInfo> = rows
        .into_iter()
        .map(
            |(id, name, description, expires_at, created_at, revoked_at)| ReadTokenInfo {
                id,
                name,
                description,
                expires_at,
                created_at,
                revoked_at,
            },
        )
        .collect();

    Ok(HttpResponse::Ok().json(ReadTokenListResponse {
        items,
        limit,
        next_cursor,
    }))
}

/// Revoke a read token by id.  Idempotent — already-revoked tokens
/// stay revoked (the original ``revoked_at`` is preserved).
#[utoipa::path(
    delete,
    path = "/api/v1/admin/read-tokens/{id}",
    responses(
        (status = 204, description = "Token revoked (or already was)"),
        (status = 404, description = "Token not found"),
    )
)]
pub async fn revoke_read_token(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    require_operator(&http_req)?;
    let id = path.into_inner();
    let result = sqlx::query(
        "UPDATE read_tokens SET revoked_at = COALESCE(revoked_at, NOW()) WHERE id = $1",
    )
    .bind(id)
    .execute(state.db())
    .await
    .map_err(|e| ApiError::InternalError(format!("DB error revoking read token: {e}")))?;

    if result.rows_affected() == 0 {
        return Err(ApiError::NotFound(format!("Read token {id} not found")));
    }
    Ok(HttpResponse::NoContent().finish())
}
