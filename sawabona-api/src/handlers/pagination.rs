//! Shared cursor-pagination helpers for handler listings.
//!
//! Listings order by `(created_at DESC, id DESC)` — newest first, with `id`
//! breaking timestamp ties so the order is total and the cursor is unambiguous.
//! The cursor encodes the boundary `(created_at, id)` of the last row returned;
//! the next page is fetched strictly *after* it, so concurrent inserts at the
//! head never shift rows the client has already paged through (the canonical
//! failure mode of offset pagination).

use crate::error::ApiError;
use base64::Engine;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Internal cursor payload: `(created_at, id)` of the last row of the current
/// page. Encoded as URL-safe base64 of its JSON form so callers treat it as
/// opaque.
#[derive(Debug, Serialize, Deserialize)]
pub struct ListCursorPayload {
    pub created_at: DateTime<Utc>,
    pub id: Uuid,
}

pub fn encode_cursor(cur: &ListCursorPayload) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let json = serde_json::to_vec(cur).expect("cursor serialization must succeed");
    URL_SAFE_NO_PAD.encode(json)
}

pub fn decode_cursor(raw: &str) -> Result<ListCursorPayload, ApiError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let bytes = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| ApiError::BadRequest("Malformed cursor".to_string()))?;
    serde_json::from_slice::<ListCursorPayload>(&bytes)
        .map_err(|_| ApiError::BadRequest("Malformed cursor".to_string()))
}

/// Clamp a caller-supplied page size into `[1, max]`, applying `default` when
/// absent. A hard `max` bounds the response so a listing can never return the
/// entire table in one call.
pub fn clamp_limit(limit: Option<i64>, default: i64, max: i64) -> i64 {
    limit.unwrap_or(default).clamp(1, max)
}
