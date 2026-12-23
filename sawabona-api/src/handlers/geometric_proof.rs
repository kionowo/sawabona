//! Geometric proof handlers

use actix_web::{web, HttpRequest, HttpResponse};
use actix_web_validator::Json;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use utoipa::ToSchema;
use validator::Validate;

use base64::Engine;

use crate::error::ApiError;
use crate::handlers::licenses;
use crate::state::AppState;

/// Challenge request — unauthenticated bootstrap endpoint
#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct ChallengeRequest {
    #[validate(length(min = 1, max = 255))]
    pub license_key: String,
    #[validate(length(min = 1, max = 100))]
    pub product_slug: String,
    #[validate(length(min = 1, max = 255))]
    pub device_hash: String,
}

/// Geometric operation matching sawabona-client GeometricOp
#[derive(Debug, Clone, Serialize, Deserialize, ToSchema)]
pub struct GeometricOp {
    pub op_type: String,
    pub params: BTreeMap<String, serde_json::Value>,
}

/// Challenge response matching sawabona-client types.rs
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ChallengeResponse {
    pub challenge_id: String,
    pub seed: u64,
    pub ops: Vec<GeometricOp>,
    pub expires_at: String,
    /// When true, the client MUST also compute and submit a GPV proof
    /// alongside the HMAC proof.
    pub require_gpv: bool,
    /// Proof protocol version the client must use to compute its proof. There
    /// is a single canonical protocol, so this is always `1`.
    #[schema(example = 1)]
    pub proof_version: u8,
}

/// Convert a flat engine operation (e.g. `{"type":"rotate","angle":90}`) into
/// the `GeometricOp` shape the client expects (`{op_type, params}`).
fn engine_op_to_geometric_op(value: &serde_json::Value) -> GeometricOp {
    let obj = value.as_object();
    let op_type = obj
        .and_then(|m| m.get("type"))
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();

    let params: BTreeMap<String, serde_json::Value> = obj
        .map(|m| {
            m.iter()
                .filter(|(k, _)| k.as_str() != "type")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        })
        .unwrap_or_default();

    GeometricOp { op_type, params }
}

/// Default proof protocol version for callers that omit the `proof_version`
/// field. There is a single canonical protocol, so this is `1`.
fn default_proof_version() -> u8 {
    1
}

/// Proof request
#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct ProofRequest {
    #[validate(length(min = 1, max = 255))]
    pub challenge_id: String,
    #[validate(length(min = 1, max = 10000))]
    pub proof_data: String,
    /// Base64-encoded GPV proof. Required when the challenge has `require_gpv: true`.
    pub gpv_proof: Option<String>,
    /// Proof protocol version the client used to compute its proof, echoed
    /// from the challenge response. Defaults to `1`. The server stays
    /// authoritative and uses the stored `Challenge.proof_version`; this field
    /// is advisory only and a mismatch is treated as a diagnostic, never trusted
    /// over the stored version.
    #[serde(default = "default_proof_version")]
    #[schema(example = 1)]
    pub proof_version: u8,
}

/// Proof response
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ProofResponse {
    pub valid: bool,
    pub message: String,
}

/// Generate a geometric proof challenge
#[utoipa::path(
    post,
    path = "/api/v1/geometric-proof/challenge",
    request_body = ChallengeRequest,
    responses(
        (status = 200, description = "Challenge generated", body = ChallengeResponse),
        (status = 400, description = "Licence not usable: `reason` is license_expired, license_revoked, license_suspended or license_pending_activation. Or the product_slug does not match the licence's product (no `reason`)"),
        (status = 404, description = "No licence carries this key: `reason` is license_not_found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn generate_challenge(
    state: web::Data<AppState>,
    req: Json<ChallengeRequest>,
    http_req: HttpRequest,
) -> Result<HttpResponse, ApiError> {
    // Look up the license by key
    let found =
        sawabona_core::db::LicenseRepository::get_by_plaintext_key(state.db(), &req.license_key)
            .await
            .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    let Some(license) = found else {
        // A key sweep lands HERE, not on /validate: this endpoint resolves the
        // key first, so an unknown one is rejected before validation is ever
        // reached. Auditing only the validate path would have left the attack
        // surface that actually gets hammered completely silent.
        use sawabona_core::db::repositories::license_repository as audit;
        let fingerprint = audit::key_fingerprint(&req.license_key);
        let ip = crate::middleware::client_ip::client_ip_of(
            &http_req,
            &state.config.security.trusted_proxies,
        )
        .to_string();
        audit::record_audit(
            state.db(),
            audit::AuditEntry {
                event: audit::audit_event::UNKNOWN_KEY,
                tenant_id: "unknown",
                succeeded: false,
                ip_address: Some(&ip),
                user_agent: http_req
                    .headers()
                    .get("User-Agent")
                    .and_then(|v| v.to_str().ok()),
                error_message: Some("License not found"),
                // The product this key CLAIMS to be for, kept as a claim: the
                // segment is caller-supplied and unverified, which is why it
                // does not attribute the row to a vendor. Useful for triage,
                // never for scoping.
                details: Some(serde_json::json!({
                    "claimed_segments": req.license_key.split('_').take(3).collect::<Vec<_>>(),
                })),
                key_fingerprint: Some(&fingerprint),
                ..Default::default()
            },
        )
        .await;
        return Err(licenses::unknown_key_refusal());
    };

    // The licence must be usable, and the refusal says WHICH kind of unusable:
    // the same code and sentence `/validate` answers. This step resolves the
    // key before any proof is exchanged, so for an SDK an expired, revoked,
    // suspended or rotated licence is refused HERE and never reaches
    // `/validate`; "License is not active (status: Revoked)" with no `reason`
    // was the one refusal on the whole path a client could not branch on. An
    // active row whose period has ended is expired to the holder, and is now
    // refused at this step as well instead of one request later.
    if !license.is_active() {
        return Err(licenses::refusal_for(&license));
    }

    // Generate challenge via the engine
    let mut challenge = state.challenge_engine().generate_challenge().map_err(|e| {
        ApiError::InternalServerError(format!("Challenge generation failed: {}", e))
    })?;

    // Resolve the product from the *license's* `product_id` — the authoritative
    // binding — never from the caller-supplied slug. A client must not be able
    // to disable mandatory GPV by passing a different (or nonexistent) slug.
    let product = sawabona_core::db::ProductRepository::get_by_id(state.db(), license.product_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(|| {
            ApiError::InternalServerError(format!(
                "Orphaned license {} references missing product {}",
                license.id, license.product_id
            ))
        })?;

    // The caller-supplied `product_slug` is advisory only: it must match the
    // license's actual product. A mismatched or unknown slug is rejected rather
    // than silently defaulting GPV enforcement to `false`.
    if req.product_slug != product.slug {
        return Err(ApiError::BadRequest(format!(
            "product_slug '{}' does not match the license's product '{}'",
            req.product_slug, product.slug
        )));
    }

    // GPV enforcement is taken from the authoritative product record, gated by
    // the global GPV kill-switch — never from the request.
    let require_gpv = state.config().gpv.enabled && product.require_gpv;

    // Bind request context to the challenge for later verification. The bound
    // product slug comes from the authoritative product record, not the request.
    challenge.bound_license_key = Some(req.license_key.clone());
    challenge.bound_product_slug = Some(product.slug.clone());
    challenge.bound_device_hash = Some(req.device_hash.clone());
    challenge.require_gpv = require_gpv;

    // Transform engine ops into the GeometricOp shape the client expects
    let ops: Vec<GeometricOp> = challenge
        .operations
        .iter()
        .map(engine_op_to_geometric_op)
        .collect();

    // Replace stored operations with the client-facing serialization so
    // that server-side proof verification hashes the exact same bytes that
    // clients sign.  This is the single canonical serialization contract.
    challenge.operations = ops
        .iter()
        .map(|op| serde_json::to_value(op).unwrap())
        .collect();

    // Build the response before storing
    let response = ChallengeResponse {
        challenge_id: challenge.id.clone(),
        seed: challenge.seed,
        ops,
        expires_at: chrono::DateTime::from_timestamp(challenge.expires_at as i64, 0)
            .unwrap_or_else(chrono::Utc::now)
            .to_rfc3339(),
        require_gpv: challenge.require_gpv,
        proof_version: challenge.proof_version,
    };

    // Persist the challenge in storage for later verification
    state
        .challenge_storage()
        .store(challenge)
        .await
        .map_err(|e| ApiError::InternalServerError(format!("Failed to store challenge: {}", e)))?;

    Ok(HttpResponse::Ok().json(response))
}

/// Verify a geometric proof
#[utoipa::path(
    post,
    path = "/api/v1/geometric-proof/prove",
    request_body = ProofRequest,
    responses(
        (status = 200, description = "Proof verification result", body = ProofResponse),
        (status = 400, description = "Bad request"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn verify_proof(
    state: web::Data<AppState>,
    req: Json<ProofRequest>,
) -> Result<HttpResponse, ApiError> {
    // Single-use policy: ATOMICALLY retrieve-and-remove the challenge on the
    // FIRST verification attempt, regardless of outcome. `take` consumes the
    // challenge in one operation (write-locked HashMap::remove / Redis GETDEL),
    // so two concurrent `prove` requests can't both observe the same live
    // challenge before either removal lands — a non-atomic get-then-remove let a
    // valid proof be accepted more than once within the TTL. The client must
    // request a fresh challenge for every attempt. Mirrors `licenses::validate_license`.
    let challenge = state
        .challenge_storage()
        .take(&req.challenge_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(|| ApiError::BadRequest("Challenge not found or expired".to_string()))?;

    // The client echoes the version it was issued, but the server stays
    // authoritative: we branch only on the stored challenge's version. If the
    // echoed request value diverges from what we issued, log it as a
    // diagnostic (possible client bug / tampering attempt) and carry on with
    // the stored version — never the client-supplied one.
    if req.proof_version != challenge.proof_version {
        tracing::warn!(
            challenge_id = %challenge.id,
            issued_version = challenge.proof_version,
            submitted_version = req.proof_version,
            "proof_version mismatch: client echoed a different version than \
             was issued; using the stored challenge version (server-authoritative)"
        );
    }

    // Version-gate before any cryptographic work. There is a single canonical
    // protocol (version 1). Any other stored version is rejected with a clear
    // upgrade message rather than verified under guessed semantics.
    if challenge.proof_version != 1 {
        return Err(ApiError::BadRequest(format!(
            "Unsupported proof protocol version: {}. Please upgrade your client.",
            challenge.proof_version
        )));
    }

    // Decode the submitted proof from base64
    let proof_bytes = base64::engine::general_purpose::STANDARD
        .decode(&req.proof_data)
        .map_err(|_| ApiError::BadRequest("Invalid proof encoding".to_string()))?;

    // Recompute the expected proof using the challenge's bound context
    let license_key = challenge
        .bound_license_key
        .as_deref()
        .ok_or_else(|| ApiError::BadRequest("Challenge has no bound license key".to_string()))?;
    let device_hash = challenge
        .bound_device_hash
        .as_deref()
        .ok_or_else(|| ApiError::BadRequest("Challenge has no bound device hash".to_string()))?;

    let code_hash = sawabona_core::crypto::sha256_hex(b"geometric_proof_core");
    let info = format!("{}:{}:{}", device_hash, code_hash, challenge.id);
    // Derive the bootstrap secret, then fold the secret-selected figure's
    // canonical descriptor into the *final* proof key so every proof (HMAC and
    // GPV) is bound to the chosen primitive.
    let bootstrap_secret =
        sawabona_core::crypto::derive_key(license_key.as_bytes(), info.as_bytes(), 32)
            .map_err(|e| ApiError::InternalServerError(format!("Key derivation failed: {}", e)))?;

    // The family is derived from the bootstrap secret, never carried in the
    // challenge and never sent to the client.
    let target_set = sawabona_core::proof::derive_target_set(&bootstrap_secret, &challenge.id);
    let collection = sawabona_core::targets::resolve_collection(target_set).ok_or_else(|| {
        ApiError::InternalServerError(format!("Unknown target set: {target_set}"))
    })?;
    let figure_index = sawabona_core::proof::derive_figure_index(
        &bootstrap_secret,
        &challenge.id,
        collection.count(),
    );
    let descriptor = sawabona_core::proof::figure_descriptor(collection.as_ref(), figure_index)
        .ok_or_else(|| {
            ApiError::InternalServerError(format!(
                "Figure index {} out of bounds for target set {}",
                figure_index, target_set
            ))
        })?;
    let proof_key =
        sawabona_core::proof::derive_proof_key(&bootstrap_secret, &challenge.id, &descriptor);

    // Rebuild proof data the same way the client does
    let mut proof_data_bytes = Vec::new();
    proof_data_bytes.extend_from_slice(&challenge.seed.to_le_bytes());
    proof_data_bytes.extend_from_slice(challenge.id.as_bytes());
    for op in &challenge.operations {
        let op_json = serde_json::to_string(op).map_err(|e| {
            ApiError::InternalServerError(format!("Op serialization failed: {}", e))
        })?;
        let op_sig = sawabona_core::crypto::hmac_sha256(&proof_key, op_json.as_bytes());
        proof_data_bytes.extend_from_slice(&op_sig);
    }
    let expected_proof = sawabona_core::crypto::hmac_sha256(&proof_key, &proof_data_bytes);

    // Constant-time comparison for HMAC proof
    let hmac_valid = sawabona_core::crypto::constant_time_compare(&expected_proof, &proof_bytes);

    // ── GPV verification (second factor) ─────────────────────────────
    let gpv_valid = if challenge.require_gpv {
        let gpv_proof_b64 = req.gpv_proof.as_deref().ok_or_else(|| {
            ApiError::BadRequest(
                "GPV proof required but not provided (gpv_proof field missing)".to_string(),
            )
        })?;

        let gpv_proof_bytes = base64::engine::general_purpose::STANDARD
            .decode(gpv_proof_b64)
            .map_err(|_| ApiError::BadRequest("Invalid gpv_proof encoding".to_string()))?;

        // Delegate to the single authoritative GPV verification path shared with
        // `/licenses/validate`: select the figure via derive_figure_index, fold
        // its descriptor into the proof key, rebuild the seeded single-figure
        // tile, and verify the canonical quantized GPV. Sharing the path keeps
        // both endpoints rebuilding byte-identical tiles.
        super::gpv::verify_gpv_proof(&challenge, &bootstrap_secret, &gpv_proof_bytes)?
    } else {
        true // GPV not required — pass by default
    };

    // The challenge was already consumed on retrieval (single-use, first-attempt
    // policy), so no removal happens here regardless of the outcome.
    let valid = hmac_valid && gpv_valid;

    Ok(HttpResponse::Ok().json(ProofResponse {
        valid,
        message: if valid {
            "Proof verified successfully".to_string()
        } else {
            "Proof verification failed".to_string()
        },
    }))
}
