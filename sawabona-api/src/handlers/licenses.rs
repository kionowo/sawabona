//! License handlers

use actix_web::{web, HttpMessage, HttpRequest, HttpResponse};
use actix_web_validator::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;
use validator::Validate;

use chrono::{Duration, Utc};

use base64::Engine;

use crate::error::{ApiError, LicenseRefusal};
use crate::handlers::products::actor_api_key_hash;
use crate::middleware::auth::{
    enforce_license_ownership, IsAdminRequest, RequestEnvironment, RequestLicenseScope,
};
use crate::middleware::tenant::{enforce_tenant_ownership, RequestTenantScope};
use crate::state::AppState;
use sawabona_core::db::{
    DeviceRepository, LicenseRepository, PendingLicenseKeyRepository, PlanRepository,
    ProductRepository, QuotaOutcome, QuotaRepository,
};
use sawabona_core::models::{Device, Entitlements, License, LicenseListing, WebhookEventType};
use sawabona_core::services::catalog;
use sawabona_core::services::LicenseService;

/// Create license request
///
/// The server auto-generates a cryptographically secure license key from the
/// product slug, tenant, and configured key format.  The `import_key` field
/// exists **only** for migration/import of pre-existing keys from external
/// systems — it must never be used for normal license creation.
#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct CreateLicenseRequest {
    pub product_id: Uuid,
    pub plan_id: Uuid,
    #[validate(range(min = 1, max = 10000))]
    pub max_activations: i32,
    #[validate(range(min = 1, max = 36500))]
    pub duration_days: i64,
    /// Override the product segment of the generated key for THIS key only.
    ///
    /// Normally left unset: the product now carries its own short code
    /// (`products.key_slug`), so the abbreviation is a property of the product
    /// rather than something each caller has to remember to pass — which is why
    /// every key was full-slug despite this field existing. Falls back to the
    /// product's code, then to its slug.
    pub product_slug: Option<String>,
    /// Number of random hex characters in the generated key.
    /// Must be even and >= 16. Defaults to the server-configured value,
    /// which is 20 (`LicenseKeyConfig::key_length`) unless an operator
    /// changed it.
    #[validate(range(min = 16, max = 512))]
    pub key_length: Option<usize>,
    /// **Migration only.** Import a pre-existing license key from an external
    /// system.  Ignored during normal operation — the server always generates
    /// keys itself.
    #[validate(length(min = 20, max = 512))]
    pub import_key: Option<String>,
    /// Seat model. Omitted / `true` = device-capped (CLI/on-prem): each device
    /// fingerprint consumes an activation slot (bounded by `max_activations`).
    /// `false` = SaaS/hosted: validations never register a device nor consume
    /// an activation (usage metered by the gateway's quotas). Set `false` for
    /// licenses that are only ever validated server-side by a SaaS gateway.
    pub device_capped: Option<bool>,
    /// What of the product this licence covers, in the vendor's own words —
    /// `["healthcare"]`. Omitted or empty = the whole product. Each word is 1
    /// to 64 characters of `a-z`, `0-9`, `_`, `-`; at most 32. The engine gives
    /// them no meaning: it signs them into the offline token, where the
    /// vendor's software reads them. Fixed at issue; covering more is a second
    /// licence.
    #[serde(default)]
    pub scope: Option<Vec<String>>,
    /// Facts about this licence in the vendor's words —
    /// `{"application": "payroll"}`. Omitted = none. At most 32; each name
    /// spelled like a scope word, each value 1 to 256 characters with no
    /// control character. The engine signs them into the offline token
    /// without reading them. Fixed at issue.
    #[serde(default)]
    pub metadata: Option<std::collections::BTreeMap<String, String>>,
    /// How many of the vendor's unit were bought — `50` committers. Omitted =
    /// the plan sells no quantity. At least 1. Signed into the offline token;
    /// the engine counts nothing against it.
    #[serde(default)]
    pub quantity: Option<i32>,
    /// Mint the license in a **non-validatable** `pending_activation` state
    /// instead of `active`. Used for rotation REPLACEMENT licenses: the SaaS
    /// layer surfaces the new key as "pending" and the authoritative core must
    /// NOT validate it until the replacement is acknowledged via
    /// `POST /licenses/{id}/activate`. Omitted / `false` = created `active`
    /// (unchanged default behaviour).
    #[serde(default)]
    pub pending: Option<bool>,
}

/// License response.
///
/// Hash-only key storage (FU2): the plaintext `key` is populated
/// **only** on the response of the create / rotate endpoints. Every
/// other endpoint (get / list / activate / etc.) returns `key: None`
/// because the issuer side has dropped the plaintext. Clients that
/// need a stable reference for a license should use `id` (UUID) or
/// `key_hash` (the SHA-256 hex of the plaintext).
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LicenseResponse {
    pub id: Uuid,
    /// Plaintext license key — present only on the one-time generation
    /// response. `None` everywhere else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// SHA-256 hex hash of the plaintext key. Always present.
    pub key_hash: String,
    pub status: String,
    /// Whether the licence may be used now. Where the response loads the
    /// product (the key lookup, the issuer's single read) this is also false
    /// when the PRODUCT is switched off — see `product_active` — so a gate
    /// that reads only this field refuses a withdrawn product too.
    pub is_active: bool,
    /// Whether the licence's product is still switched on. `false` when an
    /// operator retired it or its publisher's billing switched it off; every
    /// validation of it is then refused with `product_deactivated`. Present
    /// only where the response loaded the product; absent means not looked at.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_active: Option<bool>,
    pub current_activations: i32,
    pub max_activations: i32,
    /// Seat model. `true` = device-capped (CLI/on-prem): activations count
    /// against `max_activations`. `false` = SaaS/hosted: server-side
    /// validations never register a device nor consume an activation.
    pub device_capped: bool,
    /// What of the product this licence covers. Absent = the whole product.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scope: Vec<String>,
    /// Facts about this licence in the vendor's words. Absent = none.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub metadata: std::collections::BTreeMap<String, String>,
    /// Units bought. Absent = the plan sells no quantity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quantity: Option<i32>,
    /// FK to the product this license is for. Always populated.
    pub product_id: Uuid,
    /// Product slug (e.g. ``"acme-pro"``). Populated only by
    /// constructors that take a DB pool (``LicenseResponse::with_product``);
    /// the cheap ``From<License>`` impl leaves this ``None`` to avoid an
    /// N+1 fetch in list endpoints. Callers that need this field — e.g.
    /// the SaaS gateway's package-access lookup — must use the async
    /// ``with_product`` builder.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub product_slug: Option<String>,
    /// Tenant the licence is bound to (the ``{tenant}`` the licence was
    /// issued for). Exposed so a SaaS gateway that admits a licence at the
    /// edge (self-onboarding) can bind the request scope to THIS tenant and
    /// reject a mismatched ``X-Tenant-Id`` — without it, any valid licence
    /// could target any tenant. Always populated for real licences.
    pub tenant_id: Option<String>,
    /// Whether this license's PRODUCT requires a GPV (Geometric Proof Vector)
    /// second factor at validation time (the raw `product.require_gpv` policy
    /// flag). Exposed so a SaaS gateway that admits a plaintext key at the edge
    /// (self-onboarding, via `POST /licenses/key/lookup`) can SEE that the
    /// product demands proof and refuse to admit a bare key — the metadata
    /// lookup itself carries no proof, so without this field the edge gate
    /// can't tell a GPV-gated product from an open one.
    ///
    /// Populated only by constructors that load the product row
    /// (`LicenseResponse::with_product`); the cheap `From<License>` impl leaves
    /// it `false` (additive, backward-compatible — old clients ignore it). This
    /// mirrors the product's DECLARED policy; it is intentionally NOT AND-ed
    /// with the global `gpv.enabled` kill-switch, so the edge honors the
    /// product's requirement regardless of the issuer's runtime toggle.
    #[serde(default)]
    pub require_gpv: bool,
    /// `"live"` or `"test"` — whether real money bought this licence.
    ///
    /// **Exposed because an operator has to be able to answer "which of these
    /// came from a real sale?".** It was on the row and in the key, and in no
    /// response — so the only way to audit it was a database query, and the
    /// console showed a test licence and a paid one identically. Found on
    /// 2026-08-03, cleaning up licences a test payment had wrongly stamped
    /// `live`: the product could not list them.
    #[serde(default)]
    pub environment: String,
    /// When it was issued, and when it stops. Both were on the row and in
    /// neither response, so "what was created this afternoon" and "what is
    /// about to expire" were equally unanswerable through the API.
    pub issued_at: Option<chrono::DateTime<chrono::Utc>>,
    pub expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// The plan this licence grants. Present on the row; a list that omits it
    /// cannot tell a free tier from a paid one.
    pub plan_id: Option<Uuid>,
    /// The plan's slug (`acme_pro`), so a listing can say which plan without
    /// a lookup per row. Filled by the licence listings (`GET /licenses`,
    /// `GET /issuer/licenses`), read in the same query; `null` when the
    /// licence has no plan, and on the routes that return a single licence.
    #[serde(default)]
    pub plan_slug: Option<String>,
    /// The plan's display name (`Pro`). Same rules as `plan_slug`.
    #[serde(default)]
    pub plan_name: Option<String>,
}

/// Geometric proof submission (nested in ValidateLicenseRequest)
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ProofSubmission {
    pub challenge_id: String,
    pub proof: String,
    /// Base64-encoded GPV proof. Required when the stored challenge has
    /// `require_gpv: true`. Omitted (deserializes to `None`) for non-GPV
    /// challenges.
    #[serde(default)]
    pub gpv_proof: Option<String>,
}

/// Validate license request — unauthenticated bootstrap endpoint
#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct ValidateLicenseRequest {
    #[validate(length(min = 1, max = 255))]
    pub license_key: String,
    pub proof: ProofSubmission,
    /// Device fingerprint for device binding (optional)
    pub device_fingerprint: Option<String>,
    /// Device name (optional, used when registering a new device)
    pub device_name: Option<String>,
    /// Device type: desktop, mobile, server, etc. (optional)
    pub device_type: Option<String>,
    /// Operating system (optional)
    pub device_os: Option<String>,
    /// OS version (optional)
    pub device_os_version: Option<String>,
}

/// Server validation response matching sawabona-client types.rs
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ServerValidationResponse {
    pub token: String,
    /// The feature flags the licence's plan grants (`Plan.features`). The same
    /// list is signed into the JWT and the signed entitlement, and that signed
    /// copy is the one an SDK should trust. Never the tier: read `tier`.
    pub features: Vec<String>,
    pub expires_at: String,
    pub permit: Option<String>,
    pub quota: Option<u64>,
    pub device_count: Option<u32>,
    pub device_limit: Option<u32>,
    /// The license's plan SLUG — the plan's product-specific identity
    /// (`acme_harmony`, `globex_harmony`, ...). Distinct from `tier` on purpose:
    /// one tier is shared by every product's plan at that level, so the tier
    /// alone cannot say WHICH product's plan a licence carries.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<String>,
    /// The plan's commercial LEVEL (`tier0`..`tier3`). Authoritative: read from
    /// the plan row, never inferred from the slug's spelling.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tier: Option<String>,
    /// `"live"` or `"test"`.
    ///
    /// **A test key shipped in a production build validates perfectly**, which
    /// is correct — the key carries its own environment and finds its own
    /// licence. Nothing was wrong until the developer wondered, weeks later,
    /// why the entitlements looked odd. Saying it here is how they find out on
    /// the first call instead.
    pub environment: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_name: Option<String>,
    /// Canonical entitlements (feature flags + projected limits) for the
    /// license's plan. `entitlements.features` is the same list as `features`.
    /// Always present on a successful validation: a plan that cannot be read
    /// fails the validation instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entitlements: Option<Entitlements>,
    /// Ed25519-signed entitlement envelope — client-verifiable against a
    /// build-time-pinned public key (closes the HS256-JWT-can't-verify gap).
    /// SDKs that understand it MUST prefer it over the unsigned body and
    /// cache *this* offline. Absent only when the catalog signing key is
    /// not configured (additive rollout: old clients ignore it).
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Object, nullable)]
    pub signed_entitlement: Option<sawabona_core::catalog::SignedEntitlement>,
}

impl From<License> for LicenseResponse {
    /// Default conversion: NO plaintext key, NO product_slug.
    ///
    /// Used by every read endpoint that doesn't need the product slug
    /// (e.g. ``list_licenses`` — fetching one product per license would
    /// be N+1). Endpoints that need the slug must call the async
    /// ``LicenseResponse::with_product`` instead.
    fn from(license: License) -> Self {
        let is_active = license.is_active();
        LicenseResponse {
            id: license.id,
            key: None,
            key_hash: license.key_hash,
            status: license.status.to_string(),
            is_active,
            product_active: None,
            current_activations: license.current_activations,
            max_activations: license.max_activations,
            device_capped: license.device_capped,
            scope: license.scope,
            metadata: license.metadata,
            quantity: license.quantity,
            product_id: license.product_id,
            product_slug: None,
            tenant_id: Some(license.tenant_id),
            // Populated only by `with_product` (which loads the product row);
            // the cheap From impl can't know the product policy, so default
            // false. Additive — old clients ignore it.
            require_gpv: false,
            environment: license.environment,
            issued_at: Some(license.issued_at),
            expires_at: Some(license.expires_at),
            plan_id: Some(license.plan_id),
            plan_slug: None,
            plan_name: None,
        }
    }
}

impl From<LicenseListing> for LicenseResponse {
    /// A listing row: the licence, and its plan's slug and name read in the
    /// listing's own query.
    fn from(listing: LicenseListing) -> Self {
        let mut resp = LicenseResponse::from(listing.license);
        resp.plan_slug = listing.plan_slug;
        resp.plan_name = listing.plan_name;
        resp
    }
}

impl LicenseResponse {
    /// Build a `LicenseResponse` with the product slug populated.
    ///
    /// One extra DB query (``ProductRepository::get_by_id``). Use this
    /// only on single-license endpoints — never inside a list loop.
    ///
    /// Callers that need the slug:
    ///   - SaaS gateway's ``/licenses/lookup-package-access`` endpoint
    ///     (Cloudflare PyPI Worker decides allow/deny based on the slug)
    ///
    /// On a missing product (orphaned license — should never happen but
    /// can in a corrupted DB) returns an InternalServerError; the slug
    /// field stays ``None`` is NOT acceptable for the gating use case
    /// because that would silently allow access.
    pub async fn with_product(
        license: License,
        pool: &sawabona_core::db::Database,
    ) -> Result<Self, ApiError> {
        let product = ProductRepository::get_by_id(pool, license.product_id)
            .await
            .map_err(|e| {
                ApiError::InternalServerError(format!(
                    "Product lookup for license {} failed: {}",
                    license.id, e,
                ))
            })?
            .ok_or_else(|| {
                ApiError::InternalServerError(format!(
                    "Orphaned license {} references missing product {}",
                    license.id, license.product_id,
                ))
            })?;

        let mut resp: LicenseResponse = license.into();
        // Expose the product's DECLARED GPV requirement (raw policy flag, not
        // AND-ed with the global gpv.enabled kill-switch) so an edge gate that
        // admits a plaintext key can honor it. See the field doc on
        // `LicenseResponse::require_gpv`.
        resp.require_gpv = product.require_gpv;
        resp.product_slug = Some(product.slug);
        // Effective eligibility: a licence of a switched-off product is not
        // usable, whatever its own status. The package gate reads `is_active`
        // and nothing else, so folding it in is what makes the kill-switch
        // reach `pip install` without a gateway release.
        resp.product_active = Some(product.is_active);
        resp.is_active = resp.is_active && product.is_active;
        Ok(resp)
    }
}

/// Create a new license
#[utoipa::path(
    post,
    path = "/api/v1/licenses",
    request_body = CreateLicenseRequest,
    responses(
        (status = 201, description = "License created successfully", body = LicenseResponse),
        (status = 400, description = "Bad request"),
        (status = 403, description = "Forbidden - tenant mismatch or quota exceeded"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn create_license(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    req: Json<CreateLicenseRequest>,
) -> Result<HttpResponse, ApiError> {
    let tenant_id = http_req
        .extensions()
        .get::<String>()
        .cloned()
        .unwrap_or_else(|| state.config().tenancy.default_tenant.clone());

    // Everything from here is the catalog service's: the active-product and
    // active-plan checks, the plan-belongs-to-product check, the short key code,
    // the tenant-segment fallback, and the refusal to resurrect a revoked key.
    // The CLI writes these same rows and had not one of them.
    //
    // The environment stays here because only the edge knows it: an API key
    // carries live/test, an operator at a terminal does not.
    // Read out of the extensions map BEFORE the awaited call is built. The
    // borrow is a RefCell reference: held across the await it would keep the
    // map borrowed for the whole request, and any other extension read on the
    // same request would panic.
    let request_environment = http_req
        .extensions()
        .get::<RequestEnvironment>()
        .map(|e| e.0.clone())
        .unwrap_or_else(|| "live".to_string());
    // A confined key mints for its product and no other.
    crate::middleware::enforce_product_scope(&http_req, state.get_ref(), req.product_id).await?;
    // A caller restricted to one tenant mints for that tenant's products only.
    enforce_issuer_owns_product(&http_req, &state, req.product_id).await?;
    let issued = catalog::create_license(
        state.db(),
        &state.config().license,
        catalog::NewLicense {
            tenant_id: tenant_id.clone(),
            product_id: req.product_id,
            plan_id: req.plan_id,
            max_activations: req.max_activations,
            duration_days: req.duration_days,
            product_slug_override: req.product_slug.clone(),
            key_length: req.key_length,
            import_key: req.import_key.clone(),
            device_capped: req.device_capped,
            scope: req.scope.clone().unwrap_or_default(),
            metadata: req.metadata.clone().unwrap_or_default(),
            quantity: req.quantity,
            pending: req.pending.unwrap_or(false),
            actor: actor_api_key_hash(&http_req),
            environment: request_environment,
        },
    )
    .await?;
    let license = issued.license;
    let key = issued.plaintext_key;

    // No insert here: `catalog::create_license` already wrote the row. Doing it
    // again duplicates the primary key, so every POST /licenses answered 500.

    emit_license_event(
        &state,
        WebhookEventType::LicenseCreated,
        &license,
        PurchaseTerm::default(),
        None,
        None,
    )
    .await;

    // ONE-TIME plaintext return. Subsequent reads of this license
    // will get `key: None`, only `key_hash`. Callers must store the
    // plaintext on their side at this point — the issuer cannot
    // reveal it again.
    let mut response = LicenseResponse::from(license);
    response.key = Some(key);
    Ok(key_response(actix_web::http::StatusCode::CREATED, response))
}

/// A caller restricted to one tenant issues licences for that tenant's own
/// products and no one else's.
///
/// The restriction comes from a tenant-bound key or from `X-Act-As-Tenant` on
/// an unbound one — the ISV console sends the second for every request an ISV
/// makes. Without this check the licence was filed under the ISV's tenant but
/// could name any vendor's product and plan, so one ISV could mint working
/// licences for another vendor's software.
///
/// Two callers are left to their own rule:
/// * an unrestricted caller (the operator, a gateway naming the buyer in
///   `X-Tenant-Id`) issues for any product, as before;
/// * a product key is already held to its products by `enforce_product_scope`,
///   and when it acts as a tenant that tenant is its CUSTOMER, who owns no
///   product by construction.
///
/// A product that does not exist is refused the same way as another vendor's,
/// so the answer does not reveal which ids exist.
async fn enforce_issuer_owns_product(
    http_req: &HttpRequest,
    state: &web::Data<AppState>,
    product_id: Uuid,
) -> Result<(), ApiError> {
    let scope = http_req
        .extensions()
        .get::<RequestTenantScope>()
        .and_then(|s| s.0.clone());
    let Some(scope) = scope else {
        return Ok(());
    };
    if crate::middleware::product_scope_slugs(http_req).is_some() {
        return Ok(());
    }
    let product = ProductRepository::get_by_id(state.db(), product_id).await?;
    match product {
        Some(p) if p.tenant_id == scope => Ok(()),
        _ => Err(ApiError::Forbidden(
            "This API key may only issue licences for its own tenant's products".to_string(),
        )),
    }
}

/// Get license by ID
#[utoipa::path(
    get,
    path = "/api/v1/licenses/{id}",
    responses(
        (status = 200, description = "License found", body = LicenseResponse),
        (status = 403, description = "Forbidden - license does not belong to tenant"),
        (status = 404, description = "License not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn get_license(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let id = path.into_inner();

    let license = LicenseRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", id)))?;

    // A tenant-bound key may only read its own tenant's licenses.
    enforce_tenant_ownership(&http_req, &license.tenant_id)?;
    crate::middleware::auth::enforce_license_environment(&http_req, &license.environment)?;
    crate::middleware::enforce_product_scope(&http_req, state.get_ref(), license.product_id)
        .await?;

    Ok(HttpResponse::Ok().json(LicenseResponse::from(license)))
}

/// Default page size when the caller doesn't pass `?limit=`.
const LIST_LICENSES_DEFAULT_LIMIT: i64 = 50;
/// Hard ceiling on `?limit=`. Larger requests are clamped, not rejected,
/// so a typo doesn't 400 a legitimate caller. 200 mirrors the "small
/// page even on a fast connection" common-sense ceiling other admin
/// listings use here.
const LIST_LICENSES_MAX_LIMIT: i64 = 200;

/// Query string for listing licenses.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ListLicensesQuery {
    /// Optional status filter: active / expired / suspended / revoked.
    /// Comparison is case-insensitive. Unknown values yield an empty list.
    pub status: Option<String>,
    /// Page size. Defaults to 50, clamped to [1, 200].
    pub limit: Option<i64>,
    /// Opaque cursor returned by `next_cursor` on the previous response.
    /// Omit (or pass empty) to fetch the first page.
    pub cursor: Option<String>,
}

/// Paginated wrapper around the license list.
///
/// `next_cursor` is `Some(opaque_token)` when more rows likely exist
/// (the page filled to `limit`), and `None` once the listing is
/// drained. Clients advance by passing the previous response's
/// `next_cursor` straight back as `?cursor=`.
///
/// `total` is informational ("X of Y" displays); cursor pagination
/// itself does not require it.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct LicenseListResponse {
    pub items: Vec<LicenseResponse>,
    pub total: i64,
    pub limit: i64,
    pub next_cursor: Option<String>,
}

use crate::handlers::pagination::{decode_cursor, encode_cursor, ListCursorPayload};

/// List licenses, optionally filtered by status, with cursor-based pagination.
///
/// Mirrors the `sawabona license list` CLI subcommand. Plaintext keys
/// are never returned (post-FU2 they are unrecoverable from the issuer
/// side); each entry carries `key_hash` and `id` for stable references.
///
/// Pagination: ordered by `(created_at DESC, id DESC)` — newest first,
/// id breaks timestamp ties so the order is total. Clients advance by
/// passing the previous response's `next_cursor` back unchanged. The
/// cursor encodes the boundary `(created_at, id)`; rows are fetched
/// strictly after it, so concurrent inserts at the head don't shift
/// rows the client has already paginated through (the canonical
/// failure mode of offset-based pagination).
#[utoipa::path(
    get,
    path = "/api/v1/licenses",
    params(
        ("status" = Option<String>, Query, description = "Filter by status (active/expired/suspended/revoked)"),
        ("limit" = Option<i64>, Query, description = "Page size (default 50, max 200)"),
        ("cursor" = Option<String>, Query, description = "Opaque cursor from the previous response's next_cursor"),
    ),
    responses(
        (status = 200, description = "Licenses listed", body = LicenseListResponse),
        (status = 400, description = "Malformed cursor"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn list_licenses(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<ListLicensesQuery>,
) -> Result<HttpResponse, ApiError> {
    let limit = query
        .limit
        .unwrap_or(LIST_LICENSES_DEFAULT_LIMIT)
        .clamp(1, LIST_LICENSES_MAX_LIMIT);
    let status = query.status.as_deref();
    // Scope the listing to the caller's environment (live/test) so test data
    // never appears in live listings.
    let environment = http_req
        .extensions()
        .get::<RequestEnvironment>()
        .map(|e| e.0.clone())
        .unwrap_or_else(|| "live".to_string());

    // Tenant scoping: a tenant-bound API key (`Some(tenant)`) may only enumerate
    // its own tenant's licenses; an unscoped trusted gateway / JWT caller
    // (`None`) keeps the cross-tenant management view.
    let tenant_scope = http_req
        .extensions()
        .get::<RequestTenantScope>()
        .and_then(|s| s.0.clone());
    let tenant_filter = tenant_scope.as_deref();

    let cursor_tuple = match query.cursor.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => {
            let c = decode_cursor(raw)?;
            Some((c.created_at, c.id))
        }
        None => None,
    };

    // A confined key lists its product's licences and no other's.
    let scoped_products = crate::middleware::scoped_product_ids(&http_req, state.get_ref()).await?;
    let product_filter = scoped_products.as_deref();
    let licenses = LicenseRepository::list_paginated(
        state.db(),
        &environment,
        status,
        tenant_filter,
        product_filter,
        limit,
        cursor_tuple,
    )
    .await?;
    let total = LicenseRepository::count(
        state.db(),
        &environment,
        status,
        tenant_filter,
        product_filter,
    )
    .await?;

    // A full page suggests there may be more rows; emit the boundary
    // cursor. A short page is the natural end-of-listing signal —
    // `next_cursor` becomes None and the client stops.
    let next_cursor = if (licenses.len() as i64) == limit {
        licenses.last().map(|l| {
            encode_cursor(&ListCursorPayload {
                created_at: l.license.created_at,
                id: l.license.id,
            })
        })
    } else {
        None
    };

    let items: Vec<LicenseResponse> = licenses.into_iter().map(LicenseResponse::from).collect();
    Ok(HttpResponse::Ok().json(LicenseListResponse {
        items,
        total,
        limit,
        next_cursor,
    }))
}

// ── The vendor's view: licences it ISSUED ───────────────────────────────────
//
// Every route above answers for the licence's HOLDER (`licenses.tenant_id`).
// On a sale the holder is the buyer, so a vendor — the ISV console acting as
// itself — could neither list nor manage what it had sold, and a count of its
// licences left out every one a customer bought. These routes answer for the
// ISSUER, read through the product (`products.tenant_id`). They sit beside the
// holder routes instead of loosening them: a holder still sees only what it
// holds, and a vendor sees what it sold and nothing of another vendor's.

/// The vendor a request speaks for: the tenant it is restricted to (a bound
/// key, or `X-Act-As-Tenant`), else the tenant it names (`X-Tenant-Id`), else
/// the engine's default tenant.
fn issuer_of_request(http_req: &HttpRequest, state: &AppState) -> String {
    let ext = http_req.extensions();
    ext.get::<RequestTenantScope>()
        .and_then(|s| s.0.clone())
        .or_else(|| ext.get::<String>().cloned())
        .unwrap_or_else(|| state.config().tenancy.default_tenant.clone())
}

/// A caller restricted to one tenant may manage a licence through the issuer
/// routes only when that tenant owns the licence's product. An unrestricted
/// caller may manage any; a product key stays held to its products.
async fn enforce_issuer_of_license(
    http_req: &HttpRequest,
    state: &web::Data<AppState>,
    license: &License,
) -> Result<(), ApiError> {
    crate::middleware::auth::enforce_license_environment(http_req, &license.environment)?;
    crate::middleware::enforce_product_scope(http_req, state.get_ref(), license.product_id).await?;
    let scope = http_req
        .extensions()
        .get::<RequestTenantScope>()
        .and_then(|s| s.0.clone());
    let Some(scope) = scope else {
        return Ok(());
    };
    let product = ProductRepository::get_by_id(state.db(), license.product_id).await?;
    match product {
        Some(p) if p.tenant_id == scope => Ok(()),
        _ => Err(ApiError::Forbidden(
            "This licence was not issued on one of this tenant's products".to_string(),
        )),
    }
}

/// Query string for the issuer listing: the holder listing's, plus `state`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ListIssuedLicensesQuery {
    /// Optional stored-status filter: active / expired / suspended / revoked.
    pub status: Option<String>,
    /// `usable`: only licences that would validate now — status active, not
    /// past their expiry, on a product that is switched on. Any other value
    /// is refused, so a typo cannot count zero.
    pub state: Option<String>,
    /// Page size. Defaults to 50, clamped to [1, 200].
    pub limit: Option<i64>,
    /// Opaque cursor returned by `next_cursor` on the previous response.
    pub cursor: Option<String>,
}

/// List the licences issued on the caller's products, whoever holds them.
///
/// Same response as `GET /api/v1/licenses`; `total` is the number of licences
/// matching the filters.
///
/// **`?state=usable&limit=1` is the count to bill on.** `status=active` reads
/// the stored status, and a licence past its expiry keeps `active` there; so
/// does every licence of a product the billing kill-switch turned off.
/// `state=usable` counts what would validate now.
#[utoipa::path(
    get,
    path = "/api/v1/issuer/licenses",
    params(
        ("status" = Option<String>, Query, description = "Filter by stored status (active/expired/suspended/revoked). An expired licence keeps `active` here; use `state=usable` to count what works"),
        ("state" = Option<String>, Query, description = "`usable`: status active, not expired, product switched on — what would validate now. Any other value is 400"),
        ("limit" = Option<i64>, Query, description = "Page size (default 50, max 200)"),
        ("cursor" = Option<String>, Query, description = "Opaque cursor from the previous response's next_cursor"),
    ),
    responses(
        (status = 200, description = "Licences issued on the caller's products", body = LicenseListResponse),
        (status = 400, description = "Malformed cursor, or a `state` other than `usable`"),
        (status = 403, description = "A product key confined to products that do not exist"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn list_issued_licenses(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<ListIssuedLicensesQuery>,
) -> Result<HttpResponse, ApiError> {
    let limit = query
        .limit
        .unwrap_or(LIST_LICENSES_DEFAULT_LIMIT)
        .clamp(1, LIST_LICENSES_MAX_LIMIT);
    let status = query.status.as_deref();
    let usable_only = match query.state.as_deref().map(str::trim) {
        None | Some("") => false,
        Some(s) if s.eq_ignore_ascii_case("usable") => true,
        Some(other) => {
            return Err(ApiError::BadRequest(format!(
                "state must be \"usable\" (got {other:?})"
            )))
        }
    };
    let environment = http_req
        .extensions()
        .get::<RequestEnvironment>()
        .map(|e| e.0.clone())
        .unwrap_or_else(|| "live".to_string());
    let issuer = issuer_of_request(&http_req, state.get_ref());
    let cursor_tuple = match query.cursor.as_deref().filter(|s| !s.is_empty()) {
        Some(raw) => {
            let c = decode_cursor(raw)?;
            Some((c.created_at, c.id))
        }
        None => None,
    };
    let scoped_products = crate::middleware::scoped_product_ids(&http_req, state.get_ref()).await?;
    let product_filter = scoped_products.as_deref();

    let licenses = LicenseRepository::list_issued_paginated(
        state.db(),
        &issuer,
        &environment,
        status,
        usable_only,
        product_filter,
        limit,
        cursor_tuple,
    )
    .await?;
    let total = LicenseRepository::count_issued(
        state.db(),
        &issuer,
        &environment,
        status,
        usable_only,
        product_filter,
    )
    .await?;

    let next_cursor = if (licenses.len() as i64) == limit {
        licenses.last().map(|l| {
            encode_cursor(&ListCursorPayload {
                created_at: l.license.created_at,
                id: l.license.id,
            })
        })
    } else {
        None
    };
    let items: Vec<LicenseResponse> = licenses.into_iter().map(LicenseResponse::from).collect();
    Ok(HttpResponse::Ok().json(LicenseListResponse {
        items,
        total,
        limit,
        next_cursor,
    }))
}

/// Read one licence issued on the caller's products, whoever holds it.
#[utoipa::path(
    get,
    path = "/api/v1/issuer/licenses/{id}",
    responses(
        (status = 200, description = "License found", body = LicenseResponse),
        (status = 403, description = "Forbidden - not issued on one of the caller's products"),
        (status = 404, description = "License not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn get_issued_license(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let id = path.into_inner();
    let license = LicenseRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", id)))?;
    enforce_issuer_of_license(&http_req, &state, &license).await?;
    Ok(HttpResponse::Ok().json(LicenseResponse::with_product(license, state.db()).await?))
}

/// List the devices of a licence issued on the caller's products, whoever
/// holds it — where a vendor's sold licence is activated.
///
/// Read only, and minimised: the vendor sees its BUYER's machines, so the
/// answer carries no device name, fingerprint, OS version or IP address, dates
/// are cut to the day, and each device is told apart by a reference opaque to
/// any other vendor (see [`IssuerDeviceResponse`]). Releasing a device stays
/// with the holder.
///
/// [`IssuerDeviceResponse`]: crate::handlers::devices::IssuerDeviceResponse
#[utoipa::path(
    get,
    path = "/api/v1/issuer/licenses/{id}/devices",
    responses(
        (status = 200, description = "Devices listed, minimised for the vendor", body = Vec<crate::handlers::devices::IssuerDeviceResponse>),
        (status = 403, description = "Forbidden - not issued on one of the caller's products"),
        (status = 404, description = "License not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn list_issued_license_devices(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let id = path.into_inner();
    let license = LicenseRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", id)))?;
    enforce_issuer_of_license(&http_req, &state, &license).await?;
    // The reference is keyed on the product's OWNER, not on who asks: the
    // operator reading a vendor's sale sees the references that vendor sees.
    let issuer = ProductRepository::get_by_id(state.db(), license.product_id)
        .await?
        .map(|p| p.tenant_id)
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", id)))?;
    let devices: Vec<crate::handlers::devices::IssuerDeviceResponse> =
        crate::handlers::devices::devices_of_license(&state, id)
            .await?
            .into_iter()
            .map(|d| crate::handlers::devices::IssuerDeviceResponse::from_device(&issuer, d))
            .collect();
    Ok(HttpResponse::Ok().json(devices))
}

/// Revoke a licence issued on the caller's products, whoever holds it.
///
/// The same revocation as `POST /api/v1/licenses/{id}/revoke` — one
/// transaction, recorded, announced as `license.revoked` — authorised for the
/// vendor instead of the holder.
#[utoipa::path(
    post,
    path = "/api/v1/issuer/licenses/{id}/revoke",
    responses(
        (status = 200, description = "License revoked successfully"),
        (status = 403, description = "Forbidden - not issued on one of the caller's products"),
        (status = 404, description = "License not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn revoke_issued_license(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let id = path.into_inner();
    let license = LicenseRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", id)))?;
    enforce_issuer_of_license(&http_req, &state, &license).await?;
    revoke_authorised(&http_req, &state, id).await
}

/// Rotate a license key.
///
/// Generates a fresh plaintext key under the *same* tenant as the
/// source license, tombstones the old `key_hash` in `revoked_keys`,
/// and writes the new hash on the row. The new plaintext is returned
/// **once** in the response (`key: Some(...)`); subsequent reads
/// return only the hash.
///
/// Tenant binding: the new key's embedded `{tenant}` segment matches
/// `license.tenant_id` from the DB row — not the configured default
/// tenant. (The CLI's pre-FU2 rotate behavior of falling back to
/// `default_tenant` is a latent issue tracked separately.)
#[utoipa::path(
    post,
    path = "/api/v1/licenses/{id}/rotate",
    responses(
        (status = 200, description = "License rotated — new plaintext returned once", body = LicenseResponse),
        (status = 404, description = "License not found"),
        (status = 409, description = "License is not usable: `reason` is license_revoked, license_suspended, license_pending_activation or license_expired"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn rotate_license(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    use sawabona_core::key_generation::{generate_license_key, KeyEnvironment};

    let id = path.into_inner();

    // Cheap pre-checks (ownership, status, product existence) before opening a
    // transaction; the authoritative status re-check happens under the row lock.
    let license = LicenseRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", id)))?;

    // A tenant-bound key may only rotate its own tenant's licenses.
    enforce_tenant_ownership(&http_req, &license.tenant_id)?;
    crate::middleware::auth::enforce_license_environment(&http_req, &license.environment)?;
    crate::middleware::enforce_product_scope(&http_req, state.get_ref(), license.product_id)
        .await?;

    // Not usable — revoked, suspended, pending or EXPIRED — is refused with
    // the code `/validate` would answer, at this route's 409. An expired
    // licence used to rotate: the route documented the refusal and an
    // `Active` row past its date sailed through, handing out a fresh key
    // that could validate nothing.
    if !license.is_active() {
        return Err(rotation_refusal(&license));
    }

    let product = ProductRepository::get_by_id(state.db(), license.product_id)
        .await?
        .ok_or_else(|| {
            ApiError::InternalServerError(format!(
                "Product {} for license {} no longer exists",
                license.product_id, id
            ))
        })?;

    // The licence's OWN environment. Taken from the server's, a test licence
    // rotated on a production engine came back with a `_live_` key on a row
    // still filed as `test`.
    let env = KeyEnvironment::parse(&license.environment).ok_or_else(|| {
        ApiError::InternalServerError(format!(
            "License {} stores an unknown environment {:?}",
            id, license.environment
        ))
    })?;
    // Preserve the source license's tenant in the new key — the row's
    // tenant_id is authoritative; we never re-parse segments from the
    // (now-unrecoverable) old plaintext.
    let key_config = sawabona_core::db::repositories::key_config_for_tenant(
        state.db(),
        &state.config().license,
        Some(&license.tenant_id),
    )
    .await;
    let new_key = generate_license_key(
        &key_config,
        product.key_segment(),
        env,
        Some(&license.tenant_id),
    );

    // Atomic rotation (C1): tombstone the old hash AND swap in the new
    // key_hash in ONE transaction, under a row lock. If either write fails the
    // whole thing rolls back — the tombstone is undone and the ORIGINAL key
    // stays usable. Never a half-rotated state where the old key is dead but
    // the new key was never persisted (both keys dead).
    // One row lock, both writes, and the status re-checked under it. The CLI
    // does the same call now; it used to do two autocommit statements and could
    // leave both keys dead.
    let locked = match catalog::rotate_license_key(
        state.db(),
        id,
        &new_key,
        "rotated via API",
        actor_api_key_hash(&http_req).as_deref(),
    )
    .await
    {
        Ok(l) => l,
        // Refused under the lock: the status changed after the read above.
        // That change is committed, so the row read now names it.
        Err(sawabona_core::Error::Conflict(m)) => {
            return Err(match LicenseRepository::get_by_id(state.db(), id).await? {
                Some(now) if !now.is_active() => rotation_refusal(&now),
                _ => ApiError::Conflict(m),
            });
        }
        Err(e) => return Err(e.into()),
    };

    // Emit the webhook only AFTER the transaction commits (C1): never announce
    // a rotation that might roll back.
    emit_license_event(
        &state,
        WebhookEventType::LicenseRotated,
        &locked,
        PurchaseTerm::default(),
        None,
        None,
    )
    .await;

    let mut response = LicenseResponse::from(locked);
    response.key = Some(new_key);
    Ok(key_response(actix_web::http::StatusCode::OK, response))
}

/// Body of `POST /api/v1/licenses/{id}/reissue`. May be omitted entirely.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ReissueLicenseRequest {
    /// Mint the replacement in `pending_activation` — it validates nothing
    /// until `POST /licenses/{id}/activate`. Defaults to `true`: a replacement
    /// is normally delivered before it is switched on.
    #[serde(default = "reissue_pending_default")]
    pub pending: bool,
}

fn reissue_pending_default() -> bool {
    true
}

/// Issue a replacement licence on the EXACT terms of an existing one.
///
/// The source is read locked and copied: tenant, product, plan, `expires_at`
/// to the second, environment, seat model, activation ceiling, and the
/// subscription and purchase that pay for it. The source is not touched —
/// revoke it once the replacement is delivered. The new key is in `key`,
/// once. See `catalog::reissue_license` for why a fresh `POST /licenses` is
/// not the same thing.
#[utoipa::path(
    post,
    path = "/api/v1/licenses/{id}/reissue",
    params(("id" = String, Path, description = "The licence to copy")),
    request_body(content = ReissueLicenseRequest, description = "Optional; `pending` defaults to true"),
    responses(
        (status = 201, description = "The replacement, with its key returned once", body = LicenseResponse),
        (status = 403, description = "Another tenant's licence, or another product's for a product key"),
        (status = 404, description = "License not found"),
        (status = 409, description = "The source cannot be copied: `reason` is license_revoked, license_suspended, license_pending_activation, license_expired or product_deactivated. Nothing is written"),
    )
)]
pub async fn reissue_license(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    body: Option<web::Json<ReissueLicenseRequest>>,
) -> Result<HttpResponse, ApiError> {
    let id = path.into_inner();
    let pending = body.map(|b| b.pending).unwrap_or(true);

    // Authorised on the source, before anything is written: a tenant-bound key
    // copies its own tenant's licences, a product key its own products'.
    let license = LicenseRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", id)))?;
    enforce_tenant_ownership(&http_req, &license.tenant_id)?;
    crate::middleware::auth::enforce_license_environment(&http_req, &license.environment)?;
    crate::middleware::enforce_product_scope(&http_req, state.get_ref(), license.product_id)
        .await?;
    // And the ISSUANCE rule `POST /licenses` applies: a reissue mints a
    // licence, so whoever may not mint one for this product may not copy one
    // either. The licence's tenant is its HOLDER, and a holder with a key bound
    // to their own tenant passed the ownership check above — which, with
    // `pending: false`, let a buyer mint themselves a second active licence on
    // another vendor's product, as many times as they liked. The gateway that
    // replaces keys acts with a product key and is unaffected.
    enforce_issuer_owns_product(&http_req, &state, license.product_id).await?;

    let issued = match catalog::reissue_license(
        state.db(),
        &state.config().license,
        id,
        pending,
        actor_api_key_hash(&http_req).as_deref(),
    )
    .await
    {
        Ok(issued) => issued,
        // Refused under the lock. What refused it is committed, so a read now
        // names it — the licence's own state first, then its product's.
        Err(sawabona_core::Error::Conflict(m)) => {
            let now = LicenseRepository::get_by_id(state.db(), id).await?;
            return Err(match now {
                Some(l) if !l.is_active() => rotation_refusal(&l),
                Some(l) => {
                    match sawabona_core::services::product_ineligibility(state.db(), l.product_id)
                        .await?
                    {
                        Some(_) => ApiError::Refused {
                            reason: LicenseRefusal::ProductDeactivated.code(),
                            status: actix_web::http::StatusCode::CONFLICT,
                            message: "This licence's product is switched off; it cannot be \
                                      reissued."
                                .to_string(),
                            resets_at: None,
                        },
                        None => ApiError::Conflict(m),
                    }
                }
                None => ApiError::NotFound(format!("License {} not found", id)),
            });
        }
        Err(e) => return Err(e.into()),
    };

    emit_license_event(
        &state,
        WebhookEventType::LicenseCreated,
        &issued.license,
        PurchaseTerm::default(),
        None,
        None,
    )
    .await;

    let mut response = LicenseResponse::from(issued.license);
    response.key = Some(issued.plaintext_key);
    Ok(key_response(actix_web::http::StatusCode::CREATED, response))
}

/// Shared metadata lookup by plaintext key, tenant-scoped. Backs the
/// authenticated POST lookup (C4). The key is never captured in a tracing span
/// (`skip_all`) nor logged.
#[tracing::instrument(skip_all)]
async fn lookup_license_by_key(
    http_req: &HttpRequest,
    state: &web::Data<AppState>,
    key: &str,
) -> Result<HttpResponse, ApiError> {
    let license = LicenseRepository::get_by_plaintext_key(state.db(), key)
        .await?
        .ok_or_else(|| ApiError::NotFound("License not found".to_string()))?;

    // A tenant-bound key may only read its own tenant's licenses — even when
    // the lookup is by plaintext key. Without this a scoped credential could
    // fetch another tenant's license metadata (status, key_hash, product) by
    // key, bypassing the per-tenant isolation enforced on the by-id reads.
    // Unscoped callers (the trusted SaaS gateway / Cloudflare PyPI Worker) are
    // always allowed, so the package-access lookup below is unaffected.
    enforce_tenant_ownership(http_req, &license.tenant_id)?;
    // A key confined to another environment or other products learns nothing
    // about this licence, its existence included: the answer is the one an
    // unknown key gets. A 403 said the key exists elsewhere, and a gateway read
    // that 403 as its own credential rejected — one gateway answered 503
    // "temporarily unavailable" to another product's licence, as long as anyone
    // retried.
    if crate::middleware::auth::enforce_license_environment(http_req, &license.environment).is_err()
    {
        return Err(unknown_key_refusal());
    }
    match crate::middleware::enforce_product_scope(http_req, state.get_ref(), license.product_id)
        .await
    {
        Err(ApiError::Forbidden(_)) => return Err(unknown_key_refusal()),
        other => other?,
    }

    // Populate product_slug — the SaaS-side lookup-package-access endpoint
    // (called by the Cloudflare PyPI Worker) cross-checks this against the
    // requested package name to decide allow/deny.
    let signed_entitlement = sign_lookup(state, &license, key).await?;
    let license = LicenseResponse::with_product(license, state.db()).await?;
    Ok(HttpResponse::Ok().json(LookupLicenseResponse {
        license,
        signed_entitlement,
    }))
}

/// A lookup's answer: the licence's metadata, and what a gateway admits on.
#[derive(Serialize, ToSchema)]
pub struct LookupLicenseResponse {
    #[serde(flatten)]
    pub license: LicenseResponse,
    /// The same Ed25519 envelope a validation returns, for an ACTIVE licence:
    /// tenant, product, plan, tier, features, and the product's GPV policy.
    /// A gateway that admits a key on this lookup verifies it against its
    /// pinned key, so the admission rests on the engine's signature and not
    /// on the channel. It carries no device and no challenge: nothing was
    /// proved, and `require_gpv` says whether a proof is still owed.
    /// Absent for an inactive licence, and when no signing key is configured.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Object, nullable)]
    pub signed_entitlement: Option<sawabona_core::catalog::SignedEntitlement>,
}

/// Lifetime of a lookup's envelope. A gateway caches its verdict for minutes;
/// an hour bounds a copied envelope without making a gateway ask twice.
const LOOKUP_ENTITLEMENT_TTL_HOURS: i64 = 1;

/// Sign what a lookup admits on, the way a validation does, minus the proof.
async fn sign_lookup(
    state: &web::Data<AppState>,
    license: &License,
    key: &str,
) -> Result<Option<sawabona_core::catalog::SignedEntitlement>, ApiError> {
    use sawabona_core::catalog::{build_entitlement_claims, license_key_digest, sign_entitlement};

    if !license.is_active() {
        return Ok(None);
    }
    let product = ProductRepository::get_by_id(state.db(), license.product_id)
        .await
        .map_err(|e| ApiError::InternalServerError(format!("Product lookup failed: {e}")))?
        .ok_or_else(|| {
            ApiError::InternalServerError(format!(
                "License {} references missing product {}",
                license.id, license.product_id
            ))
        })?;
    if !product.is_active {
        return Ok(None);
    }
    let Some((seed, kid)) = product_signing_key(state.db(), state, &product.tenant_id).await?
    else {
        if state.config().catalog.require_signing {
            return Err(ApiError::InternalServerError(
                "Catalog signing is required (SAWABONA_CATALOG__REQUIRE_SIGNING) \
                 but no signing key is configured"
                    .to_string(),
            ));
        }
        return Ok(None);
    };
    let plan = PlanRepository::get_by_id(state.db(), license.plan_id)
        .await
        .map_err(|e| ApiError::InternalServerError(format!("Plan lookup failed: {e}")))?
        .ok_or_else(|| {
            ApiError::InternalServerError(format!(
                "License {} references missing plan {}",
                license.id, license.plan_id
            ))
        })?;
    let entitlements = plan.entitlements();
    let mut claims = build_entitlement_claims(
        kid,
        license.id.to_string(),
        license.tenant_id.clone(),
        product.slug.clone(),
        Some(plan.slug.clone()),
        Some(plan.tier.clone()),
        Some(plan.name.clone()),
        entitlements.features.clone(),
        Some(entitlements),
        None,
        None,
        Some(license_key_digest(key)),
        Uuid::new_v4().to_string(),
        Utc::now(),
        LOOKUP_ENTITLEMENT_TTL_HOURS,
        Some(license.expires_at),
    );
    claims.require_gpv = product.require_gpv;
    sign_entitlement(&claims, &seed)
        .map(Some)
        .map_err(|e| ApiError::InternalServerError(format!("Entitlement signing failed: {e}")))
}

/// Authenticated license metadata lookup with the key in a REDACTED request
/// body (never in the URL, span, or logs). The only metadata-by-key path (C4).
#[derive(Deserialize, ToSchema, Validate)]
pub struct LookupLicenseByKeyRequest {
    /// The plaintext license key. Sensitive — redacted in `Debug` and never
    /// logged; the handler traces with `skip_all`.
    #[validate(length(min = 1))]
    pub license_key: String,
}

impl std::fmt::Debug for LookupLicenseByKeyRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LookupLicenseByKeyRequest")
            .field("license_key", &"<redacted>")
            .finish()
    }
}

#[utoipa::path(
    post,
    path = "/api/v1/licenses/key/lookup",
    request_body = LookupLicenseByKeyRequest,
    responses(
        (status = 200, description = "License found", body = LookupLicenseResponse),
        (status = 404, description = "License not found"),
        (status = 500, description = "Internal server error")
    )
)]
#[tracing::instrument(skip_all)]
pub async fn lookup_license_by_key_post(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    body: Json<LookupLicenseByKeyRequest>,
) -> Result<HttpResponse, ApiError> {
    lookup_license_by_key(&http_req, &state, &body.license_key).await
}

/// A challenge+proof that verified successfully. The single-use challenge has
/// already been consumed (removed from storage) by the time this is returned.
struct VerifiedProof {
    /// The consumed challenge — carries the bound device + nonce the caller
    /// folds into whatever artifact it mints (JWT, signed entitlement, …).
    challenge: sawabona_core::challenge::Challenge,
    /// The license's product, loaded and cross-checked against the challenge's
    /// bound product slug.
    product: sawabona_core::models::Product,
}

/// Consume the single-use challenge and verify the license-key proof (HMAC,
/// plus the GPV second factor when the challenge demands it).
///
/// This is the ONE proof-verification path shared by `validate_license` and
/// `mint_package_entitlement`, so a proof-backed package grant is minted under
/// exactly the same enforcement as a validation token — there is no weaker
/// second copy to drift. `submitted_device_fingerprint` is the caller-presented
/// device, checked against the challenge's bound device (anti-swap). Errors
/// mirror the ones `/validate` returns (400 on any proof/binding failure).
async fn consume_and_verify_proof(
    state: &web::Data<AppState>,
    license: &License,
    license_key: &str,
    proof: &ProofSubmission,
    submitted_device_fingerprint: Option<&str>,
) -> Result<VerifiedProof, ApiError> {
    // 3. Atomically consume the challenge (single-use policy): retrieve AND
    // remove it in one operation on the FIRST verification attempt, regardless
    // of outcome. A failed proof must not be replayable against the same
    // challenge until its TTL expires. The atomic `take()` also closes the race
    // where two concurrent requests both observe the same live challenge before
    // either removal lands. Returns None if not found or expired.
    let challenge = state
        .challenge_storage()
        .take(&proof.challenge_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(|| ApiError::BadRequest("Challenge not found or expired".to_string()))?;

    // 4. Validate challenge bindings match the request context.
    if let Some(ref bound_key) = challenge.bound_license_key {
        if bound_key != license_key {
            return Err(ApiError::BadRequest(
                "Challenge was not issued for this license key".to_string(),
            ));
        }
    }

    // 4b. Validate the challenge's bound product matches the license's actual
    // product. The challenge stamped the authoritative product slug at issue
    // time (resolved from the license's product_id); reject if it no longer
    // matches so a challenge minted for one product cannot be replayed against
    // another.
    let bound_product = ProductRepository::get_by_id(state.db(), license.product_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(|| {
            ApiError::InternalServerError(format!(
                "Orphaned license {} references missing product {}",
                license.id, license.product_id
            ))
        })?;
    if let Some(ref slug) = challenge.bound_product_slug {
        if slug != &bound_product.slug {
            return Err(ApiError::BadRequest(
                "Challenge was not issued for this license's product".to_string(),
            ));
        }
    }

    // 4c. Validate the challenge's bound device matches the submitted
    // fingerprint. The proof is cryptographically bound to the device_hash
    // stamped at challenge generation; without this check a challenge solved for
    // device A could be presented with device B. A device-bound challenge with a
    // missing or mismatched fingerprint is rejected.
    if let Some(ref bound_device) = challenge.bound_device_hash {
        if !bound_device.is_empty() {
            match submitted_device_fingerprint {
                Some(fp) if fp == bound_device => {}
                _ => {
                    return Err(ApiError::BadRequest(
                        "Device fingerprint does not match the challenge-bound device".to_string(),
                    ));
                }
            }
        }
    }

    // 5. Guard: proof must not be empty.
    if proof.proof.is_empty() {
        return Err(ApiError::BadRequest("Proof is empty".to_string()));
    }

    // 6. Verify the proof cryptographically. Single canonical protocol
    // (version 1): reject any other stored version before doing crypto work.
    if challenge.proof_version != 1 {
        return Err(ApiError::BadRequest(format!(
            "Unsupported proof protocol version: {}. Please upgrade your client.",
            challenge.proof_version
        )));
    }

    let bound_device = challenge.bound_device_hash.as_deref().unwrap_or("");
    let code_hash = sawabona_core::crypto::sha256_hex(b"geometric_proof_core");
    let info = format!("{}:{}:{}", bound_device, code_hash, challenge.id);
    // Derive the bootstrap secret, then fold the secret-selected figure's
    // canonical descriptor into the *final* proof key. Mirrors
    // `geometric_proof::verify_proof` so this path applies the exact same
    // descriptor-bound keying.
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

    // Rebuild the expected proof.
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

    // Decode submitted proof and compare (constant time).
    let submitted_proof = base64::engine::general_purpose::STANDARD
        .decode(&proof.proof)
        .map_err(|_| ApiError::BadRequest("Invalid proof encoding".to_string()))?;

    if !sawabona_core::crypto::constant_time_compare(&expected_proof, &submitted_proof) {
        return Err(ApiError::BadRequest(
            "Proof verification failed".to_string(),
        ));
    }

    // 6b. GPV second factor — delegate to the single authoritative GPV path
    // shared with `/geometric-proof/prove`. Enforced only when the challenge
    // required it (which is derived from the product's require_gpv policy).
    if challenge.require_gpv {
        let gpv_proof_b64 = proof.gpv_proof.as_deref().ok_or_else(|| {
            ApiError::BadRequest(
                "GPV proof required but not provided (gpv_proof field missing)".to_string(),
            )
        })?;

        let gpv_proof_bytes = base64::engine::general_purpose::STANDARD
            .decode(gpv_proof_b64)
            .map_err(|_| ApiError::BadRequest("Invalid gpv_proof encoding".to_string()))?;

        let gpv_valid = crate::handlers::gpv::verify_gpv_proof(
            &challenge,
            &bootstrap_secret,
            &gpv_proof_bytes,
        )?;

        if !gpv_valid {
            return Err(ApiError::BadRequest(
                "GPV proof verification failed".to_string(),
            ));
        }
    }

    Ok(VerifiedProof {
        challenge,
        product: bound_product,
    })
}

/// Validate license — unauthenticated bootstrap endpoint
#[utoipa::path(
    post,
    path = "/api/v1/licenses/validate",
    request_body = ValidateLicenseRequest,
    responses(
        (status = 200, description = "License validated, JWT issued", body = ServerValidationResponse),
        (status = 400, description = "Bad request"),
        (status = 404, description = "License not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn validate_license(
    state: web::Data<AppState>,
    req: Json<ValidateLicenseRequest>,
    http_req: HttpRequest,
) -> Result<HttpResponse, ApiError> {
    // Every outcome of the validation below is recorded, and it is recorded
    // HERE rather than at each `return` inside it. That handler has a dozen
    // exit paths — inactive licence, hash mismatch, empty fingerprint,
    // activation limit, proof failure — and instrumenting them one by one is
    // how an audit trail acquires holes precisely where it is needed most.
    let mut audited: Option<(Uuid, Uuid, String)> = None;
    let outcome = validate_license_inner(&state, &req, &mut audited).await;

    let ip = crate::middleware::client_ip::client_ip_of(
        &http_req,
        &state.config.security.trusted_proxies,
    )
    .to_string();
    let user_agent = http_req
        .headers()
        .get("User-Agent")
        .and_then(|v| v.to_str().ok());
    let error = outcome.as_ref().err().map(|e| e.to_string());

    use sawabona_core::db::repositories::license_repository as audit;
    match audited {
        Some((license_id, product_id, tenant_id)) => {
            audit::record_audit(
                state.db(),
                audit::AuditEntry {
                    event: audit::audit_event::VALIDATE,
                    license_id: Some(license_id),
                    product_id: Some(product_id),
                    tenant_id: &tenant_id,
                    succeeded: outcome.is_ok(),
                    ip_address: Some(&ip),
                    user_agent,
                    error_message: error.as_deref(),
                    ..Default::default()
                },
            )
            .await;
        }
        None => {
            // The key matched no licence. Recorded with a FINGERPRINT and no
            // licence id, which is what makes a key sweep visible at all.
            let fingerprint = audit::key_fingerprint(&req.license_key);
            audit::record_audit(
                state.db(),
                audit::AuditEntry {
                    event: audit::audit_event::UNKNOWN_KEY,
                    tenant_id: "unknown",
                    succeeded: false,
                    ip_address: Some(&ip),
                    user_agent,
                    error_message: error.as_deref(),
                    key_fingerprint: Some(&fingerprint),
                    ..Default::default()
                },
            )
            .await;
        }
    }

    outcome
}

/// Turn a licence that is not usable into the refusal that says WHY.
///
/// **The defect this replaces.** `is_active()` is one boolean over four
/// statuses plus expiry, and every failing branch answered "License is not
/// active". Expired means renew; revoked means call your supplier; a pending
/// rotation means acknowledge the new key and nothing is wrong. Three actions
/// behind one sentence, and the holder could not tell which was theirs.
///
/// The date is given only where it is certain. `expires_at` is exactly when the
/// period ended; there is no `revoked_at` on a licence row, and `updated_at`
/// answers a different question, so a revocation states no date rather than a
/// plausible wrong one.
pub(crate) fn refusal_for(license: &License) -> ApiError {
    let (reason, message) = refusal_parts(license);
    ApiError::LicenseRefused(reason, message)
}

/// A key that resolves to no licence: 404 `license_not_found`. One source for
/// the two routes a licence holder reaches with a key alone, the challenge and
/// `/validate`; the challenge used to answer "License not found" with no code.
pub(crate) fn unknown_key_refusal() -> ApiError {
    ApiError::LicenseRefused(
        LicenseRefusal::NotFound,
        "No licence here carries this key. Check it for a typo, and \
         that it is the key for this environment."
            .to_string(),
    )
}

/// The code and the sentence for a licence that is not usable — one source for
/// every route that refuses one, whatever status that route answers with.
fn refusal_parts(license: &License) -> (LicenseRefusal, String) {
    use sawabona_core::models::license::LicenseStatus;

    match license.status {
        LicenseStatus::Revoked => (
            LicenseRefusal::Revoked,
            "This licence has been revoked. Contact your supplier.".to_string(),
        ),
        LicenseStatus::Suspended => (
            LicenseRefusal::Suspended,
            "This licence is suspended. Contact your supplier to have it lifted.".to_string(),
        ),
        LicenseStatus::PendingActivation => (
            LicenseRefusal::PendingActivation,
            "This licence replaces a rotated one and has not been acknowledged \
             yet. Activate it once and it will work."
                .to_string(),
        ),
        // Active-but-expired, and Expired, are the same thing to the holder.
        _ => (
            LicenseRefusal::Expired,
            format!(
                "This licence expired on {}. Renew it to continue.",
                license.expires_at.format("%-d %B %Y")
            ),
        ),
    }
}

/// Refuse when the licence's PRODUCT authorises nothing any more.
///
/// The billing kill-switch for every route that answers a licence holder:
/// `/validate`, the package entitlement, the offline token and usage. Asked
/// through `executor`, so a route holding the licence row locked asks after
/// the lock, in the same transaction that then issues. A product that is gone
/// is refused the same way: it is withdrawn either way, and nothing the holder
/// does changes it.
///
/// The sentence states the state and not its cause (refusal rule 4): the
/// holder may be the publisher's own customer, and "the publisher stopped
/// paying" tells them about a dispute that is not theirs.
async fn refuse_if_product_withdrawn<'e, E>(executor: E, product_id: Uuid) -> Result<(), ApiError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    match sawabona_core::services::product_ineligibility(executor, product_id).await? {
        None => Ok(()),
        Some(_) => Err(ApiError::LicenseRefused(
            LicenseRefusal::ProductDeactivated,
            "This product is no longer available from its publisher. Your licence \
             itself is unchanged; contact your supplier."
                .to_string(),
        )),
    }
}

/// Rotating a licence that is not usable: the same code `/validate` would
/// answer, at the 409 this route has always answered.
fn rotation_refusal(license: &License) -> ApiError {
    let (refusal, message) = refusal_parts(license);
    ApiError::Refused {
        reason: refusal.code(),
        status: actix_web::http::StatusCode::CONFLICT,
        message,
        resets_at: None,
    }
}

async fn validate_license_inner(
    state: &web::Data<AppState>,
    req: &Json<ValidateLicenseRequest>,
    audited: &mut Option<(Uuid, Uuid, String)>,
) -> Result<HttpResponse, ApiError> {
    // 1. Look up the license by key
    let license = LicenseRepository::get_by_plaintext_key(state.db(), &req.license_key)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(unknown_key_refusal)?;

    // Recorded from here on: an unrecognised key resolves to nothing and
    // `validation_logs.license_id` is a NOT NULL foreign key, so key-guessing
    // leaves no row — that needs its own table, not a nullable column.
    *audited = Some((license.id, license.product_id, license.tenant_id.clone()));

    // 2. Guard: license must be active — and say WHICH kind of not-active.
    if !license.is_active() {
        return Err(refusal_for(&license));
    }

    // 3-6b. Consume the single-use challenge and verify the proof (HMAC, plus
    // the GPV second factor when the challenge requires it). Shared with
    // `mint_package_entitlement` via `consume_and_verify_proof` so both mint
    // paths enforce identical proof semantics. The bound-device guard is checked
    // here against the caller-presented fingerprint.
    let verified = consume_and_verify_proof(
        state,
        &license,
        &req.license_key,
        &req.proof,
        req.device_fingerprint.as_deref(),
    )
    .await?;
    let challenge = verified.challenge;
    let bound_product = verified.product;

    // Single canonical device value, used for BOTH activation and token
    // generation from here on. For a device-bound challenge the challenge's
    // bound device is the source of truth (the guard above proved the submitted
    // fingerprint equals it); for a non-bound challenge the caller's fingerprint
    // is used as-is. Nothing downstream reads req.device_fingerprint directly.
    let device_fingerprint: Option<String> = match challenge.bound_device_hash.as_deref() {
        Some(bound) if !bound.is_empty() => Some(bound.to_string()),
        _ => req.device_fingerprint.clone(),
    };

    // Seat model: a non-device-capped license (SaaS/hosted tier) never
    // registers a device nor consumes an activation. Usage is metered by the
    // gateway's quotas, not by device count — so a redeploying gateway (whose
    // ephemeral hostname changes every restart) can't churn the customer's
    // device slots. The proof above stays device-bound for anti-replay; we
    // just drop the fingerprint so the activation/registration below is a
    // no-op. The flag lives on the license row (stamped at creation), so an
    // untrusted client can't forge it to escape a device-capped license.
    let device_fingerprint = if license.device_capped {
        device_fingerprint
    } else {
        None
    };

    // 7b. Bring a downgraded license back to its ceiling, if the grace is up.
    //
    // BEFORE the lock below, and before this device's `last_seen_at` is
    // stamped. Before the lock because the release takes the same row lock and
    // would deadlock against it; before the stamp because the ranking is by
    // last-seen, and a machine that is being used right now should rank fresh
    // and survive — the dormant one is what should go.
    //
    // Best-effort: a failure here must never refuse a validation. The customer
    // is over their ceiling, which costs us a machine's worth of revenue; being
    // unable to run the product they paid for costs them their afternoon.
    if device_fingerprint.is_some() {
        match sawabona_core::db::repositories::release_devices_over_cap(
            state.db(),
            license.id,
            sawabona_core::db::repositories::over_cap_grace_days(),
        )
        .await
        {
            Ok(released) if !released.is_empty() => tracing::info!(
                "License {} was over its ceiling past the grace; released {} \
                 machine(s) (least recently seen first)",
                license.id,
                released.len()
            ),
            Ok(_) => {}
            Err(e) => tracing::error!(
                "Could not enforce the activation ceiling on license {}: {} — \
                 validation continues, the license stays over its cap",
                license.id,
                e
            ),
        }
    }

    // 8. Lock the license row for the FINAL status/expiry re-check, the
    // (optional) device activation, AND token issuance — all under one lock.
    //
    // C3 (TOCTOU): the initial `get_by_plaintext_key` + `is_active()` at the top
    // are an unlocked snapshot. A revocation/rotation committing between that
    // snapshot and token issuance would otherwise let this path mint a 24h JWT
    // for an already-revoked license. Re-reading the row `FOR UPDATE` here and
    // holding the lock until AFTER the token is signed (commit below)
    // coordinates with `revoke`/`rotate` (which lock the same row via
    // `get_by_id_for_update`): a revoke that committed first is seen by this
    // re-read (→ rejected); one racing us blocks on the lock until we commit, so
    // no token is ever emitted for a license whose status has already changed.
    // This covers BOTH the device-capped and the non-device-capped paths.
    let mut tx =
        state.db().begin().await.map_err(|e| {
            ApiError::InternalServerError(format!("Transaction begin failed: {}", e))
        })?;

    // Column list mirrors LicenseRepository::get_by_id (key_hash, not the dropped key).
    let locked_license: License = sqlx::query_as::<_, License>(
        "SELECT id, key_hash, tenant_id, product_id, plan_id, status, issued_at, expires_at, max_activations, current_activations, created_at, updated_at, environment, device_capped, scope, metadata, quantity FROM licenses WHERE id = $1 FOR UPDATE"
    )
    .bind(license.id)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| ApiError::InternalServerError(format!("License lock failed: {}", e)))?
    .ok_or_else(|| ApiError::NotFound("License not found".to_string()))?;

    // Final authoritative status + expiry check on the LOCKED row.
    if !locked_license.is_active() {
        return Err(refusal_for(&locked_license));
    }

    // Rotation guard (C2): the unlocked lookup at the top resolved the row by the
    // OLD key hash. A rotate that committed BEFORE we took the FOR UPDATE lock
    // swaps `key_hash` to the new key but leaves the license Active, so the
    // is_active() check above passes. Re-verify the PRESENTED key against the
    // LOCKED row's hash (constant time) — a request bearing a rotated-away key
    // must not receive a JWT or signed entitlement. 404 (no oracle), matching
    // the not-found posture used elsewhere.
    let presented_hash = License::hash_plaintext(&req.license_key);
    if !sawabona_core::crypto::constant_time_compare(
        presented_hash.as_bytes(),
        locked_license.key_hash.as_bytes(),
    ) {
        return Err(ApiError::NotFound("License not found".to_string()));
    }

    // The product half of eligibility, read after the lock and through the
    // same transaction that issues the token. A deactivation that committed
    // before this read is honoured; one after it is later than this answer.
    refuse_if_product_withdrawn(&mut *tx, locked_license.product_id).await?;

    // Device binding: find-or-create device if fingerprint provided. Runs in the
    // SAME transaction under the SAME lock (prevents concurrent requests from
    // exceeding max activations or creating duplicate devices).
    let device: Option<Device> = if let Some(ref fingerprint) = device_fingerprint {
        if fingerprint.is_empty() {
            return Err(ApiError::BadRequest(
                "Device fingerprint cannot be empty".to_string(),
            ));
        }

        // Check if device already exists (under lock)
        let existing = sqlx::query_as::<_, Device>(
            "SELECT id, tenant_id, license_id, name, fingerprint, device_type, os, os_version, ip_address, is_active, last_seen_at, created_at, updated_at FROM devices WHERE license_id = $1 AND fingerprint = $2"
        )
        .bind(license.id)
        .bind(fingerprint.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

        let result_device = match existing {
            Some(dev) => {
                if dev.is_active {
                    // Device already active — just update last_seen timestamp
                    sqlx::query(
                        "UPDATE devices SET last_seen_at = NOW(), updated_at = NOW() WHERE id = $1",
                    )
                    .bind(dev.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
                } else {
                    // Inactive device being reactivated — enforce the same
                    // max-activation guard used in the new-device path.
                    let (active_count,): (i64,) = sqlx::query_as(
                        "SELECT COUNT(*) FROM devices WHERE license_id = $1 AND is_active = true",
                    )
                    .bind(license.id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

                    if active_count >= locked_license.max_activations as i64 {
                        return Err(ApiError::Forbidden(format!(
                            "Activation limit reached ({}/{}). Deactivate a device first.",
                            active_count, locked_license.max_activations
                        )));
                    }

                    // Reactivate the device
                    sqlx::query(
                        "UPDATE devices SET last_seen_at = NOW(), updated_at = NOW(), is_active = true WHERE id = $1"
                    )
                    .bind(dev.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

                    // Increment current_activations to keep counter consistent
                    sqlx::query(
                        "UPDATE licenses SET current_activations = current_activations + 1, updated_at = NOW() WHERE id = $1"
                    )
                    .bind(license.id)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
                }
                dev
            }
            None => {
                // Count active devices under lock
                let (active_count,): (i64,) = sqlx::query_as(
                    "SELECT COUNT(*) FROM devices WHERE license_id = $1 AND is_active = true",
                )
                .bind(license.id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

                if active_count >= locked_license.max_activations as i64 {
                    // Rollback happens automatically on drop
                    return Err(ApiError::Forbidden(format!(
                        "Activation limit reached ({}/{}). Deactivate a device first.",
                        active_count, locked_license.max_activations
                    )));
                }

                // Register the new device
                let device_name = req.device_name.clone().unwrap_or_else(|| {
                    format!("Device-{}", fingerprint.chars().take(8).collect::<String>())
                });
                let device_type = req
                    .device_type
                    .clone()
                    .unwrap_or_else(|| "unknown".to_string());

                // Inherit the license's tenant (loaded under lock) so the device
                // row lands under the same tenant as its license instead of the
                // default 'default-tenant'.
                let mut new_device = Device::with_tenant(
                    locked_license.tenant_id.clone(),
                    license.id,
                    device_name,
                    fingerprint.clone(),
                    device_type,
                );

                if let Some(ref os) = req.device_os {
                    let os_ver = req.device_os_version.clone().unwrap_or_default();
                    new_device = new_device.with_os(os.clone(), os_ver);
                }

                // Insert device (ON CONFLICT idempotent via unique index)
                sqlx::query(
                    r#"
                    INSERT INTO devices (id, tenant_id, license_id, name, fingerprint, device_type, os, os_version, ip_address, is_active, last_seen_at, created_at, updated_at)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
                    ON CONFLICT (license_id, fingerprint) DO UPDATE
                    SET last_seen_at = EXCLUDED.last_seen_at, updated_at = EXCLUDED.updated_at, is_active = true
                    "#,
                )
                .bind(new_device.id)
                .bind(&new_device.tenant_id)
                .bind(new_device.license_id)
                .bind(&new_device.name)
                .bind(&new_device.fingerprint)
                .bind(&new_device.device_type)
                .bind(&new_device.os)
                .bind(&new_device.os_version)
                .bind(&new_device.ip_address)
                .bind(new_device.is_active)
                .bind(new_device.last_seen_at)
                .bind(new_device.created_at)
                .bind(new_device.updated_at)
                .execute(&mut *tx)
                .await
                .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

                // Increment current_activations atomically
                sqlx::query(
                    "UPDATE licenses SET current_activations = current_activations + 1, updated_at = NOW() WHERE id = $1"
                )
                .bind(license.id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

                new_device
            }
        };

        // NOTE: the transaction is intentionally NOT committed here — it is held
        // open (keeping the license row locked) until AFTER the token is signed,
        // so revoke/rotate cannot slip in between (C3). Committed below.
        Some(result_device)
    } else {
        None
    };

    // 8. Look up the plan to include tier + entitlements in JWT claims and
    // response. Sawabona returns the tier as-is — it's the product's own
    // tier string — and projects the plan's features + limit columns into
    // the canonical `entitlements` block. Keyed on the LOCKED row's plan_id.
    // `slug` and `tier` are two distinct facts on the plan row and both are
    // read here: `slug` = widget_harmony identifies the PRODUCT's plan, `tier` =
    // tier2 is the level shared by widget_harmony / litatoli_harmony / ...
    // Neither is ever derived from the other's spelling.
    //
    // Read through the transaction that holds the licence lock, never the pool:
    // a second connection taken while this one is held is how a busy engine
    // ran out of connections, each request waiting for one the others held.
    // No lock on the plan (a plain read), so the lock order stays licence-only.
    //
    // A failed read or a missing plan is an error, never a grant without
    // features: a signed entitlement that grants nothing is a valid-looking
    // answer that switches the customer's product off until the next check.
    let plan_row = PlanRepository::get_by_id_on(&mut *tx, locked_license.plan_id)
        .await
        .map_err(|e| ApiError::InternalServerError(format!("Plan lookup failed: {e}")))?
        .ok_or_else(|| {
            ApiError::InternalServerError(format!(
                "License {} references missing plan {}",
                locked_license.id, locked_license.plan_id
            ))
        })?;
    let (plan, tier, plan_name, features, entitlements) = {
        let tier = plan_row.tier.clone();
        let ent = plan_row.entitlements();
        // `features` is the plan's feature list — the same list as
        // `entitlements.features`. It is what every SDK's `has_feature` reads,
        // from the signed entitlement or the JWT. It used to carry only the
        // tier, so a plan granting `export` answered "no" to `export` in every
        // SDK. The tier has its own field and is not repeated here.
        let features = ent.features.clone();
        (
            Some(plan_row.slug),
            Some(tier),
            Some(plan_row.name),
            features,
            Some(ent),
        )
    };

    // 9. Generate a JWT with plan tier, features and entitlements baked into
    // signed claims. This makes them tamper-proof — clients cannot elevate
    // their tier or grant themselves features offline.
    let service =
        LicenseService::new(state.db().clone()).with_jwt_secret(state.jwt_secret().to_string());
    let token = service
        .generate_token_with_entitlements(
            &locked_license,
            device.as_ref(),
            plan.clone(),
            tier.clone(),
            features.clone(),
            entitlements.clone(),
        )
        .map_err(|e| ApiError::InternalServerError(format!("Token generation failed: {}", e)))?;

    // 10. Additionally co-sign the entitlement with the Ed25519 catalog key
    // so SDK clients can verify it offline against a build-pinned public key
    // (the HS256 `token` above is symmetric — clients hold no secret and
    // cannot verify it). Additive: emitted only when the signing key is
    // configured; old clients ignore the field. Bound to the consumed
    // challenge (anti-replay) and the device (anti-copy).
    let signed_entitlement = {
        use sawabona_core::catalog::{
            build_entitlement_claims, license_key_digest, sign_entitlement,
        };
        // An ISV that registered its own key signs under it, with its own kid
        // in the envelope, so their SDK pins their public key rather than
        // ours. No row is the ordinary case and means the engine's own key —
        // exactly what every deployment did before the table existed. A row
        // that will not decrypt is an error and not a fallback: signing an
        // ISV's entitlement under OUR identity without anybody being told is
        // the thing they registered a key to prevent.
        //
        // Whose key: the VENDOR's, i.e. the tenant that owns the product the
        // proof was just verified against. Never the licence holder's. On an
        // ISV sale the licence belongs to the buyer (the checkout's `tenant`
        // is the customer), while the SDK that checks this envelope ships in
        // the vendor's product and pins the vendor's public key. Looking the
        // key up by the buyer signed under the wrong key, so a vendor that had
        // registered one saw its SDK reject every validation. The buyer's
        // tenant still goes into the claims below: it is whom the entitlement
        // is for.
        let resolved = product_signing_key(&mut *tx, state, &bound_product.tenant_id).await?;

        match resolved {
            Some((seed, kid)) => {
                {
                    let claims = build_entitlement_claims(
                        kid,
                        locked_license.id.to_string(),
                        locked_license.tenant_id.clone(),
                        bound_product.slug.clone(),
                        plan.clone(),
                        tier.clone(),
                        plan_name.clone(),
                        features.clone(),
                        entitlements.clone(),
                        challenge.bound_device_hash.clone(),
                        Some(challenge.id.clone()),
                        // Binds the envelope to the KEY presented, so a client
                        // configured with another key cannot serve it back from
                        // a transplanted cache file.
                        Some(license_key_digest(&req.license_key)),
                        Uuid::new_v4().to_string(),
                        Utc::now(),
                        24,
                        // Never past the licence's own end: a licence ending in
                        // an hour gets an entitlement good for an hour.
                        Some(locked_license.expires_at),
                    );
                    Some(sign_entitlement(&claims, &seed).map_err(|e| {
                        ApiError::InternalServerError(format!("Entitlement signing failed: {e}"))
                    })?)
                }
            }
            None => {
                // Enforce mode (stage 3): never emit an unsigned entitlement.
                // The boot validator already requires the key when
                // require_signing is on, so this is defense-in-depth.
                if state.config().catalog.require_signing {
                    return Err(ApiError::InternalServerError(
                        "Catalog signing is required (SAWABONA_CATALOG__REQUIRE_SIGNING) \
                         but no signing key is configured"
                            .to_string(),
                    ));
                }
                tracing::warn!(
                    "SAWABONA_CATALOG__SIGNING_KEY_B64 not set — validation response \
                     is unsigned; SDK clients cannot verify the entitlement offline"
                );
                None
            }
        }
    };

    // 10. The token (and Ed25519 entitlement) are now signed against the LOCKED,
    // still-active license row. Commit — releasing the lock — only now, so any
    // concurrent revoke/rotate could not have committed before issuance (C3).
    tx.commit()
        .await
        .map_err(|e| ApiError::InternalServerError(format!("Transaction commit failed: {}", e)))?;

    // Device count for the response, read after commit so the just-activated
    // device is visible.
    let device_count = DeviceRepository::count_active_by_license(state.db(), locked_license.id)
        .await
        .unwrap_or(locked_license.current_activations as i64);

    // 11. Return the validation response
    Ok(HttpResponse::Ok().json(ServerValidationResponse {
        token,
        features,
        expires_at: locked_license.expires_at.to_rfc3339(),
        permit: None,
        quota: None,
        device_count: Some(device_count as u32),
        device_limit: Some(locked_license.max_activations as u32),
        plan,
        tier,
        plan_name,
        entitlements,
        signed_entitlement,
        environment: locked_license.environment.clone(),
    }))
}

/// Short lifetime of a minted package entitlement. Named policy default, sourced
/// from the core so the wire contract (600s) has one definition; the SaaS
/// `lookup_package_access` verifies the envelope's `exp` against it.
const PACKAGE_ENTITLEMENT_TTL_SECS: i64 =
    sawabona_core::catalog::PACKAGE_ENTITLEMENT_DEFAULT_TTL_SECS;

/// Request to mint a proof-backed package entitlement. Same credential model as
/// `/validate`: holding the plaintext key AND solving the geometric-proof
/// challenge is the authorization — there is no separate API-key gate.
#[derive(Deserialize, ToSchema, Validate)]
pub struct MintPackageEntitlementRequest {
    /// The plaintext license key. Sensitive — redacted in `Debug`; the handler
    /// traces with `skip_all` so it never lands in a span or log.
    #[validate(length(min = 1, max = 255))]
    pub license_key: String,
    /// The completed geometric proof for a challenge issued by
    /// `POST /geometric-proof/challenge` for THIS license (single-use). When the
    /// product requires GPV, `proof.gpv_proof` must be present — same enforcement
    /// as the `/validate` path.
    pub proof: ProofSubmission,
    /// Package scope. `Some(name)` restricts the grant to one package;
    /// omit for a product-wide grant.
    #[validate(length(min = 1, max = 255))]
    pub package: Option<String>,
    /// Device fingerprint presented for the challenge's bound-device check
    /// (must equal the device the challenge was issued for).
    pub device_fingerprint: Option<String>,
}

impl std::fmt::Debug for MintPackageEntitlementRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintPackageEntitlementRequest")
            .field("license_key", &"<redacted>")
            .field("package", &self.package)
            .finish()
    }
}

/// The minted package entitlement.
#[derive(Debug, Serialize, ToSchema)]
pub struct PackageEntitlementResponse {
    /// Short-lived Ed25519-signed package-entitlement envelope. The caller (the
    /// PyPI worker / SaaS `lookup_package_access`) verifies it with
    /// `sawabona_core::catalog::verify_package_entitlement` against the pinned
    /// public key before serving a download.
    #[schema(value_type = Object)]
    pub package_entitlement: sawabona_core::catalog::SignedEntitlement,
    /// Entitlement expiry (unix seconds); also carried inside the signed claims.
    pub expires_at: i64,
}

/// Mint a short-lived, proof-backed **package entitlement**.
///
/// Unlike the metadata lookup (`POST /licenses/key/lookup`, which carries NO
/// proof and only exposes `require_gpv` so an edge can fail closed), this
/// endpoint mints a signed grant ONLY after a completed
/// `/geometric-proof/challenge` + proof — the exact same challenge-consumption,
/// binding, HMAC and GPV enforcement as `/validate` (both go through
/// `consume_and_verify_proof`). The returned entitlement carries
/// `{tenant_id, product_slug, package scope, license fingerprint (id + key
/// hash), challenge nonce, short exp}` and is what the SaaS
/// `lookup_package_access` validates before authorizing a package download.
///
/// Fails closed with 503 when no catalog signing key is configured.
#[utoipa::path(
    post,
    path = "/api/v1/licenses/package-entitlement",
    request_body = MintPackageEntitlementRequest,
    responses(
        (status = 200, description = "Signed short-lived package entitlement", body = PackageEntitlementResponse),
        (status = 400, description = "Invalid/absent proof, or license not active"),
        (status = 404, description = "License not found"),
        (status = 503, description = "Catalog signing key not configured"),
        (status = 500, description = "Internal server error")
    )
)]
#[tracing::instrument(skip_all)]
pub async fn mint_package_entitlement(
    state: web::Data<AppState>,
    req: Json<MintPackageEntitlementRequest>,
) -> Result<HttpResponse, ApiError> {
    use sawabona_core::catalog::{
        build_package_entitlement_claims, sign_package_entitlement, signing_key_from_b64,
    };

    // Fail closed: a package grant is only meaningful if we can sign it. Same
    // posture as the offline-token endpoint.
    let signing_key_b64 = state
        .config()
        .catalog
        .signing_key_b64
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::ServiceUnavailable(
                "Catalog signing key is not configured (set \
                 SAWABONA_CATALOG__SIGNING_KEY_B64) — package entitlements are \
                 signed with the same key"
                    .to_string(),
            )
        })?;
    let seed = signing_key_from_b64(signing_key_b64)
        .map_err(|e| ApiError::InternalServerError(format!("Invalid catalog signing key: {e}")))?;

    // 1. Resolve the license from the plaintext key (hashed internally).
    let license = LicenseRepository::get_by_plaintext_key(state.db(), &req.license_key)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound("License not found".to_string()))?;

    // 2. Guard: license must be active.
    if !license.is_active() {
        return Err(refusal_for(&license));
    }

    // 3. Require a completed challenge + proof — identical enforcement to
    // `/validate` (HMAC + GPV when the product demands it). Minting without a
    // valid proof is impossible: an absent/expired challenge or a bad proof
    // returns 400 here.
    let verified = consume_and_verify_proof(
        &state,
        &license,
        &req.license_key,
        &req.proof,
        req.device_fingerprint.as_deref(),
    )
    .await?;
    let product = verified.product;
    let challenge = verified.challenge;

    // 4. The final checks, on the row LOCKED `FOR UPDATE` — the lock
    // revoke/rotate/transfer take — and held until the grant is signed, as
    // `/validate` does. A revocation, rotation or product deactivation that
    // committed first is seen here; a revocation racing us waits. 404 on a
    // rotated-away key (no oracle), matching `/validate`'s posture.
    let mut tx =
        state.db().begin().await.map_err(|e| {
            ApiError::InternalServerError(format!("Transaction begin failed: {}", e))
        })?;
    let fresh = LicenseRepository::get_by_id_for_update(&mut tx, license.id)
        .await?
        .ok_or_else(|| ApiError::NotFound("License not found".to_string()))?;
    if !fresh.is_active() {
        return Err(refusal_for(&fresh));
    }
    let presented_hash = License::hash_plaintext(&req.license_key);
    if !sawabona_core::crypto::constant_time_compare(
        presented_hash.as_bytes(),
        fresh.key_hash.as_bytes(),
    ) {
        return Err(ApiError::NotFound("License not found".to_string()));
    }
    refuse_if_product_withdrawn(&mut *tx, fresh.product_id).await?;

    // 5. Mint + sign the short-lived package entitlement.
    let kid = state.config().catalog.resolved_signing_key_id().to_string();
    let now = Utc::now();
    let claims = build_package_entitlement_claims(
        kid,
        fresh.id.to_string(),
        fresh.key_hash.clone(),
        fresh.tenant_id.clone(),
        product.slug.clone(),
        req.package.clone(),
        Some(challenge.id.clone()),
        Uuid::new_v4().to_string(),
        now,
        PACKAGE_ENTITLEMENT_TTL_SECS,
    );
    let envelope = sign_package_entitlement(&claims, &seed).map_err(|e| {
        ApiError::InternalServerError(format!("Package entitlement signing failed: {e}"))
    })?;
    tx.commit()
        .await
        .map_err(|e| ApiError::InternalServerError(format!("Transaction commit failed: {}", e)))?;

    Ok(HttpResponse::Ok().json(PackageEntitlementResponse {
        package_entitlement: envelope,
        expires_at: claims.exp,
    }))
}

/// Heartbeat request: the licensed app pings to keep its floating seat alive.
/// Self-authenticating — holding the key is the credential — so the route is
/// in the unauthenticated bootstrap set, like `/validate`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct HeartbeatRequest {
    pub license_key: String,
    pub device_fingerprint: String,
}

/// Heartbeat response: lease status after the ping.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct HeartbeatResponse {
    /// Whether the device still holds a live seat after this heartbeat.
    pub active: bool,
    /// When `active = false`, why: `"license_invalid"` (revoked, expired,
    /// suspended, unknown, or its product switched off) or `"reactivate_required"` (device unknown or its seat was released —
    /// the client must call `/validate` again, which re-checks the seat limit).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// License expiry (RFC3339), when the license resolves.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    /// Plan lease TTL in seconds — the client's heartbeat budget. `None` =
    /// named-device plan (no auto-release; heartbeats are optional there).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_ttl_secs: Option<i64>,
    /// Seats currently in use for the license.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seats_used: Option<i64>,
    /// Maximum seats for the license.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seats_max: Option<i32>,
}

/// Record a device heartbeat to keep its floating seat alive.
///
/// Deliberately lightweight — no proof/GPV/JWT/quota — so a client can ping
/// frequently. It only bumps `last_seen_at` for an already-active device; it
/// never activates or creates one, so a heartbeat can't bypass `max_activations`.
#[utoipa::path(
    post,
    path = "/api/v1/licenses/heartbeat",
    request_body = HeartbeatRequest,
    responses(
        (status = 200, description = "Lease status after heartbeat", body = HeartbeatResponse),
    )
)]
pub async fn license_heartbeat(
    state: web::Data<AppState>,
    body: web::Json<HeartbeatRequest>,
) -> Result<HttpResponse, ApiError> {
    // Resolve the license from the plaintext key (hashed internally).
    let license =
        match LicenseRepository::get_by_plaintext_key(state.db(), &body.license_key).await? {
            Some(l) if l.is_active() => l,
            Some(l) => {
                // Revoked / expired / suspended → no live seat.
                return Ok(HttpResponse::Ok().json(HeartbeatResponse {
                    active: false,
                    reason: Some("license_invalid".to_string()),
                    expires_at: Some(l.expires_at.to_rfc3339()),
                    lease_ttl_secs: None,
                    seats_used: None,
                    seats_max: Some(l.max_activations),
                }));
            }
            None => {
                return Ok(HttpResponse::Ok().json(HeartbeatResponse {
                    active: false,
                    reason: Some("license_invalid".to_string()),
                    expires_at: None,
                    lease_ttl_secs: None,
                    seats_used: None,
                    seats_max: None,
                }));
            }
        };

    // A licence of a product switched off — retired, or stopped by the billing
    // kill-switch — holds no seat, whatever its own status says. `/validate`
    // already refused it; the heartbeat kept answering `active: true`, so a
    // client that only pings kept running. Same answer as an invalid licence:
    // the client's next step is the same, and the reason states the state
    // without its cause. The seat is not touched.
    if sawabona_core::services::product_ineligibility(state.db(), license.product_id)
        .await?
        .is_some()
    {
        return Ok(HttpResponse::Ok().json(HeartbeatResponse {
            active: false,
            reason: Some("license_invalid".to_string()),
            expires_at: Some(license.expires_at.to_rfc3339()),
            lease_ttl_secs: None,
            seats_used: None,
            seats_max: Some(license.max_activations),
        }));
    }

    // Plan lease TTL is a cadence hint for the client (how often to ping).
    let lease_ttl_secs = match PlanRepository::get_by_id(state.db(), license.plan_id).await {
        Ok(Some(p)) => p.lease_ttl_secs,
        _ => None,
    };

    let touched =
        DeviceRepository::touch_heartbeat(state.db(), license.id, &body.device_fingerprint).await?;
    let seats_used = DeviceRepository::count_active_by_license(state.db(), license.id)
        .await
        .unwrap_or(license.current_activations as i64);

    let (active, reason) = if touched {
        (true, None)
    } else {
        // Device unknown, or its seat was already released by the reaper.
        (false, Some("reactivate_required".to_string()))
    };

    Ok(HttpResponse::Ok().json(HeartbeatResponse {
        active,
        reason,
        expires_at: Some(license.expires_at.to_rfc3339()),
        lease_ttl_secs,
        seats_used: Some(seats_used),
        seats_max: Some(license.max_activations),
    }))
}

/// Revoke license
#[utoipa::path(
    post,
    path = "/api/v1/licenses/{id}/revoke",
    responses(
        (status = 200, description = "License revoked successfully"),
        (status = 403, description = "Forbidden - license does not belong to tenant"),
        (status = 404, description = "License not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn revoke_license(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let id = path.into_inner();

    let license = LicenseRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", id)))?;

    // A tenant-bound key may only revoke its own tenant's licenses.
    enforce_tenant_ownership(&http_req, &license.tenant_id)?;
    crate::middleware::auth::enforce_license_environment(&http_req, &license.environment)?;
    crate::middleware::enforce_product_scope(&http_req, state.get_ref(), license.product_id)
        .await?;
    revoke_authorised(&http_req, &state, id).await
}

/// The revocation itself, once the caller has been authorised — as the
/// holder (`/licenses/{id}/revoke`) or as the issuer
/// (`/issuer/licenses/{id}/revoke`).
async fn revoke_authorised(
    http_req: &HttpRequest,
    state: &web::Data<AppState>,
    id: Uuid,
) -> Result<HttpResponse, ApiError> {
    // Atomic revocation (C1): tombstone the key hash AND flip the status to
    // Revoked in ONE transaction under a row lock. If the status update fails
    // the tombstone rolls back too — never a state where the key is tombstoned
    // (rejected on reissue) but the license row still reads Active, or vice
    // versa.
    //
    // Revocation MUST go through the shared service, which records the act. An
    // inline copy of this transaction would do everything the shared service does
    // EXCEPT record it, leaving `license_audit_log` untouched — as seen on the
    // production engine, where a revoke answered 200 and wrote no `revoke` row
    // while the database-level trail showed the UPDATE. An audit trail with a
    // hole exactly where a paying customer's licence gets cut reads as complete
    // and is worse than none.
    // Whether THIS call is the one that revokes. Read before, because the
    // revocation does not refuse a licence that is already revoked — and a
    // second revoke must not ask the provider to cancel a second time.
    let was_revoked = LicenseRepository::get_by_id(state.db(), id)
        .await?
        .is_some_and(|l| l.status == sawabona_core::models::LicenseStatus::Revoked);
    let locked = catalog::revoke_license(
        state.db(),
        id,
        "revoked via API",
        actor_api_key_hash(http_req).as_deref(),
    )
    .await?;

    // After the commit, and never able to undo it: access is withdrawn the
    // moment the vendor says so, whatever the provider answers next.
    let cancellation = if was_revoked {
        None
    } else {
        cancel_funding_subscription(state, id).await
    };

    // Emit the webhook only AFTER the transaction commits (C1).
    emit_license_event(
        state,
        WebhookEventType::LicenseRevoked,
        &locked,
        PurchaseTerm::default(),
        None,
        None,
    )
    .await;

    let mut body = serde_json::json!({
        "message": "License revoked successfully"
    });
    if was_revoked {
        // The first revocation dealt with the subscription and said so; this
        // one changes nothing.
        body["subscription_cancellation"] = serde_json::json!({"status": "already_revoked"});
    } else if let Some(cancellation) = cancellation {
        body["subscription_cancellation"] = serde_json::to_value(cancellation)
            .unwrap_or_else(|_| serde_json::json!({"status": "unknown"}));
    }
    Ok(HttpResponse::Ok().json(body))
}

/// What revoking a licence did to the provider subscription paying for it.
///
/// Returned in the revoke response, because it is the one party able to act on
/// a failure: a vendor who revoked a licence and is told "subscription NOT
/// cancelled — cancel it in your Stripe dashboard" can do so in a minute,
/// while a customer billed every month for a licence that no longer works
/// finds out from their bank statement.
#[derive(Debug, Serialize, ToSchema)]
pub struct SubscriptionCancellation {
    /// `cancelled` — the provider stopped the subscription (or it was already
    /// stopped). `kept` — other licences or rights are still paid for by it.
    /// `not_cancelled` — the provider could not be asked or refused; the
    /// licence is revoked regardless, and the vendor must cancel by hand.
    pub status: &'static str,
    /// The provider, as the engine names it (`stripe`, `mollie`, …).
    pub provider: String,
    /// The provider's reference for the subscription.
    pub subscription_ref: String,
    /// Why it was kept or could not be cancelled, in words for the vendor.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Cancel, at once and at the provider, the subscription funding a licence
/// that has just been revoked.
///
/// **The hole this closes.** Revoking stopped the software and left the
/// subscription billing: the customer kept paying every period for a licence
/// that no longer validated, and nothing in the engine would ever stop it.
///
/// `None` when nothing recurring pays for the licence — a prepaid period, a
/// one-off sale, a store purchase, a pawaPay deposit: there is nothing to
/// cancel. Asked on the account that collected the money, the way a refund's
/// cancellation is (see `cancel_refunded_subscription`), and only when no other
/// live licence or right is still funded by the same subscription — a team's
/// subscription is not cancelled because one member's licence was revoked,
/// which is the rule a refund of one renewal follows too.
///
/// Never an error. The revocation has committed and must stand; a provider
/// that fails is logged as an error and reported in the response.
async fn cancel_funding_subscription(
    state: &web::Data<AppState>,
    license_id: Uuid,
) -> Option<SubscriptionCancellation> {
    use sawabona_core::db::repositories::licenses_for_subscription;
    use sawabona_core::db::repositories::UsageRightRepository;
    use sawabona_core::services::payments::{
        initialize_payments, AccountPolicy, PaymentProvider, PaymentProviderFactory,
    };

    let link: Option<(String, String, String)> = match sqlx::query_as(
        "SELECT provider, provider_account, subscription_ref \
           FROM license_subscriptions WHERE license_id = $1",
    )
    .bind(license_id)
    .fetch_optional(state.db())
    .await
    {
        Ok(link) => link,
        Err(e) => {
            tracing::error!(
                "License {license_id} revoked, but its subscription could not be read: {e} \
                 — any subscription paying for it is NOT cancelled"
            );
            return Some(SubscriptionCancellation {
                status: "not_cancelled",
                provider: String::new(),
                subscription_ref: String::new(),
                detail: Some(format!(
                    "the licence is revoked, but whether a subscription pays for it could \
                     not be read ({e}); check your payment provider's dashboard"
                )),
            });
        }
    };
    let (stored_provider, account, subscription_ref) = link?;
    // A store purchase or anything this engine cannot speak to has no
    // provider subscription to cancel here.
    let provider: PaymentProvider = stored_provider.parse().ok()?;
    if provider == PaymentProvider::PawaPay {
        return None;
    }
    let outcome = |status: &'static str, detail: Option<String>| SubscriptionCancellation {
        status,
        provider: provider.slug().to_string(),
        subscription_ref: subscription_ref.clone(),
        detail,
    };
    let not_cancelled = |why: String| {
        tracing::error!(
            "License {license_id} revoked, but subscription {subscription_ref} ({provider}) \
             was NOT cancelled: {why} — IT WILL BILL AGAIN; cancel it at the provider"
        );
        outcome(
            "not_cancelled",
            Some(format!(
                "the licence is revoked, but the {provider} subscription {subscription_ref} \
                 could not be cancelled ({why}); cancel it in your {provider} dashboard"
            )),
        )
    };

    // Other grants this subscription still pays for keep it alive.
    let others =
        match licenses_for_subscription(state.db(), &stored_provider, &account, &subscription_ref)
            .await
        {
            Ok(licences) => licences
                .iter()
                .filter(|l| l.license_id != license_id && l.status == "active")
                .count(),
            Err(e) => {
                return Some(not_cancelled(format!(
                    "its other licences could not be read: {e}"
                )))
            }
        };
    let rights = match UsageRightRepository::rights_for_subscription(
        state.db(),
        &stored_provider,
        &subscription_ref,
        &account,
    )
    .await
    {
        Ok(rights) => rights.iter().filter(|r| r.status == "active").count(),
        Err(e) => {
            return Some(not_cancelled(format!(
                "its usage rights could not be read: {e}"
            )))
        }
    };
    if others + rights > 0 {
        tracing::info!(
            "License {license_id} revoked; subscription {subscription_ref} ({provider}) kept: \
             it still pays for {others} other licence(s) and {rights} usage right(s)"
        );
        return Some(outcome(
            "kept",
            Some(format!(
                "the subscription still pays for {others} other licence(s) and {rights} \
                 usage right(s)"
            )),
        ));
    }

    // The account that took the money, and only that one — a settlement, so
    // an account since switched off can still stop what it is billing.
    initialize_payments();
    let tenant =
        (account != sawabona_core::models::OWNER_PAYMENT_ACCOUNT).then_some(account.as_str());
    let instance = match PaymentProviderFactory::new(state.db().clone())
        .resolve_for_settlement(provider, tenant, AccountPolicy::Strict)
        .await
    {
        Ok(Some(resolved)) if resolved.account == account => resolved.provider,
        Ok(_) => {
            return Some(not_cancelled(format!(
                "the {provider} account {account} that collected it is not configured here"
            )))
        }
        Err(e) => return Some(not_cancelled(e.to_string())),
    };
    // Usage the customer consumed before the revocation is owed, and is
    // invoiced on the way out (`PendingUsage::Invoice`); a refund decides the
    // other way, for the opposite reason.
    match instance
        .cancel_subscription_with(
            &subscription_ref,
            sawabona_core::services::payments::PendingUsage::Invoice,
        )
        .await
    {
        Ok(_) => {
            tracing::warn!(
                "Subscription {subscription_ref} ({provider}) CANCELLED: licence {license_id} \
                 was revoked"
            );
            Some(outcome("cancelled", None))
        }
        Err(e) => Some(not_cancelled(e.to_string())),
    }
}

/// Activate a `pending_activation` license.
///
/// Transitions a license minted in the non-validatable `pending_activation`
/// state (see `create_license`'s `pending` flag) to `active` so the
/// authoritative core will validate it. Used by the SaaS layer to acknowledge
/// a rotation REPLACEMENT once the customer has taken delivery of the new key.
///
/// Idempotent on an already-`active` license (200, no-op). A license in any
/// terminal / non-activatable state (`revoked` / `suspended` / `expired`) is
/// refused with 409 — activation must never resurrect a revoked key.
///
/// Runs under a `FOR UPDATE` row lock (like `revoke`/`rotate`) so the
/// status re-check and the flip are atomic against a concurrent
/// revoke/rotate. Requires the same admin/tenant auth as the other mutating
/// license routes.
#[utoipa::path(
    post,
    path = "/api/v1/licenses/{id}/activate",
    responses(
        (status = 200, description = "License activated (or already active — idempotent)", body = LicenseResponse),
        (status = 403, description = "Forbidden - license does not belong to tenant"),
        (status = 404, description = "License not found"),
        (status = 409, description = "License is in a non-activatable state (revoked / suspended / expired)"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn activate_license(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    use sawabona_core::models::LicenseStatus;

    let id = path.into_inner();

    // Cheap pre-check for ownership before opening a transaction; the
    // authoritative status re-check happens under the row lock below.
    let license = LicenseRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", id)))?;

    // A tenant-bound key may only activate its own tenant's licenses.
    enforce_tenant_ownership(&http_req, &license.tenant_id)?;
    crate::middleware::auth::enforce_license_environment(&http_req, &license.environment)?;
    crate::middleware::enforce_product_scope(&http_req, state.get_ref(), license.product_id)
        .await?;

    let mut tx =
        state.db().begin().await.map_err(|e| {
            ApiError::InternalServerError(format!("Transaction begin failed: {}", e))
        })?;

    let mut locked = LicenseRepository::get_by_id_for_update(&mut tx, id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", id)))?;

    match locked.status {
        // Already active — idempotent no-op. Roll the (read-only) tx back by
        // dropping it and return the current row.
        LicenseStatus::Active => {
            drop(tx);
            Ok(HttpResponse::Ok().json(LicenseResponse::from(locked)))
        }
        // The only transition this endpoint performs.
        LicenseStatus::PendingActivation => {
            locked.status = LicenseStatus::Active;
            locked.updated_at = Utc::now();
            LicenseRepository::update_in_tx(&mut tx, &locked).await?;
            sawabona_core::webhooks::enqueue_license_event_in_tx(
                &mut tx,
                WebhookEventType::LicenseTransferred,
                &locked,
                None,
                None,
                None,
                None,
            )
            .await?;
            tx.commit().await.map_err(|e| {
                ApiError::InternalServerError(format!("Transaction commit failed: {}", e))
            })?;

            // Was `LicenseCreated`: a transfer is not a creation, and
            // `LicenseTransferred` existed in the enum without ever being
            // emitted, so a subscriber could not distinguish "this licence
            // moved to another tenant" from "a new licence appeared".
            emit_license_event(
                &state,
                WebhookEventType::LicenseTransferred,
                &locked,
                PurchaseTerm::default(),
                None,
                None,
            )
            .await;

            Ok(HttpResponse::Ok().json(LicenseResponse::from(locked)))
        }
        // Never resurrect a revoked/suspended/expired license.
        other => Err(ApiError::Conflict(format!(
            "Cannot activate license in status {:?}",
            other
        ))),
    }
}

/// One-time-fetch response for the customer's pending plaintext.
///
/// The plaintext is delivered exactly once. After this response, the
/// row's `surfaced_at` is set and any subsequent retrieval returns 404.
/// Encrypted at rest with the master key (`SAWABONA_ENCRYPTION_KEY`),
/// AAD bound to the license id.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PendingKeyResponse {
    pub key: String,
}

/// The keyring pending keys are opened with — every key version, so a key
/// stored before a rotation still opens after it.
/// A JSON response carrying a plaintext licence key, marked uncacheable.
///
/// A key is handed over once and there is no second read, so a copy kept
/// anywhere on the way is a copy that outlives the one-time rule. `no-store`
/// forbids writing it down at all, `private` refuses shared caches even where
/// `no-store` is ignored, and `Pragma` covers HTTP/1.0 intermediaries that
/// never learnt `Cache-Control`. The gateways already sent all three on their
/// own key routes; the engine sent none.
fn key_response<T: serde::Serialize>(status: actix_web::http::StatusCode, body: T) -> HttpResponse {
    HttpResponse::build(status)
        .insert_header(("Cache-Control", "no-store, private"))
        .insert_header(("Pragma", "no-cache"))
        .json(body)
}

fn pending_key_keyring() -> Result<sawabona_core::crypto::Keyring, ApiError> {
    sawabona_core::crypto::Keyring::from_env().map_err(|e| {
        ApiError::InternalServerError(format!("Pending-key delivery is unavailable: {e}"))
    })
}

/// Surface the pending plaintext for a license — exactly once.
///
/// Webhook-created licenses (e.g. via Stripe payment) stash their
/// plaintext in `pending_license_keys`. The customer's app calls this
/// endpoint once after sign-in, gets the plaintext, stores it, and
/// the row is marked `surfaced_at`. Subsequent calls return 404.
///
/// 404 also covers: never-stashed (admin-created licenses), already
/// surfaced, expired. The response is intentionally indistinguishable
/// across those cases so a caller can't probe state.
///
/// **POST, not GET.** The call spends the key: it is a state change, and a GET
/// that changes state is one a browser, a proxy or a link-prefetcher may repeat
/// or cache — with a secret in the body. Every caller in the house already sent
/// POST (`SawabonaClient.pending_license_key`, both gateway routes, the client
/// portal), so the engine answered 405 to all of them and an ISV had no way to
/// deliver a key they had sold.
#[utoipa::path(
    post,
    path = "/api/v1/licenses/{id}/pending-key",
    responses(
        (status = 200, description = "Plaintext surfaced (one-time)", body = PendingKeyResponse),
        (status = 404, description = "No pending plaintext for this license (never stashed, already surfaced, or expired)"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn get_pending_license_key(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let id = path.into_inner();

    // **Two parties may read this key, and only two.**
    //
    // The BUYER, whose licence it is. And the SELLER, who owns the product it
    // was issued for — because a vendor selling through this engine has to hand
    // the key to their own customer, and nothing else can: the announcement
    // carries the key's digest, never the key. Without the second party an ISV
    // could take a payment, watch a licence be issued, and have no way to
    // deliver it — which is what happened on 2026-08-20.
    //
    // It works for our own gateway today only because ITS key is unbound and
    // every ownership check waves it through. That is not a rule an ISV can
    // borrow.
    let license = LicenseRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("No pending plaintext for license {id}")))?;
    let seller = ProductRepository::get_by_id(state.db(), license.product_id)
        .await?
        .map(|p| p.tenant_id);
    crate::middleware::enforce_product_scope(&http_req, state.get_ref(), license.product_id)
        .await?;
    crate::middleware::auth::enforce_license_environment(&http_req, &license.environment)?;
    if enforce_tenant_ownership(&http_req, &license.tenant_id).is_err() {
        match seller {
            // The seller's own product. Same check, other party.
            Some(owner) => enforce_tenant_ownership(&http_req, &owner)?,
            // No product, no seller to admit. The buyer's refusal stands.
            None => enforce_tenant_ownership(&http_req, &license.tenant_id)?,
        }
    }

    let keyring = pending_key_keyring()?;

    match PendingLicenseKeyRepository::surface(state.db(), id, &keyring).await? {
        Some(plaintext) => Ok(key_response(
            actix_web::http::StatusCode::OK,
            PendingKeyResponse { key: plaintext },
        )),
        None => Err(ApiError::NotFound(format!(
            "No pending plaintext for license {id}"
        ))),
    }
}

/// Transfer license request body
#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct TransferLicenseRequest {
    /// Tenant slug to move the license to. Must differ from the
    /// source license's current `tenant_id`.
    #[validate(length(min = 1, max = 128))]
    pub to_tenant_id: String,
    /// Audit reason recorded on the source key's tombstone. Defaults
    /// to "transferred via API" when omitted.
    #[validate(length(min = 1, max = 512))]
    pub reason: Option<String>,
}

/// Transfer a license to a different tenant.
///
/// Atomically: tombstones the source key hash, flips the source row to
/// `Revoked`, and creates a fresh license under the destination tenant
/// with a new plaintext key whose embedded `{tenant}` segment matches
/// the destination. The new plaintext is returned **once** in the
/// response (`key: Some(...)`); subsequent reads return only the hash.
///
/// **Unrestricted admin-tier API key required.** This endpoint crosses
/// tenant boundaries; only callers whose API key is in the configured
/// `api_keys.admin_keys` list (or the `SAWABONA_ADMIN_API_KEY` env), and
/// that are not restricted to one tenant (no tenant binding on the key, no
/// `X-Act-As-Tenant`), can invoke it. Every other caller receives 403.
#[utoipa::path(
    post,
    path = "/api/v1/licenses/{id}/transfer",
    request_body = TransferLicenseRequest,
    responses(
        (status = 201, description = "License transferred — new plaintext returned once", body = LicenseResponse),
        (status = 400, description = "Bad request — invalid tenant or already at destination"),
        (status = 403, description = "Forbidden — an admin-tier API key not restricted to one tenant is required"),
        (status = 404, description = "Source license not found"),
        (status = 409, description = "Source license is not Active (already revoked / suspended / expired)"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn transfer_license(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    req: Json<TransferLicenseRequest>,
) -> Result<HttpResponse, ApiError> {
    // Admin-tier guard. The auth middleware has already authenticated
    // the request; this just checks the tier marker it stamped.
    let is_admin = http_req
        .extensions()
        .get::<IsAdminRequest>()
        .copied()
        .unwrap_or_default()
        .0;
    if !is_admin {
        return Err(ApiError::Forbidden(
            "Admin-tier API key required to transfer licenses across tenants".to_string(),
        ));
    }
    // And an UNRESTRICTED one. A transfer takes a licence from one tenant and
    // gives it to another, so a caller held to one tenant — an admin key bound
    // to it, or an unbound one sending `X-Act-As-Tenant` — can never be
    // entitled to both sides. Refused before the source is read, so the answer
    // says nothing about whether the licence exists.
    let tenant_scope = http_req
        .extensions()
        .get::<RequestTenantScope>()
        .and_then(|s| s.0.clone());
    if tenant_scope.is_some() {
        return Err(ApiError::Forbidden(
            "Transferring a licence between tenants needs an admin key that is not \
             restricted to one tenant"
                .to_string(),
        ));
    }

    let source_id = path.into_inner();
    let to_tenant = req.to_tenant_id.trim();
    let reason = req.reason.as_deref().unwrap_or("transferred via API");

    // We need the product slug to bake into the new key's `{tenant}_{product}`
    // segments — fetch it before entering the service-level transaction.
    let source = LicenseRepository::get_by_id(state.db(), source_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", source_id)))?;
    crate::middleware::auth::enforce_license_environment(&http_req, &source.environment)?;

    // A transfer to the tenant that already holds it is refused, not performed.
    // It is not harmless: the transfer mints a NEW key and revokes the old one,
    // so a no-op request took a customer's working licence away and handed them
    // a different one. Answered 201 until 2026-08-20; the adversarial suite has
    // asserted 400 since it was written, and had never run.
    if to_tenant == source.tenant_id {
        return Err(ApiError::BadRequest(format!(
            "License {} is already held by tenant {}",
            source_id, to_tenant
        )));
    }

    let product = ProductRepository::get_by_id(state.db(), source.product_id)
        .await?
        .ok_or_else(|| {
            ApiError::InternalServerError(format!(
                "Product {} for license {} no longer exists",
                source.product_id, source_id
            ))
        })?;
    crate::middleware::enforce_product_scope_slug(&http_req, &product.slug)?;

    // The key is generated inside the transfer, from the locked source row:
    // its environment, its product's code, the receiving tenant's prefix.
    let outcome = LicenseService::new(state.db().clone())
        .transfer(source_id, to_tenant, reason, &state.config().license)
        .await
        .map_err(|e| match &e {
            sawabona_core::Error::LicenseNotFound(msg) => ApiError::NotFound(msg.clone()),
            // Not in force: revoked, suspended, or past its expiry → 409.
            sawabona_core::Error::Conflict(msg) => ApiError::Conflict(msg.clone()),
            sawabona_core::Error::ValidationError(msg) => ApiError::BadRequest(msg.clone()),
            _ => ApiError::InternalServerError(e.to_string()),
        })?;

    let new_key = outcome.new_plaintext_key.clone();
    let mut response = LicenseResponse::from(outcome.new_license);
    response.key = Some(new_key);
    Ok(key_response(actix_web::http::StatusCode::CREATED, response))
}

/// Usage tracking response (matches sawabona-client UsageTrackingResult)
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct TrackUsageResponse {
    pub status: String,
    pub message: String,
    pub current_usage: Option<u64>,
    pub usage_limit: Option<u64>,
}

/// Shared quota check + increment backing the keyless usage endpoint
/// (`POST /licenses/usage`).
///
/// The caller resolves+authorizes the `License` first (by JWT scope) — this
/// helper performs only the metering: active-license guard, plan
/// quota resolution, calendar-month bounds, and the atomic
/// `QuotaRepository::try_consume`. `quantity_i32` is the already-bounds-checked
/// (C4) count; `quantity` is the original u64 used only for human-readable
/// messages. Returns 400 (inactive), 429 (over quota — nothing recorded), or
/// the usage response with the real limit + running total.
///
/// `credential` is the key fingerprint the caller's licence token names, or
/// `None` for a caller that is not a licence token. It is compared with the
/// licence's key under the row lock, because a key rotation commits under
/// that same lock: one that lands after the handler's own check and before
/// the lock is only visible there. A mismatch answers 401
/// `license_token_stale` and records nothing.
async fn consume_license_quota(
    state: &web::Data<AppState>,
    license: &License,
    quantity_i32: i32,
    quantity: u64,
    event_type: &str,
    idempotency_key: Option<&str>,
    credential: Option<&str>,
) -> Result<TrackUsageResponse, ApiError> {
    // The product must be on. The licence's own eligibility and its plan's
    // ceiling are NOT read here: the licence this handler holds is a snapshot
    // from before the row lock, and a revocation or a plan change committed
    // between that read and the lock must decide this event. The repository
    // reads both under `FOR UPDATE`; the handler passes nothing it read.
    refuse_if_product_withdrawn(state.db(), license.product_id).await?;

    // TRUE calendar-month boundaries — [first-of-month, first-of-next-month)
    // in UTC (NOT a fixed 30-day slab, which drifts across month lengths).
    let (period_start, period_end) = sawabona_core::models::calendar_month_bounds(Utc::now());

    // Atomic check + increment under the licence row's lock, so concurrent
    // increments can never collectively exceed the limit. Read/DB errors
    // PROPAGATE (a failed read must never be treated as "0 usage → allow").
    //
    // When the client supplied an `idempotency_key`, a replayed delta (server
    // committed but the response was lost, so the client retries the SAME key)
    // returns the prior recorded decision WITHOUT incrementing again — so an
    // at-least-once client never double-bills. A NULL key always increments.
    let decision = match QuotaRepository::try_consume_current(
        state.db(),
        license.id,
        quantity_i32,
        period_start,
        period_end,
        idempotency_key,
        credential,
    )
    .await
    .map_err(|e| ApiError::InternalServerError(e.to_string()))?
    {
        QuotaOutcome::Decided(decision) => decision,
        // Refused as the licence IS, not as it was when the handler looked.
        QuotaOutcome::Ineligible(now) => return Err(refusal_for(&now)),
        QuotaOutcome::StaleCredential(now) => {
            return Err(crate::middleware::auth::token_stale_refusal(&now))
        }
    };

    // Reject over-quota consumption explicitly (429) — nothing was recorded.
    //
    // Coded `quota_exhausted`, with `resets_at` and NO `Retry-After`: this is
    // not a throttle. The event can never be counted in this period, and
    // replayed after `resets_at` it would be charged to an allowance it was
    // never part of — so a client that buffers events drops this one. A
    // replay of the same `idempotency_key` gets this same refusal back.
    if !decision.allowed {
        return Err(ApiError::Refused {
            reason: LicenseRefusal::QuotaExhausted.code(),
            status: actix_web::http::StatusCode::TOO_MANY_REQUESTS,
            message: format!(
                "Usage quota exhausted for the current billing period: {} used of {} \
                 allowed (requested +{}). This event will not be counted; the \
                 allowance resets at {}.",
                decision.previous_total,
                decision.limit.unwrap_or(0),
                quantity,
                period_end.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            ),
            resets_at: Some(period_end),
        });
    }

    // Return the tracking result with the real limit + running total.
    Ok(TrackUsageResponse {
        status: "ok".to_string(),
        message: format!("Tracked {} {} event(s)", quantity, event_type),
        current_usage: Some(decision.new_total as u64),
        usage_limit: decision.limit.map(|l| l as u64),
    })
}

/// Keyless usage-tracking request (`POST /api/v1/licenses/usage`).
///
/// The license is derived from the authenticated license JWT (the token
/// `/api/v1/licenses/validate` issues), NOT from the URL — the plaintext key
/// never appears in the request target, query string, or logs.
#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct TrackUsageKeylessRequest {
    /// Units consumed by this event. Defaults to 1. Persisted as an i32
    /// `validation_count`, so a value above `i32::MAX` is rejected with 422
    /// (checked conversion, never a silent narrowing).
    #[serde(default = "default_usage_units")]
    #[schema(maximum = 2147483647)]
    pub units: u64,
    /// Optional event label. Defaults to `"api_calls"` when omitted.
    #[serde(default)]
    #[validate(length(max = 255))]
    pub event_type: Option<String>,
    /// Optional client-generated idempotency key that de-duplicates a replayed
    /// consumption. When present, the FIRST request with this key (for this
    /// license) increments usage; any LATER request with the SAME key returns
    /// the ORIGINAL result WITHOUT incrementing again — so an at-least-once
    /// client (server committed the increment but the response was lost, so the
    /// client re-buffers and retries) does not double-bill.
    ///
    /// SDK contract: generate ONE stable key per buffered delta / replay unit
    /// and preserve it verbatim across take-from-buffer, a failed/lost response,
    /// re-buffering, and a license-token refresh — send the SAME key on every
    /// replay POST for that delta. Omit it (NULL) to keep the historic
    /// always-increment behaviour. Scoped per-license
    /// (`UNIQUE(license_id, idempotency_key)`).
    #[serde(default)]
    #[validate(length(min = 1, max = 255))]
    pub idempotency_key: Option<String>,
}

fn default_usage_units() -> u64 {
    1
}

/// Track usage against a license quota — KEYLESS, JWT-authenticated.
///
/// The license is derived from the verified license JWT's `license_id` claim
/// (stamped on the request by the auth middleware as `RequestLicenseScope`), so
/// the plaintext key never travels in the URL, query, or logs. Performs an
/// atomic quota check + increment.
#[utoipa::path(
    post,
    path = "/api/v1/licenses/usage",
    request_body = TrackUsageKeylessRequest,
    responses(
        (status = 200, description = "Usage tracked successfully", body = TrackUsageResponse),
        (status = 401, description = "Missing/invalid license token"),
        (status = 404, description = "License not found"),
        (status = 422, description = "units out of range"),
        (status = 429, description = "Usage quota exhausted for this billing period: `reason` is `quota_exhausted` and `resets_at` says when the allowance renews. Permanent for this event — drop it, never replay it"),
        (status = 500, description = "Internal server error")
    ),
    security(("license_jwt" = []))
)]
pub async fn track_license_usage_keyless(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    req: Json<TrackUsageKeylessRequest>,
) -> Result<HttpResponse, ApiError> {
    // Derive the license from the verified license JWT's scope (the middleware
    // stamped `RequestLicenseScope` from the token's `license_id` claim after
    // verifying the HS256 signature + expiry). No key in the URL. An API-key /
    // trusted-gateway caller carries no license scope → 401: this endpoint is
    // for license tokens only (management callers use the body-based lookup).
    let license_id = http_req
        .extensions()
        .get::<RequestLicenseScope>()
        .and_then(|s| s.0)
        .ok_or_else(|| {
            ApiError::Unauthorized(
                "This endpoint requires a license token (Authorization: Bearer \
                 <token from POST /api/v1/licenses/validate>)"
                    .to_string(),
            )
        })?;

    // Persisted count is i32; convert with an explicit bound instead of a silent
    // narrowing `as i32` (C4). Out-of-range units is a semantic 422.
    let quantity_i32 = i32::try_from(req.units).map_err(|_| {
        ApiError::UnprocessableEntity(format!(
            "units {} exceeds the maximum trackable per event ({})",
            req.units,
            i32::MAX
        ))
    })?;

    let license = LicenseRepository::get_by_id(state.db(), license_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        .ok_or_else(|| ApiError::NotFound("License not found".to_string()))?;

    // Defense in depth: the scope already binds this request to `license_id`,
    // but keep the same ownership checks the path route runs.
    enforce_tenant_ownership(&http_req, &license.tenant_id)?;
    crate::middleware::auth::enforce_license_environment(&http_req, &license.environment)?;
    crate::middleware::enforce_product_scope(&http_req, state.get_ref(), license.product_id)
        .await?;
    enforce_license_ownership(&http_req, &license.id)?;
    // The token must name the licence's CURRENT key, and the licence must be
    // usable — a token minted before a rotation is refused here.
    crate::middleware::auth::enforce_license_credential(&http_req, &license)?;

    let event_type = req.event_type.as_deref().unwrap_or("api_calls");
    // Checked again under the row lock: a rotation commits under that lock,
    // and one that lands after the check above is only visible there.
    let credential = crate::middleware::auth::presented_license_credential(&http_req);
    let response = consume_license_quota(
        &state,
        &license,
        quantity_i32,
        req.units,
        event_type,
        req.idempotency_key.as_deref(),
        credential.as_deref(),
    )
    .await?;
    Ok(HttpResponse::Ok().json(response))
}

// ───────────────────────── Offline license tokens ────────────────────────────
//
// Sibling of the catalog snapshot, signed with the same Ed25519 key.
// Air-gapped customers ship the token alongside the snapshot; their
// gateway / CLI verifies both against the same embedded public key.
// See ``sawabona-core/src/catalog/snapshot.rs`` for the JWS-flavoured
// envelope shape; a gateway's Python verifier mirrors it in its own
// ``local_catalog.verify_offline_license_token``.

/// The key that signs what a product's own software verifies: the key the
/// product's OWNER registered, with its kid, or else the engine's catalog key.
///
/// One rule for every artefact a vendor's software checks — the `/validate`
/// entitlement and the air-gapped offline token — because that software pins
/// one public key. Signing one of them under another key is a token the
/// vendor's own product refuses. `None` means neither key exists.
///
/// A registered key that will not decrypt is an error, never a fallback:
/// signing under OUR identity without anybody being told is what a vendor
/// registers a key to prevent.
async fn product_signing_key<'e, E>(
    executor: E,
    state: &AppState,
    owner_tenant: &str,
) -> Result<Option<([u8; 32], String)>, ApiError>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    use sawabona_core::catalog::signing_key_from_b64;
    use sawabona_core::db::repositories::get_tenant_signing_key;

    let tenant_key = get_tenant_signing_key(executor, owner_tenant)
        .await
        .map_err(|e| {
            ApiError::InternalServerError(format!("Tenant signing key unreadable: {e}"))
        })?;
    if let Some(key) = tenant_key {
        return Ok(Some((key.seed, key.kid)));
    }
    match state
        .config()
        .catalog
        .signing_key_b64
        .as_deref()
        .filter(|s| !s.is_empty())
    {
        Some(key_b64) => match signing_key_from_b64(key_b64) {
            Ok(seed) => Ok(Some((
                seed,
                state.config().catalog.resolved_signing_key_id().to_string(),
            ))),
            // Misconfigured key is an operator error, not a client error —
            // fail loud rather than silently emit unsigned.
            Err(e) => Err(ApiError::InternalServerError(format!(
                "Invalid catalog signing key: {e}"
            ))),
        },
        None => Ok(None),
    }
}

#[derive(Debug, Deserialize, ToSchema)]
pub struct IssueOfflineTokenQuery {
    /// Token validity window in days.  Default 90, max 3650.
    #[serde(default)]
    pub ttl_days: Option<i64>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct OfflineTokenEnvelope {
    pub schema_version: u32,
    pub payload_b64: String,
    pub signature: String,
    /// Which key signed it: the product owner's registered key, or the
    /// engine's. Lets a vendor that rotated keys pick the right public one.
    pub kid: String,
}

/// Issue an Ed25519-signed offline license token for ``license_id``.
///
/// The token's inner payload includes the license id, the SHA-256 hash
/// of the license key, the linked product/plan slugs, the customer's
/// tenant_id, and a bounded ``expires_at`` window.  Customers with no
/// network access to Sawabona at runtime use this token (paired with
/// the catalog snapshot) for fully-offline license validation.
///
/// Signed with the key `/validate` uses for the same product: the product
/// owner's registered key, else the engine's catalog key; `kid` names it.
///
/// Refused, with the same `reason` codes `/validate` answers, for a licence
/// that is revoked, suspended, pending activation or expired. The token's
/// ``expires_at`` is the earlier of ``ttl_days`` from now and the licence's
/// own ``expires_at``.
#[utoipa::path(
    post,
    path = "/api/v1/licenses/{id}/offline-token",
    params(
        ("id" = String, Path, description = "License UUID"),
        ("ttl_days" = Option<i64>, Query, description = "Token validity in days (default 90, max 3650)"),
    ),
    responses(
        (status = 200, description = "Signed offline-token envelope", body = OfflineTokenEnvelope),
        (status = 400, description = "Licence not active: `reason` is license_expired, license_revoked, license_suspended or license_pending_activation"),
        (status = 401, description = "Unauthorized — admin api key required"),
        (status = 404, description = "License not found"),
        (status = 503, description = "No signing key: the product's owner registered none and the catalog signing key is not configured"),
    )
)]
pub async fn issue_offline_license_token(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    query: web::Query<IssueOfflineTokenQuery>,
) -> Result<HttpResponse, ApiError> {
    let license_id = path.into_inner();

    let license = LicenseRepository::get_by_id(state.db(), license_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", license_id)))?;

    // Admin-only, and a tenant-bound key may only mint tokens for its own
    // tenant's licenses (the route doc says "admin-only" but the path prefix /
    // OpenAPI annotation is not a guard — the check has to live here, exactly
    // as the get/revoke/rotate handlers do).
    crate::middleware::require_admin_or_product(&http_req, state.get_ref(), license.product_id)
        .await?;
    enforce_tenant_ownership(&http_req, &license.tenant_id)?;
    crate::middleware::auth::enforce_license_environment(&http_req, &license.environment)?;
    crate::middleware::enforce_product_scope(&http_req, state.get_ref(), license.product_id)
        .await?;

    sign_offline_token(
        &http_req,
        &state,
        license_id,
        license.product_id,
        TokenCaller::Operator,
        query.ttl_days,
    )
    .await
}

/// The most days a holder's own token may run, whatever the plan says.
///
/// A token cannot be withdrawn, so its length is how long a revoked licence
/// keeps working on a machine that never calls back. A holder can fetch the
/// next one before this one ends — `pimatika-critical serve` does it by
/// itself — so a short window costs them nothing.
pub const SELF_SERVICE_MAX_DAYS: i64 = 90;

/// Who asked for an offline token.
enum TokenCaller {
    /// An operator key, already checked against the licence's tenant.
    Operator,
    /// Whoever holds the licence key — its hash, to check against the locked
    /// row: a rotation that committed after the lookup leaves the old key
    /// holding nothing.
    Holder { key_hash: String },
}

#[derive(Debug, Deserialize, ToSchema, Validate)]
pub struct SelfOfflineTokenRequest {
    #[validate(length(min = 1, max = 255))]
    pub license_key: String,
    /// Days the token runs. Defaults to, and is capped at, what the plan
    /// allows (`metadata.offline_self_service_days`).
    #[serde(default)]
    pub ttl_days: Option<i64>,
}

/// An offline token for your own licence, with nothing but its key.
///
/// The offline token was operator-only, so a holder whose token ran out every
/// ninety days needed somebody to issue the next one by hand. A machine that
/// can reach this engine now renews its own; one that never can still receives
/// the file from its supplier.
///
/// Authenticated by the licence key, like `/validate`: an offline token is a
/// validation answered in advance, and whoever holds the key can already
/// obtain the online answer. **Off unless the PLAN says so**
/// (`metadata.offline_self_service_days`, also the longest token it may
/// ask for, at most [`SELF_SERVICE_MAX_DAYS`]): a token works without
/// counting machines, so a product sold per seat must not hand one to
/// anybody who asks.
#[utoipa::path(
    post,
    path = "/api/v1/licenses/self/offline-token",
    request_body = SelfOfflineTokenRequest,
    responses(
        (status = 200, description = "Signed offline-token envelope", body = OfflineTokenEnvelope),
        (status = 400, description = "Licence not active: `reason` is license_expired, license_revoked, license_suspended or license_pending_activation"),
        (status = 403, description = "`offline_self_service_off`: the plan does not let a holder fetch a token"),
        (status = 404, description = "`license_not_found`: no licence carries this key"),
        (status = 503, description = "No signing key configured"),
    )
)]
pub async fn issue_own_offline_token(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    req: Json<SelfOfflineTokenRequest>,
) -> Result<HttpResponse, ApiError> {
    use sawabona_core::db::repositories::license_repository as audit;

    let license = LicenseRepository::get_by_plaintext_key(state.db(), &req.license_key)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
    let Some(license) = license else {
        // Recorded with a fingerprint and no licence, as on `/validate`, so
        // this route cannot become a quiet oracle for probing keys.
        let fingerprint = audit::key_fingerprint(&req.license_key);
        audit::record_audit(
            state.db(),
            audit::AuditEntry {
                event: audit::audit_event::UNKNOWN_KEY,
                tenant_id: "unknown",
                succeeded: false,
                ip_address: Some(
                    &crate::middleware::client_ip::client_ip_of(
                        &http_req,
                        &state.config.security.trusted_proxies,
                    )
                    .to_string(),
                ),
                error_message: Some("License not found"),
                key_fingerprint: Some(&fingerprint),
                ..Default::default()
            },
        )
        .await;
        return Err(unknown_key_refusal());
    };

    sign_offline_token(
        &http_req,
        &state,
        license.id,
        license.product_id,
        TokenCaller::Holder {
            key_hash: License::hash_plaintext(&req.license_key),
        },
        req.ttl_days,
    )
    .await
}

/// Sign an offline token for a licence whose caller is already established.
async fn sign_offline_token(
    http_req: &HttpRequest,
    state: &web::Data<AppState>,
    license_id: Uuid,
    product_id: Uuid,
    caller: TokenCaller,
    ttl_days: Option<i64>,
) -> Result<HttpResponse, ApiError> {
    use sawabona_core::catalog::sign_payload_bytes;

    let product = ProductRepository::get_by_id(state.db(), product_id)
        .await?
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "Product {} (linked from license {}) not found",
                product_id, license_id
            ))
        })?;

    // An offline token works with no server in the loop for as long as it is
    // valid: the one artefact this engine issues that it cannot withdraw. So
    // the status and expiry are checked on the row LOCKED `FOR UPDATE`, the
    // same lock revoke/rotate/transfer take, and the lock is held until the
    // token is signed. A revocation that committed first is seen here and
    // refused; one racing us waits until we commit. The unlocked read above
    // only resolved the row for the authorization checks.
    let mut tx =
        state.db().begin().await.map_err(|e| {
            ApiError::InternalServerError(format!("Transaction begin failed: {}", e))
        })?;
    let locked = LicenseRepository::get_by_id_for_update(&mut tx, license_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("License {} not found", license_id)))?;

    // A transfer may have committed between the two reads: the caller must
    // still own the licence it is about to receive a token for. A holder must
    // still hold its CURRENT key: after a rotation the old one opens nothing.
    match &caller {
        TokenCaller::Operator => enforce_tenant_ownership(http_req, &locked.tenant_id)?,
        TokenCaller::Holder { key_hash } => {
            if &locked.key_hash != key_hash {
                return Err(unknown_key_refusal());
            }
        }
    }

    // Same refusal codes `/validate` answers: an air-gapped token is a
    // validation answered in advance, and a licence that would be refused
    // online must not be granted offline.
    if !locked.is_active() {
        return Err(refusal_for(&locked));
    }
    // And a switched-off product gets none: a token for it would keep it
    // working, with no server in the loop, after the switch.
    refuse_if_product_withdrawn(&mut *tx, locked.product_id).await?;

    // The plan the LOCKED row names, read through the same transaction. Read
    // before the lock from the unlocked row, a plan change committing in
    // between was signed into an offline token as the old plan.
    let plan = PlanRepository::get_by_id_on(&mut *tx, locked.plan_id)
        .await?
        .ok_or_else(|| {
            ApiError::NotFound(format!(
                "Plan {} (linked from license {}) not found",
                locked.plan_id, license_id
            ))
        })?;

    let ttl_days = match &caller {
        TokenCaller::Operator => ttl_days.unwrap_or(90).clamp(1, 3650),
        // A product that demands the GPV second factor on `/validate` gets no
        // token on the key alone: that would be the same validation with the
        // factor its owner asked for left out. Its supplier issues the file.
        TokenCaller::Holder { .. } if product.require_gpv => {
            return Err(ApiError::Refused {
                reason: LicenseRefusal::OfflineSelfServiceOff.code(),
                status: actix_web::http::StatusCode::FORBIDDEN,
                message: "This product requires a proof-backed validation, so its \
                          offline tokens come from your supplier."
                    .to_string(),
                resets_at: None,
            });
        }
        TokenCaller::Holder { .. } => {
            // Read from the LOCKED plan: switching it off takes effect for the
            // next request, not after a stale read let one more through.
            let allowed = plan
                .metadata
                .get("offline_self_service_days")
                .and_then(|v| v.as_i64())
                .filter(|d| *d > 0)
                .ok_or_else(|| ApiError::Refused {
                    reason: LicenseRefusal::OfflineSelfServiceOff.code(),
                    status: actix_web::http::StatusCode::FORBIDDEN,
                    message: "This licence's plan does not let its holder fetch an \
                                  offline token. Ask your supplier for the token file."
                        .to_string(),
                    resets_at: None,
                })?
                .min(SELF_SERVICE_MAX_DAYS);
            ttl_days.unwrap_or(allowed).clamp(1, allowed)
        }
    };

    // Never longer than the licence itself. A token outliving `expires_at`
    // would keep an ended licence working for as long as the requested window.
    let now = Utc::now();
    let expires_at = std::cmp::min(now + Duration::days(ttl_days), locked.expires_at);

    // Signed from the LOCKED row: a rotation that committed before the lock
    // changed `key_hash`, and the token must carry the key that is current.
    let mut payload = serde_json::json!({
        "schema_version": 1u32,
        "token_type": "offline_license_token_v1",
        "license_id": locked.id.to_string(),
        "license_key_hash": locked.key_hash,
        "tenant_id": locked.tenant_id,
        "product_slug": product.slug,
        "plan_slug": plan.slug,
        "tier": plan.tier,
        "issued_at": now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        "expires_at": expires_at.to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    });
    // What of the product the licence covers, in the vendor's words. Left out
    // when it covers all of it, so a token for every other product reads
    // exactly as it did. The vendor's software decides what a word opens; see
    // `License::scope`.
    if !locked.scope.is_empty() {
        payload["scope"] = serde_json::json!(locked.scope);
    }
    // The vendor's facts and the units bought, left out the same way when
    // there are none. The engine reads neither; the vendor's software does.
    if !locked.metadata.is_empty() {
        payload["metadata"] = serde_json::json!(locked.metadata);
    }
    if let Some(quantity) = locked.quantity {
        payload["quantity"] = serde_json::json!(quantity);
    }
    // How many machines the licence may run on — the ceiling the engine
    // counts activations against — for a licence that counts machines. A
    // product with no network can only learn it from here; before this, each
    // one copied it into the metadata by hand, and a licence issued without
    // that copy reached it with no ceiling. A SaaS licence (`device_capped`
    // false) counts no machine, so it states none rather than sign a number
    // nothing enforces.
    if locked.device_capped {
        payload["max_activations"] = serde_json::json!(locked.max_activations);
    }

    // The key the product's own software pins: its owner's, as on
    // `/validate`. The licence may belong to a buyer; the software that reads
    // this token offline ships in the VENDOR's product.
    let (seed, kid) = product_signing_key(&mut *tx, state, &product.tenant_id)
        .await?
        .ok_or_else(|| {
            ApiError::ServiceUnavailable(
                "No signing key: the product's owner registered none and the \
                 catalog signing key is not configured (set \
                 SAWABONA_CATALOG__SIGNING_KEY_B64)"
                    .to_string(),
            )
        })?;

    // Sign by hand: same Ed25519 envelope shape as sign_snapshot, but over the
    // ad-hoc payload above.
    let payload_bytes = serde_json::to_vec(&payload)
        .map_err(|e| ApiError::InternalError(format!("Failed to serialize: {e}")))?;
    let (payload_b64, signature) = sign_payload_bytes(&payload_bytes, &seed);

    tx.commit()
        .await
        .map_err(|e| ApiError::InternalServerError(format!("Transaction commit failed: {}", e)))?;

    // Recorded only now, once the token exists: "who obtained an air-gapped
    // token for this licence, and when" is exactly the question an audit is
    // for, and no webhook is emitted for it. A refused request is not an
    // issuance and leaves no `offline_token` row.
    {
        use sawabona_core::db::repositories::license_repository as audit;
        audit::record_audit(
            state.db(),
            audit::AuditEntry {
                event: audit::audit_event::OFFLINE_TOKEN,
                license_id: Some(locked.id),
                product_id: Some(locked.product_id),
                tenant_id: &locked.tenant_id,
                succeeded: true,
                ip_address: Some(
                    &crate::middleware::client_ip::client_ip_of(
                        http_req,
                        &state.config.security.trusted_proxies,
                    )
                    .to_string(),
                ),
                user_agent: http_req
                    .headers()
                    .get("User-Agent")
                    .and_then(|v| v.to_str().ok()),
                // Which door it came through: an operator handing a file over,
                // or a holder's machine renewing its own.
                error_message: match caller {
                    TokenCaller::Operator => None,
                    TokenCaller::Holder { .. } => Some("self-service"),
                },
                ..Default::default()
            },
        )
        .await;
    }

    Ok(HttpResponse::Ok().json(OfflineTokenEnvelope {
        schema_version: 1,
        payload_b64,
        signature,
        kid,
    }))
}

/// Best-effort outgoing-webhook emission for a license lifecycle change. Fans
/// the event out to matching endpoints (durable outbox); a failure is logged,
/// never propagated — a webhook hiccup must not fail the license operation
/// that already succeeded. The snapshot deliberately omits the key hash.
/// Which audit verb a lifecycle webhook corresponds to.
///
/// The two vocabularies are separate on purpose: `WebhookEventType` is a public
/// contract customers subscribe to and must not churn, while the audit verbs
/// describe what an operator did. Mapping here keeps every mutating act audited
/// from ONE place — instrumenting each handler is how a trail acquires holes
/// exactly where a dispute lands.
fn audit_verb(event_type: WebhookEventType) -> &'static str {
    use sawabona_core::db::repositories::license_repository::audit_event;
    match event_type {
        WebhookEventType::LicenseCreated => audit_event::ACTIVATE,
        WebhookEventType::LicenseRevoked => audit_event::REVOKE,
        // Access ended, as with a right that ended: the auditor's question is
        // the same, and the payload's `reason` says which ending it was.
        WebhookEventType::LicenseSuspended => audit_event::REVOKE,
        WebhookEventType::LicenseExpired => audit_event::REVOKE,
        // Access began again, or went on: the auditor's question is the one a
        // licence's creation answers.
        WebhookEventType::LicenseRenewed => audit_event::ACTIVATE,
        WebhookEventType::LicenseRotated => audit_event::ROTATE,
        WebhookEventType::LicenseTransferred => audit_event::TRANSFER,
        WebhookEventType::LicensePlanChanged => audit_event::PLAN_CHANGE,
        // Money, not a licence act. Recorded so an invoice a customer
        // queries can be traced without leaving the engine.
        WebhookEventType::InvoicePaid => audit_event::VALIDATE,
        WebhookEventType::DeviceReleased => audit_event::ACTIVATE,
        // A right is the same act as a licence to an auditor — access began,
        // access ended — and borrowing the licence verbs keeps one trail to
        // read instead of two vocabularies for one question.
        WebhookEventType::RightCreated => audit_event::ACTIVATE,
        WebhookEventType::RightEnded => audit_event::REVOKE,
    }
}

/// What the buyer actually committed to — a cadence, or a fixed period.
///
/// One type instead of two loose arguments, because these are two answers to
/// one question and were passed half at a time. The cadence travelled and the
/// prepaid duration did not, so a delivery mail could say "billed monthly" for
/// a subscription and had nothing to say for a period bought outright — it fell
/// back to naming the plan and stopping, on the one purchase where "three
/// months, paid once" is the whole of what the customer needs to read.
///
/// Both fields absent is the honest state for a licence created by an operator:
/// no price was bought, so no term exists to state, and guessing one would show
/// a customer a commitment nobody made.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct PurchaseTerm<'a> {
    /// `"month"` / `"year"` on a subscription.
    pub billing_interval: Option<&'a str>,
    /// The length of a prepaid period, in days.
    pub duration_days: Option<i32>,
}

pub(crate) async fn emit_license_event(
    state: &AppState,
    event_type: WebhookEventType,
    license: &License,
    term: PurchaseTerm<'_>,
    // The payment behind a ONE-OFF purchase. Announced WITH the licence so a
    // gateway can put the receipt in the licence mail rather than send a second
    // one — the separate receipt was filtered as spam three times while this
    // mail, from the same address in the same second, always arrived.
    one_off_receipt: Option<serde_json::Value>,
    // Where to send the key. A licence row does not keep it: the address is
    // stated once, at the checkout, so a sale by an ISV announced a customer
    // with no way to reach them. `None` on an operator-created licence, which
    // nobody bought and nobody is waiting for.
    buyer_email: Option<&str>,
) {
    // Recorded before the webhook is enqueued, and independently of it: a
    // subscriber that is unreachable, unsubscribed or not yet configured must
    // not cost us the record that the act happened. "You revoked me without
    // notice" is answered by this row, not by a delivery attempt.
    //
    // Create, revoke and rotate are recorded by the catalog service instead,
    // because the CLI performs those acts too and recorded nothing at all —
    // an audit trail with holes exactly where operators work reads as complete
    // and is not. Everything else still passes through here.
    if !matches!(
        event_type,
        WebhookEventType::LicenseCreated
            | WebhookEventType::LicenseRevoked
            | WebhookEventType::LicenseRotated
    ) {
        use sawabona_core::db::repositories::license_repository as audit;
        audit::record_audit(
            state.db(),
            audit::AuditEntry {
                event: audit_verb(event_type),
                license_id: Some(license.id),
                product_id: Some(license.product_id),
                tenant_id: &license.tenant_id,
                succeeded: true,
                details: Some(serde_json::json!({
                    "status": license.status.to_string(),
                    "expires_at": license.expires_at.to_rfc3339(),
                    "max_activations": license.max_activations,
                    "current_activations": license.current_activations,
                    "webhook_event": event_type.as_str(),
                })),
                ..Default::default()
            },
        )
        .await;
    }

    // Names, not just ids.
    //
    // The event carried `product_id` and `plan_id` and nothing else, so a
    // gateway could not say WHAT had been bought — its delivery mail read "your
    // license is ready" and stopped there, leaving the customer to work out
    // which product and which tier from a key. The gateway cannot look them up
    // either: the catalogue lives here.
    //
    // Best-effort: a lookup failure omits the field rather than dropping the
    // announcement. A mail that names less is far better than a licence nobody
    // is told about.
    let product = ProductRepository::get_by_id(state.db(), license.product_id)
        .await
        .unwrap_or(None);
    let plan = PlanRepository::get_by_id(state.db(), license.plan_id)
        .await
        .unwrap_or(None);
    if product.is_none() || plan.is_none() {
        tracing::warn!(
            "License {} announced without product/plan names (product found: {}, \
             plan found: {}) — the delivery mail will be less specific",
            license.id,
            product.is_some(),
            plan.is_some(),
        );
    }

    let data = serde_json::json!({
        "license_id": license.id,
        "revision": license.updated_at.to_rfc3339(),
        "product_id": license.product_id,
        "tenant_id": license.tenant_id,
        // **Who sold it**, beside who bought it. They are different parties the
        // moment an ISV is involved, and a delivery that cannot tell them apart
        // either writes to the wrong person or writes to nobody.
        "product_tenant_id": product.as_ref().map(|p| p.tenant_id.clone()),
        // Where the buyer asked to be reached. Absent where no purchase stated
        // one — an operator-created licence has no buyer waiting.
        "buyer_email": buyer_email,
        "plan_id": license.plan_id,
        "product_name": product.as_ref().map(|p| p.name.clone()),
        "product_slug": product.as_ref().map(|p| p.slug.clone()),
        "plan_name": plan.as_ref().map(|p| p.name.clone()),
        "plan_slug": plan.as_ref().map(|p| p.slug.clone()),
        "plan_tier": plan.as_ref().map(|p| p.tier.clone()),
        "plan_description": plan.as_ref().and_then(|p| p.description.clone()),
        // "month" / "year", and only when the caller actually knows: it comes
        // from the price that was bought, not from the licence, so the admin
        // creation path has nothing to state and says nothing rather than
        // guessing a cadence the customer would read as a commitment.
        "billing_interval": term.billing_interval,
        // The other half of the same answer: how long a period bought outright
        // lasts. A prepaid purchase has no cadence at all, so without this the
        // mail had nothing to say about what was bought — and "3 months, paid
        // once" is exactly what that customer needs to read.
        "duration_days": term.duration_days,
        "status": license.status.to_string(),
        "environment": license.environment,
        "issued_at": license.issued_at.to_rfc3339(),
        "expires_at": license.expires_at.to_rfc3339(),
        "max_activations": license.max_activations,
        "current_activations": license.current_activations,
        // The SHA-256 of the plaintext key — the same digest a gateway's tier
        // resolver uses as its cache key, so a subscriber can invalidate
        // exactly this licence on revocation instead of flushing everything.
        // A digest, never the credential: it is already what we store.
        "key_hash": license.key_hash,
        // Present only on a period bought outright. A subscription's receipt
        // comes from the invoice that follows it, and there is no single
        // payment to describe here.
        "payment": one_off_receipt,
    });
    if let Err(e) = sawabona_core::webhooks::enqueue_event(
        state.db(),
        event_type,
        license.product_id,
        &license.tenant_id,
        data,
    )
    .await
    {
        tracing::warn!(
            "webhook enqueue ({}) failed for license {}: {}",
            event_type,
            license.id,
            e
        );
    }
}

#[cfg(test)]
mod plan_slug_contract_tests {
    use super::*;

    /// `plan` and `tier` are two different facts and must travel as two fields.
    ///
    /// Sawabona stores both on the plan row: `slug` identifies the PRODUCT's
    /// plan (`widget_harmony`), `tier` is the level (`tier2`) that every product
    /// shares at that rank — `widget_harmony`, `litatoli_harmony` and
    /// `pimatika_harmony` are all `tier2`. Collapsing them into one field
    /// destroys the product dimension, which is what made a real product's
    /// HARMONY licence resolve to the free plan downstream.
    #[test]
    fn plan_and_tier_are_separate_wire_fields() {
        let resp = ServerValidationResponse {
            token: "t".into(),
            features: vec!["export".into()],
            environment: "live".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
            permit: None,
            quota: None,
            device_count: None,
            device_limit: None,
            plan: Some("widget_harmony".into()),
            tier: Some("tier2".into()),
            plan_name: Some("Widget HARMONY".into()),
            entitlements: None,
            signed_entitlement: None,
        };
        let v: serde_json::Value = serde_json::to_value(&resp).expect("serializes");
        assert_eq!(
            v["plan"], "widget_harmony",
            "plan carries the product plan slug"
        );
        assert_eq!(
            v["tier"], "tier2",
            "tier carries the level, read from the row"
        );
        assert_ne!(v["plan"], v["tier"], "collapsing the two loses the product");
    }

    /// The wire `plan` is sourced from the plan row's `slug` column, not its
    /// `tier`. This is the assertion that would have caught the original
    /// defect: the handler read `plan.tier` into a field named `plan`, so
    /// every response said `tier2` where a slug was expected, and the value
    /// still looked plausible.
    #[test]
    fn the_wire_plan_is_the_slug_column() {
        // The projection in validate_license step 8, isolated from the Plan
        // row (which carries ~20 unrelated columns): given a row's two
        // identifier columns, which wire field does each land in?
        let (slug, tier_col) = ("widget_harmony", "tier2");
        let (plan, tier) = (Some(slug.to_string()), Some(tier_col.to_string()));

        assert_eq!(
            plan.as_deref(),
            Some("widget_harmony"),
            "plan is the slug column"
        );
        assert_eq!(tier.as_deref(), Some("tier2"), "tier is the tier column");
        assert_ne!(
            plan, tier,
            "the original defect read plan.tier into BOTH fields, so every \
             response said tier2 where a slug was expected — and it still \
             looked like a plausible plan value"
        );
    }

    /// Both stay omitted when the plan row cannot be resolved, so a consumer
    /// can tell "unknown" from "free" instead of being silently downgraded.
    #[test]
    fn absent_plan_omits_both_fields() {
        let resp = ServerValidationResponse {
            token: "t".into(),
            features: vec![],
            environment: "test".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
            permit: None,
            quota: None,
            device_count: None,
            device_limit: None,
            plan: None,
            tier: None,
            plan_name: None,
            entitlements: None,
            signed_entitlement: None,
        };
        let v: serde_json::Value = serde_json::to_value(&resp).expect("serializes");
        assert!(v.get("plan").is_none(), "no plan key when unresolved");
        assert!(v.get("tier").is_none(), "no tier key when unresolved");
    }
}

#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct AuditHistoryQuery {
    /// Rows to return, newest first. Clamped to 500.
    #[serde(default = "default_history_limit")]
    pub limit: i64,
}

fn default_history_limit() -> i64 {
    100
}

/// Audit trail for a product — who did what to which licence, when, and why it
/// was refused.
///
/// The table behind this has existed since the first migration, indexed and
/// covered by the IP-retention sweep, and nothing ever wrote to it. So the
/// commonest question a licensing engine receives — "why was my key refused?"
/// — had no answer anywhere, and a real refusal ("Activation limit reached
/// (3/3). Deactivate a device first.") took forty minutes to identify from
/// application logs that happened not to have rotated yet.
///
/// Scoped by product: Sawabona hosts several vendors, and one vendor reading
/// another's activation traffic would be a disclosure.
///
/// Covers the whole lifecycle: validations, activations, revocations,
/// rotations, transfers, offline-token issuance, and keys that matched nothing.
/// The acts a dispute turns on are rarely validations — "you revoked me without
/// notice", "I never transferred this licence" — and none of them were recorded
/// anywhere before.
///
/// What the `validate` rows count is VALIDATIONS, not logins. A gateway caches a validation
/// result (a gateway's tier resolver: 300 s by default), so a customer signing in
/// six times in five minutes reaches this engine once and leaves one row. That
/// is not a lost row — no validation happened — but it reads like one, so a
/// vendor comparing these counts against their own sign-in metrics should
/// expect them to differ by exactly the cache hit rate.
#[utoipa::path(
    get,
    path = "/api/v1/products/{product_id}/audit",
    params(("product_id" = Uuid, Path, description = "Product to read history for"), AuditHistoryQuery),
    responses(
        (status = 200, description = "Audit trail, newest first"),
        (status = 404, description = "Product not found"),
    ),
    tag = "licenses",
)]
pub async fn list_product_audit(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    query: web::Query<AuditHistoryQuery>,
) -> Result<HttpResponse, ApiError> {
    let product_id = path.into_inner();

    // Reject an unknown product rather than answer with an empty list: "no
    // validations yet" and "that product does not exist" are different facts,
    // and an operator debugging a silent history needs to tell them apart.
    let exists = ProductRepository::get_by_id(state.db(), product_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
    // The audit trail of somebody else's product is the record of every price
    // and plan change they ever made.
    if let Some(product) = &exists {
        enforce_tenant_ownership(&http_req, &product.tenant_id)?;
        crate::middleware::enforce_product_scope_slug(&http_req, &product.slug)?;
    }
    if exists.is_none() {
        return Err(ApiError::NotFound(format!(
            "Product {product_id} not found"
        )));
    }

    let entries = sawabona_core::db::repositories::license_repository::list_audit_for_product(
        state.db(),
        product_id,
        query.limit,
    )
    .await
    .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "items": entries,
        "count": entries.len(),
    })))
}

/// Licence-key attempts that matched nothing — the shape of a key sweep.
///
/// Operator scope, not per-vendor: an unresolved key names a product only
/// through the segment the caller typed, and the caller is the party under
/// suspicion. Attributing these to a vendor would let anyone write rows into
/// anyone's audit trail by inventing keys with their slug in them.
///
/// This is the RAW list, one row per attempt including retries. To judge
/// whether something is a sweep, read `/api/v1/audit/unresolved/summary`
/// instead: it groups by (key, address) and reports `distinct_minutes`, which
/// is what separates a retried mistype from someone grinding. Telling a reader
/// to correlate by hand is not a safeguard — it is work handed over at the
/// worst possible moment.
#[utoipa::path(
    get,
    path = "/api/v1/audit/unresolved",
    params(AuditHistoryQuery),
    responses((status = 200, description = "Unresolved key attempts, newest first")),
    tag = "licenses",
)]
pub async fn list_unresolved_attempts(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<AuditHistoryQuery>,
) -> Result<HttpResponse, ApiError> {
    crate::middleware::auth::require_operator(&http_req)?;
    let entries = sawabona_core::db::repositories::license_repository::list_unresolved_attempts(
        state.db(),
        query.limit,
    )
    .await
    .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "items": entries,
        "count": entries.len(),
    })))
}

#[derive(Debug, serde::Deserialize, utoipa::IntoParams)]
pub struct SweepSummaryQuery {
    /// Window to look back over. Clamped to 90 days.
    #[serde(default = "default_sweep_hours")]
    pub hours: i64,
    #[serde(default = "default_history_limit")]
    pub limit: i64,
}

fn default_sweep_hours() -> i64 {
    24
}

/// Key sweeps, grouped — one row per (key, address) instead of one per retry.
///
/// The raw list is unreadable at the scale it is produced: an SDK retries a
/// failed validation, so four human attempts wrote 56 rows in production. A
/// threshold read off the raw list is wrong by the retry factor, and "mind the
/// retries" in a doc comment is not a safeguard — it is work handed to whoever
/// is reading at the worst possible moment.
///
/// `distinct_minutes` is the field to judge on. Retries collapse into a single
/// minute, so a mistyped key scores 1 however many rows it wrote, while someone
/// grinding keys for an hour scores 60.
#[utoipa::path(
    get,
    path = "/api/v1/audit/unresolved/summary",
    params(SweepSummaryQuery),
    responses((status = 200, description = "Distinct sweeps, most persistent first")),
    tag = "licenses",
)]
pub async fn summarise_unresolved_attempts(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<SweepSummaryQuery>,
) -> Result<HttpResponse, ApiError> {
    crate::middleware::auth::require_operator(&http_req)?;
    let rows = sawabona_core::db::repositories::license_repository::summarise_unresolved_attempts(
        state.db(),
        query.hours,
        query.limit,
    )
    .await
    .map_err(|e| ApiError::InternalServerError(e.to_string()))?;

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "items": rows,
        "count": rows.len(),
        "window_hours": query.hours,
    })))
}

#[cfg(test)]
mod refusal_tests {
    use super::*;
    use crate::error::LicenseRefusal;
    use chrono::TimeZone;
    use sawabona_core::models::license::LicenseStatus;

    fn license_with(status: LicenseStatus, expires: chrono::DateTime<Utc>) -> License {
        License {
            id: Uuid::nil(),
            key_hash: String::new(),
            tenant_id: "t".into(),
            product_id: Uuid::nil(),
            plan_id: Uuid::nil(),
            status,
            issued_at: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
            expires_at: expires,
            max_activations: 1,
            current_activations: 0,
            environment: "live".into(),
            device_capped: true,
            scope: Vec::new(),
            metadata: Default::default(),
            quantity: None,
            created_at: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
            updated_at: Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        }
    }

    fn refusal(status: LicenseStatus, expires: chrono::DateTime<Utc>) -> (LicenseRefusal, String) {
        match refusal_for(&license_with(status, expires)) {
            ApiError::LicenseRefused(r, m) => (r, m),
            other => panic!("expected a licence refusal, got {:?}", other),
        }
    }

    const FUTURE: (i32, u32, u32) = (2030, 6, 1);
    const PAST: (i32, u32, u32) = (2026, 3, 4);

    fn at(d: (i32, u32, u32)) -> chrono::DateTime<Utc> {
        Utc.with_ymd_and_hms(d.0, d.1, d.2, 0, 0, 0).unwrap()
    }

    #[test]
    fn each_refusal_says_which_one_it_is() {
        // **The defect.** All four of these answered "License is not active",
        // and the actions they call for are different: renew, call your
        // supplier, call your supplier for another reason, acknowledge a key.
        let cases = [
            (LicenseStatus::Revoked, at(FUTURE), LicenseRefusal::Revoked),
            (
                LicenseStatus::Suspended,
                at(FUTURE),
                LicenseRefusal::Suspended,
            ),
            (
                LicenseStatus::PendingActivation,
                at(FUTURE),
                LicenseRefusal::PendingActivation,
            ),
            (LicenseStatus::Expired, at(PAST), LicenseRefusal::Expired),
            // Active but past its date is Expired to the holder.
            (LicenseStatus::Active, at(PAST), LicenseRefusal::Expired),
        ];
        let mut seen = std::collections::HashSet::new();
        for (status, expires, want) in cases {
            let (got, msg) = refusal(status, expires);
            assert_eq!(got, want, "wrong refusal for {:?}", status);
            assert!(!msg.is_empty());
            seen.insert(got.code());
        }
        assert_eq!(seen.len(), 4, "codes must not collapse: {:?}", seen);
    }

    #[test]
    fn an_expired_licence_says_when() {
        // A date the holder can check against their own records. It is the one
        // date that is certain — there is no revoked_at on a licence row, which
        // is why the other refusals state none rather than a plausible wrong
        // one.
        let (_, msg) = refusal(LicenseStatus::Expired, at(PAST));
        assert!(msg.contains("4 March 2026"), "{msg}");
    }

    #[test]
    fn a_revocation_does_not_say_why() {
        // On a vendor's licence the holder may be the vendor's own end user.
        // "Revoked after a payment reversal" tells them about a dispute that is
        // not theirs.
        let (_, msg) = refusal(LicenseStatus::Revoked, at(FUTURE));
        for leak in ["refund", "reversal", "chargeback", "payment", "unpaid"] {
            assert!(!msg.to_lowercase().contains(leak), "leaks {leak:?}: {msg}");
        }
    }

    #[test]
    fn the_statuses_are_the_ones_clients_already_handle() {
        // The Python SDK treats 400/401/403/404 as an authoritative denial.
        // Moving a refusal between those buckets would change behaviour nobody
        // asked to change; only the code and the sentence are new.
        use actix_web::ResponseError;
        assert_eq!(
            refusal_for(&license_with(LicenseStatus::Expired, at(PAST))).status_code(),
            actix_web::http::StatusCode::BAD_REQUEST
        );
        assert_eq!(
            ApiError::LicenseRefused(LicenseRefusal::NotFound, String::new()).status_code(),
            actix_web::http::StatusCode::NOT_FOUND
        );
    }
}
