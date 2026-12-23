//! Product handlers

use actix_web::HttpMessage;
use actix_web::{web, HttpRequest, HttpResponse};
use actix_web_validator::Json;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;
use validator::Validate;

use crate::error::ApiError;
use crate::middleware::auth::require_admin;
use crate::middleware::tenant::enforce_tenant_ownership;
use crate::middleware::{enforce_product_scope_slug, product_scope_slugs};
use crate::state::AppState;
use sawabona_core::db::repositories::ProductPlanSchemaRepository;
use sawabona_core::db::{PlanRepository, ProductRepository};
use sawabona_core::key_generation::{is_valid_key_slug, MAX_KEY_SLUG_LEN};
use sawabona_core::models::{Plan, PlanRevision, Product};
use sawabona_core::services::catalog;
use serde_json::Value as JsonValue;
use sha2::{Digest, Sha256};
use tracing::warn;

/// Hash an Authorization-header API key for the `actor_api_key_hash`
/// audit column on `plan_revisions`.  Returns `None` when the request
/// has no `Authorization: ApiKey ...` header (e.g. authenticated via
/// JWT) — the column is nullable for that case.
///
/// Returns plain `sha256_hex` (64 chars) — matches the schema column
/// width and the convention already used by `licenses.key_hash`.
pub(crate) fn actor_api_key_hash(req: &HttpRequest) -> Option<String> {
    let auth = req
        .headers()
        .get(actix_web::http::header::AUTHORIZATION)?
        .to_str()
        .ok()?;
    let key = auth.strip_prefix("ApiKey ")?;
    let mut hasher = Sha256::new();
    hasher.update(key.as_bytes());
    Some(hex::encode(hasher.finalize()))
}

/// Validate `metadata` against the latest JSON Schema published for
/// `product_id`.  When no schema has been published yet, accept only an
/// empty object (`{}`) — the gateway must publish first to enable rich
/// metadata.  Errors are surfaced as HTTP 422 by the caller.
async fn validate_metadata(
    state: &AppState,
    product_id: Uuid,
    metadata: &JsonValue,
) -> Result<(), ApiError> {
    let schema_row = ProductPlanSchemaRepository::get_latest(state.db(), product_id).await?;

    let Some(row) = schema_row else {
        if metadata
            .as_object()
            .map(|m| m.is_empty())
            .unwrap_or(metadata.is_null())
        {
            return Ok(());
        }
        return Err(ApiError::UnprocessableEntity(format!(
            "No plan schema published for product {product_id} — call PUT /products/{{slug}}/plan-schema first"
        )));
    };

    // Auto-detect draft from `$schema`; falls back to a sane default
    // when absent.  Pydantic emits Draft 2020-12 explicitly.
    let compiled = jsonschema::JSONSchema::compile(&row.schema_json)
        .map_err(|e| ApiError::InternalError(format!("stored schema does not compile: {e}")))?;

    if let Err(errs) = compiled.validate(metadata) {
        let messages: Vec<String> = errs
            .map(|e| format!("{}: {}", e.instance_path, e))
            .collect();
        return Err(ApiError::UnprocessableEntity(format!(
            "metadata does not match published schema (v{}): {}",
            row.schema_version,
            messages.join("; ")
        )));
    }

    Ok(())
}

// extract_schema_version moved to sawabona_core::services::catalog, so the
// CLI and the API read the same version out of the same metadata.

// Products and plans were a GLOBAL catalogue, and that was right while the
// engine owner was the only party who could write to it. It stops being right
// the moment a key is issued to an ISV: `require_admin` answers "is this
// admin-tier", not "whose".
//
// Every route here now resolves the product's `tenant_id` and calls
// `enforce_tenant_ownership`, which is a no-op for an UNBOUND key — the owner's
// master key and the trusted gateway still act for everyone. The `403 Forbidden
// — product does not belong to tenant` these routes already documented is
// finally true. Licenses (tenant-scoped from the start) use
// the dedicated extractor in `handlers/licenses.rs`.

/// Create product request
/// Refuse a short code that would produce an unparseable key.
///
/// A 400 here rather than at the customer: the underscore is the trap — the key
/// format is six underscore-separated segments, so `my_app` makes seven and the
/// key fails validation weeks later, in someone else's product.
fn validated_key_slug(candidate: &str) -> Result<String, ApiError> {
    if !is_valid_key_slug(candidate) {
        return Err(ApiError::BadRequest(format!(
            "key_slug '{}' is invalid: 1-{} characters, lowercase letters, \
             digits and inner hyphens only (no underscore — it would add a \
             segment to every licence key)",
            candidate, MAX_KEY_SLUG_LEN
        )));
    }
    Ok(candidate.to_string())
}

/// The list as stored, or 400 naming the entry pip would refuse.
fn validated_packages(candidates: &[String]) -> Result<Vec<String>, ApiError> {
    sawabona_core::models::product::canonical_packages(candidates).map_err(ApiError::BadRequest)
}

/// Refuse anything but an ADMIN key that reaches every tenant: not a
/// tenant-bound key, not an admin narrowed by `X-Act-As-Tenant`, not a
/// product key.
fn require_unrestricted_admin(http_req: &HttpRequest, action: &str) -> Result<(), ApiError> {
    let refused = || ApiError::Forbidden(format!("{action} is an operator action"));
    require_admin(http_req).map_err(|_| refused())?;
    let bound = http_req
        .extensions()
        .get::<crate::middleware::tenant::RequestTenantScope>()
        .and_then(|s| s.0.clone());
    if bound.is_some() {
        return Err(refused());
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct CreateProductRequest {
    #[validate(length(min = 1, max = 255))]
    pub name: String,
    #[validate(length(min = 1, max = 255))]
    pub slug: String,
    /// Short code carried by licence keys, e.g. `jag`. Optional; when absent
    /// the key uses `slug`, which is what every existing product does.
    #[serde(default)]
    pub key_slug: Option<String>,
    #[validate(length(min = 1, max = 50))]
    pub version: String,
    #[validate(length(max = 1000))]
    pub description: Option<String>,
    /// Require GPV (Geometric Proof Vector) as a second proof factor.
    /// Defaults to false.
    #[serde(default)]
    pub require_gpv: bool,
    /// Whether a payment for this product mints a licence KEY.
    ///
    /// Absent means `true` — what every product sold so far does, and what a
    /// caller written before this field existed still gets. `false` sells a
    /// usage right instead: nobody types a key, an account signs in, and the
    /// engine answers whether it may use the product.
    #[serde(default)]
    pub issues_key: Option<bool>,
}

/// Create plan request
#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct CreatePlanRequest {
    #[validate(length(min = 1, max = 255))]
    pub name: String,
    pub product_id: Uuid,
    /// Canonical machine identifier referenced by license features.
    /// When omitted, defaults to `tier` for back-compat.
    #[validate(length(min = 1, max = 50))]
    pub slug: Option<String>,
    #[validate(length(min = 1, max = 50))]
    pub tier: String,
    #[validate(range(min = 0))]
    pub price_monthly: i64,
    #[validate(range(min = 0))]
    pub price_annual: Option<i64>,
    #[validate(range(min = 1, max = 100000))]
    pub max_devices: Option<i32>,
    #[validate(range(min = 0))]
    pub max_api_calls: Option<i64>,
    #[validate(length(max = 1000))]
    pub description: Option<String>,
    /// Opaque per-product enforcement config.  Validated against the
    /// JSON Schema published by the consuming gateway via
    /// `PUT /api/v1/products/{slug}/plan-schema`.  Omitted = empty `{}`.
    #[serde(default)]
    pub metadata: Option<JsonValue>,
    /// Canonical feature flags this plan grants (e.g. `["export", "sso"]`),
    /// surfaced verbatim in the validation response + JWT. Omitted = none.
    #[serde(default)]
    pub features: Option<Vec<String>>,
    /// Floating-license lease TTL in seconds. Set this to make the plan
    /// *floating*: device seats idle past the TTL are auto-released. Omit for
    /// a named-device plan (seats released only by explicit deactivate).
    #[validate(range(min = 1))]
    pub lease_ttl_secs: Option<i64>,
    /// Seat model for licenses issued under this plan. Omit / `true` =
    /// device-capped (CLI/on-prem). `false` = SaaS/hosted: server-side
    /// validations never register a device nor consume an activation. Defaults
    /// to `true` when omitted.
    pub device_capped: Option<bool>,
}

/// Update plan metadata (and other mutable fields).  Records a new
/// `plan_revisions` row on every successful write — append-only audit
/// chain (ADR-001 invariant 6).
#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct PatchPlanRequest {
    #[validate(length(min = 1, max = 255))]
    pub name: Option<String>,
    /// Tri-state, per JSON Merge Patch (RFC 7396), like the three below and
    /// `lease_ttl_secs`: **omit** to leave unchanged, **`null`** to clear, a
    /// value to set. A plain `Option` read `null` as absent, so a console that
    /// cleared the field sent `null` and the old value stayed. At most 1000
    /// characters, checked in the handler: the validator derive cannot reach
    /// inside a nested option.
    #[serde(default, deserialize_with = "double_option")]
    pub description: Option<Option<String>>,
    #[validate(range(min = 0))]
    pub price_monthly: Option<i64>,
    /// Tri-state. `null` removes the annual price. `>= 0`, checked in the handler.
    #[serde(default, deserialize_with = "double_option")]
    pub price_annual: Option<Option<i64>>,
    /// Tri-state. `null` removes the cap. `1..=100000`, checked in the handler.
    #[serde(default, deserialize_with = "double_option")]
    pub max_devices: Option<Option<i32>>,
    /// Tri-state. `null` removes the limit. `>= 0`, checked in the handler.
    #[serde(default, deserialize_with = "double_option")]
    pub max_api_calls: Option<Option<i64>>,
    pub is_active: Option<bool>,
    /// New metadata blob. Validated against the latest published schema
    /// for the plan's product.  Required to bump the revision chain.
    pub metadata: Option<JsonValue>,
    /// Replacement feature-flag list. When present, overwrites the plan's
    /// features wholesale (send the full desired set, not a delta).
    pub features: Option<Vec<String>>,
    /// Floating-license lease TTL in seconds. Tri-state, per JSON Merge Patch
    /// (RFC 7396): **omit** the field to leave it unchanged, send a positive
    /// integer to set it (floating plan), or send explicit **`null`** to clear
    /// it back to named-device (no auto-release). The positive-value guard is
    /// enforced in the handler (validator can't range-check a nested option).
    #[serde(default, deserialize_with = "double_option")]
    pub lease_ttl_secs: Option<Option<i64>>,
    /// Seat model. Omit to leave unchanged; `true` = device-capped
    /// (CLI/on-prem), `false` = SaaS/hosted (no device activation consumed).
    pub device_capped: Option<bool>,
}

/// The ranges `#[validate]` enforced on these fields before they became
/// tri-state. The derive cannot reach inside `Option<Option<_>>`, so a set value
/// is checked here; `null` clears and has no range. Answers 400, as the derive
/// did, before anything is read or written.
fn check_patch_plan_ranges(req: &PatchPlanRequest) -> Result<(), ApiError> {
    if let Some(Some(desc)) = &req.description {
        if desc.chars().count() > 1000 {
            return Err(ApiError::BadRequest(
                "description must be at most 1000 characters (or null to clear)".to_string(),
            ));
        }
    }
    if let Some(Some(p)) = req.price_annual {
        if p < 0 {
            return Err(ApiError::BadRequest(
                "price_annual must be >= 0 (or null to clear)".to_string(),
            ));
        }
    }
    if let Some(Some(d)) = req.max_devices {
        if !(1..=100_000).contains(&d) {
            return Err(ApiError::BadRequest(
                "max_devices must be between 1 and 100000 (or null to clear)".to_string(),
            ));
        }
    }
    if let Some(Some(a)) = req.max_api_calls {
        if a < 0 {
            return Err(ApiError::BadRequest(
                "max_api_calls must be >= 0 (or null to clear)".to_string(),
            ));
        }
    }
    Ok(())
}

/// Deserialize a tri-state nullable-optional field (JSON Merge Patch, RFC
/// 7396): absent → `None` (unchanged), explicit `null` → `Some(None)` (clear),
/// value → `Some(Some(v))` (set). Paired with `#[serde(default)]`, which
/// supplies `None` when the key is absent.
fn double_option<'de, T, D>(de: D) -> Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    Deserialize::deserialize(de).map(Some)
}

/// Update mutable product fields (partial). All fields optional; absent fields
/// are left unchanged. Mirrors `PatchPlanRequest` so a product can be renamed
/// or retired/reactivated (`is_active`) — the soft-disable lifecycle. There is
/// deliberately no hard delete: licenses FK products and audit lineage must be
/// preserved; retire via `is_active = false` (issuing new licenses against an
/// inactive product is then rejected).
#[derive(Debug, Serialize, Deserialize, ToSchema, Validate)]
pub struct PatchProductRequest {
    #[validate(length(min = 1, max = 255))]
    pub name: Option<String>,
    #[validate(length(max = 1000))]
    pub description: Option<String>,
    /// Retire (`false`) or reactivate (`true`) the product. An inactive
    /// product issues no new licence, and its existing licences stop
    /// validating.
    ///
    /// **An administrator's decision, not the product key's.** The billing
    /// kill-switch turns a product off by this flag when its publisher stops
    /// paying; a key that may edit the product's name must not be able to turn
    /// it back on. Needs an admin key; one restricted to a tenant must belong
    /// to the product's owner, and may not switch back on a product the
    /// billing kill-switch turned off — only an unrestricted admin key may.
    /// A hand-made change replaces the billing switch's: the next payment no
    /// longer restores the product, and the next lapse turns it off again.
    pub is_active: Option<bool>,
    /// When present, sets whether the product requires the GPV second factor.
    pub require_gpv: Option<bool>,
    /// Short code for licence keys. Changing it affects keys minted *from now
    /// on*; keys already issued are stored, not recomputed, so no customer's
    /// key stops working.
    pub key_slug: Option<String>,
    /// Move the product to another tenant.
    ///
    /// **Why this is settable at all.** A product records its owner from the
    /// request's tenant context at creation, so a call that forgot
    /// `X-Tenant-Id` lands on the default tenant. That was cosmetic while the
    /// catalogue was global; now that ownership is ENFORCED it means the
    /// product is invisible to the tenant it belongs to, forever — there is no
    /// delete route either.
    ///
    /// Restricted to an UNRESTRICTED ADMIN key — not a tenant-bound key, not an
    /// admin narrowed by `X-Act-As-Tenant`, and not a product key: an ISV or a
    /// gateway must not be able to hand a product to somebody else, nor take
    /// one. This is an operator correction, not a feature of the catalogue.
    pub tenant_id: Option<String>,
    /// Replace the Python distributions this product's licences may install
    /// from the package index. Names are PEP 503-normalised, each kept once.
    /// `[]` takes every package off sale.
    ///
    /// Restricted to an UNRESTRICTED ADMIN key, like `tenant_id`: a name
    /// written here opens the index's files to this product's licences, so a
    /// vendor's key listing another vendor's package would hand it out.
    pub packages: Option<Vec<String>>,
}

/// Patch a product (partial update).
/// Refuse a tenant-bound key touching another tenant's product.
///
/// **Products and plans were a deliberately GLOBAL catalogue**, and that was
/// right while the engine owner was the only one who could write to it. It stops
/// being right the moment a key is issued to an ISV: an admin-tier key bound to
/// one tenant could read every other tenant's products and attach a plan to a
/// product it does not own.
///
/// The routes already documented a `403 Forbidden — product does not belong to
/// tenant` that could not happen. This is the check that makes the contract
/// true.
///
/// An UNBOUND key still sees everything — the engine owner's master key and the
/// trusted gateway, which legitimately act for every tenant.
async fn assert_product_access(
    http_req: &HttpRequest,
    state: &web::Data<AppState>,
    product_id: Uuid,
) -> Result<(), ApiError> {
    let product = ProductRepository::get_by_id(state.db(), product_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product {product_id} not found")))?;
    // And a confined key's product is the only one it may touch.
    crate::middleware::enforce_product_scope_slug(http_req, &product.slug)?;
    enforce_tenant_ownership(http_req, &product.tenant_id)
}

#[utoipa::path(
    patch,
    path = "/api/v1/products/{id}",
    request_body = PatchProductRequest,
    responses(
        (status = 200, description = "Product updated", body = Product),
        (status = 403, description = "Not this product's key or an admin; `is_active` sent without admin authority over the product's owner, or to switch back on a product the billing kill-switch turned off by anything but an unrestricted admin key; or `tenant_id` or `packages` sent by anything but an unrestricted admin key"),
        (status = 400, description = "A `packages` entry is not a Python distribution name, or the list is too long"),
        (status = 404, description = "Product not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn patch_product(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    req: Json<PatchProductRequest>,
) -> Result<HttpResponse, ApiError> {
    // Global catalog mutation — admin-tier only (C1).
    crate::middleware::require_admin_or_confined(&http_req)?;
    let id = path.into_inner();

    let mut product = ProductRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product {} not found", id)))?;
    enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    crate::middleware::require_admin_or_product_slug(&http_req, &product.slug)?;

    let mut moved_to: Option<String> = None;
    if let Some(new_tenant) = &req.tenant_id {
        // Only an ADMINISTRATOR that reaches every tenant may move a product
        // between them. Two halves, both required:
        //
        // * admin. This tested the tenant binding alone, and a product key has
        //   none — it acts for every customer of its product — so the key
        //   confined to product A could hand A to any tenant it named. Being
        //   allowed to edit a product's name is not being allowed to give it
        //   away;
        // * unrestricted. A bound key, or an admin narrowed by
        //   `X-Act-As-Tenant`, would be reassigning ownership of something it
        //   merely holds.
        require_unrestricted_admin(&http_req, "moving a product between tenants")?;
        let new_tenant = new_tenant.trim();
        if new_tenant.is_empty() {
            return Err(ApiError::BadRequest(
                "tenant_id must not be empty".to_string(),
            ));
        }
        if new_tenant != product.tenant_id {
            warn!(
                "Product {} moved from tenant {} to {}",
                product.id, product.tenant_id, new_tenant
            );
            moved_to = Some(new_tenant.to_string());
        }
    }

    if let Some(active) = req.is_active {
        // Whether a product is on is the billing kill-switch's flag. The
        // product's own key edits its name; it does not undo the switch.
        crate::middleware::require_tenant_admin(&http_req, &product.tenant_id).map_err(|_| {
            ApiError::Forbidden(
                "switching a product on or off needs an admin key for its owner".to_string(),
            )
        })?;
        // And an admin restricted to the owner IS the owner — the publisher
        // the switch acts against. Switching back on what billing switched
        // off is the operator's.
        if active && !product.is_active {
            let restricted = http_req
                .extensions()
                .get::<crate::middleware::tenant::RequestTenantScope>()
                .and_then(|s| s.0.clone())
                .is_some();
            if restricted
                && ProductRepository::is_deactivated_by_billing(state.db(), product.id).await?
            {
                return Err(ApiError::Forbidden(
                    "this product was switched off by billing; it comes back when the \
                     subscription is paid, or by an operator"
                        .to_string(),
                ));
            }
        }
    }

    let packages = match &req.packages {
        Some(candidates) => {
            require_unrestricted_admin(&http_req, "putting a package on sale")?;
            Some(validated_packages(candidates)?)
        }
        None => None,
    };

    if let Some(name) = &req.name {
        product.name = name.clone();
    }
    if let Some(description) = &req.description {
        product.description = Some(description.clone());
    }
    if let Some(require_gpv) = req.require_gpv {
        product.require_gpv = require_gpv;
    }
    if let Some(key_slug) = &req.key_slug {
        product.key_slug = validated_key_slug(key_slug)?;
    }
    product.updated_at = chrono::Utc::now();

    // Each column only when asked for: writing back the whole row read above
    // would undo a kill-switch or a move that committed in between.
    ProductRepository::update_details(state.db(), &product).await?;
    if let Some(active) = req.is_active {
        ProductRepository::set_active(state.db(), product.id, active).await?;
    }
    if let Some(to) = &moved_to {
        ProductRepository::set_tenant(state.db(), product.id, to).await?;
    }
    if let Some(packages) = &packages {
        ProductRepository::set_packages(state.db(), product.id, packages).await?;
    }

    let product = ProductRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product {} not found", id)))?;
    Ok(HttpResponse::Ok().json(product))
}

/// Create a new product
#[utoipa::path(
    post,
    path = "/api/v1/products",
    request_body = CreateProductRequest,
    responses(
        (status = 201, description = "Product created successfully", body = Product),
        (status = 400, description = "Bad request"),
        (status = 403, description = "Forbidden - tenant mismatch"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn create_product(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    req: Json<CreateProductRequest>,
) -> Result<HttpResponse, ApiError> {
    // Global catalog mutation — admin-tier only (C1).
    require_admin(&http_req)?;
    // Record WHO the product belongs to, from the request's tenant context (the
    // same resolution `create_license` uses). Reads stay global — the catalog is
    // shared — but the billing kill-switch needs to know whose products to
    // deactivate when their platform subscription lapses, and an ISV whose
    // products carried no owner could never be cut off at all.
    //
    // Resolving the actor is the edge's job; everything after it is not. The
    // uniqueness check and the key_slug rule now live in the catalog service,
    // so the CLI — which writes these same rows — cannot skip them, which it
    // did.
    let tenant_id = http_req
        .extensions()
        .get::<String>()
        .cloned()
        .unwrap_or_else(|| state.config().tenancy.default_tenant.clone());

    // An ISV who may create products could create them without end, and
    // nothing could be taken back — deactivation was the only removal the
    // engine offered, so every row an adversary added stayed. Deletion closes
    // the second half of that; this closes the first.
    let cap = state.config().catalog.resolved_max_products_per_tenant();
    if ProductRepository::count_for_tenant(state.db(), &tenant_id).await? as usize >= cap {
        return Err(ApiError::Refused {
            reason: sawabona_core::catalog::refusals::CATALOGUE_FULL,
            status: actix_web::http::StatusCode::CONFLICT,
            message: format!(
                "This organisation already holds {cap} products, which is as \
                 many as this engine keeps. Delete one that nothing points at, \
                 or raise SAWABONA_CATALOG__MAX_PRODUCTS_PER_TENANT."
            ),
            resets_at: None,
        });
    }

    let product = catalog::create_product(
        state.db(),
        catalog::NewProduct {
            tenant_id,
            name: req.name.clone(),
            slug: req.slug.clone(),
            version: req.version.clone(),
            key_slug: req.key_slug.clone(),
            description: req.description.clone(),
            require_gpv: req.require_gpv,
            issues_key: req.issues_key.unwrap_or(true),
        },
    )
    .await?;

    Ok(HttpResponse::Created().json(product))
}

/// Get product by ID
#[utoipa::path(
    get,
    path = "/api/v1/products/{id}",
    responses(
        (status = 200, description = "Product found", body = Product),
        (status = 403, description = "Forbidden - product does not belong to tenant"),
        (status = 404, description = "Product not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn get_product(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let id = path.into_inner();

    let product = ProductRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product {} not found", id)))?;
    enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    // A product key reads its own products. These reads were tenant-checked
    // only, and a product key is bound to no tenant: it read every vendor's
    // product rows, owner and key segment included.
    enforce_product_scope_slug(&http_req, &product.slug)?;

    Ok(HttpResponse::Ok().json(product))
}

/// Get a product by its canonical slug.
///
/// Direct management lookup so callers resolving a product from its slug (e.g.
/// the SaaS gateway) hit the indexed `get_by_slug` query instead of paging the
/// whole catalog and filtering client-side (C11).
#[utoipa::path(
    get,
    path = "/api/v1/products/by-slug/{slug}",
    responses(
        (status = 200, description = "Product found", body = Product),
        (status = 404, description = "Product not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn get_product_by_slug(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    let slug = path.into_inner();
    // Before the lookup, so a confined key cannot tell another vendor's
    // product (403) from a slug that does not exist (404).
    enforce_product_scope_slug(&http_req, &slug)?;

    let product = ProductRepository::get_by_slug(state.db(), &slug)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product with slug {} not found", slug)))?;
    enforce_tenant_ownership(&http_req, &product.tenant_id)?;

    Ok(HttpResponse::Ok().json(product))
}

/// Default / hard-max page sizes for the catalog listings (C5). The hard max
/// bounds the response so a listing can never return the entire table at once.
const LIST_DEFAULT_LIMIT: i64 = 50;
const LIST_MAX_LIMIT: i64 = 200;

/// Query string for the paginated catalog listings.
#[derive(Debug, Deserialize, ToSchema)]
pub struct ListCatalogQuery {
    /// Page size. Defaults to 50, clamped to [1, 200].
    pub limit: Option<i64>,
    /// Opaque cursor from the previous response's `next_cursor`. Omit for page 1.
    pub cursor: Option<String>,
}

/// Paginated wrapper around a product listing.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct ProductListResponse {
    pub items: Vec<Product>,
    pub limit: i64,
    pub next_cursor: Option<String>,
}

/// Paginated wrapper around a plan listing.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PlanListResponse {
    pub items: Vec<Plan>,
    pub limit: i64,
    pub next_cursor: Option<String>,
}

/// List products (global catalog) with cursor-based pagination (C5).
///
/// Ordered by `(created_at DESC, id DESC)`; advance by passing the previous
/// response's `next_cursor` back as `?cursor=`. For an exact lookup use
/// `GET /api/v1/products/by-slug/{slug}` instead of scanning.
#[utoipa::path(
    get,
    path = "/api/v1/products",
    params(
        ("limit" = Option<i64>, Query, description = "Page size (default 50, max 200)"),
        ("cursor" = Option<String>, Query, description = "Opaque cursor from the previous response's next_cursor"),
    ),
    responses(
        (status = 200, description = "Paginated list of products", body = ProductListResponse),
        (status = 400, description = "Malformed cursor"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn list_products(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<ListCatalogQuery>,
) -> Result<HttpResponse, ApiError> {
    use crate::handlers::pagination::{
        clamp_limit, decode_cursor, encode_cursor, ListCursorPayload,
    };

    let limit = clamp_limit(query.limit, LIST_DEFAULT_LIMIT, LIST_MAX_LIMIT);
    let cursor = match query.cursor.as_deref() {
        Some(c) if !c.is_empty() => {
            let p = decode_cursor(c)?;
            Some((p.created_at, p.id))
        }
        _ => None,
    };

    // A tenant-bound key sees only its own catalogue. An unbound one — the
    // engine owner, the trusted gateway — still sees everything.
    use actix_web::HttpMessage;
    let scope = http_req
        .extensions()
        .get::<crate::middleware::tenant::RequestTenantScope>()
        .and_then(|s| s.0.clone());
    // A product key lists its own products, filtered in the same statement as
    // the page so no other vendor's row is ever loaded.
    let slugs = product_scope_slugs(&http_req);
    let products = ProductRepository::list_paginated_scoped(
        state.db(),
        limit,
        cursor,
        scope.as_deref(),
        slugs.as_deref(),
    )
    .await?;

    let next_cursor = if products.len() as i64 == limit {
        products.last().map(|p| {
            encode_cursor(&ListCursorPayload {
                created_at: p.created_at,
                id: p.id,
            })
        })
    } else {
        None
    };

    Ok(HttpResponse::Ok().json(ProductListResponse {
        items: products,
        limit,
        next_cursor,
    }))
}

/// Every package on sale, and the products whose licences open it.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct PackageOwnersResponse {
    /// PEP 503-normalised package name to the slugs of the active products
    /// that list it, sorted. A package no active product lists is absent.
    pub packages: std::collections::BTreeMap<String, Vec<String>>,
}

/// The package index's registry: which product's licence opens which package.
///
/// Read by the gateway in front of the private package index, which asks it
/// again within a minute, so a package put on sale with
/// `PATCH /api/v1/products/{id}` is served without a deployment. One query
/// over the catalogue, whose size is the number of products we sell.
#[utoipa::path(
    get,
    path = "/api/v1/packages",
    responses(
        (status = 200, description = "Packages on sale and the products that open them", body = PackageOwnersResponse),
        (status = 403, description = "Not an unrestricted admin key"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn list_package_owners(
    http_req: HttpRequest,
    state: web::Data<AppState>,
) -> Result<HttpResponse, ApiError> {
    require_unrestricted_admin(&http_req, "reading the package registry")?;
    let mut packages = std::collections::BTreeMap::<String, Vec<String>>::new();
    for (package, slug) in ProductRepository::package_owners(state.db()).await? {
        packages.entry(package).or_default().push(slug);
    }
    Ok(HttpResponse::Ok().json(PackageOwnersResponse { packages }))
}

/// Create a new plan
#[utoipa::path(
    post,
    path = "/api/v1/plans",
    request_body = CreatePlanRequest,
    responses(
        (status = 201, description = "Plan created successfully", body = Plan),
        (status = 400, description = "Bad request"),
        (status = 403, description = "Forbidden - product does not belong to tenant"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn create_plan(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    req: Json<CreatePlanRequest>,
) -> Result<HttpResponse, ApiError> {
    // Global catalog mutation — admin-tier only (C1).
    crate::middleware::require_admin_or_confined(&http_req)?;
    // Attaching a plan to a product you do not own is a catalogue mutation on
    // somebody else's product — the most valuable one there is, since the plan
    // is what a licence is sold against.
    assert_product_access(&http_req, &state, req.product_id).await?;

    // **The cap, where creating is refused rather than where the catalogue
    // stops building.** `SAWABONA_CATALOG__MAX_PLANS` was read only by the
    // snapshot builder, so a product could be grown past it and the symptom
    // was a signed catalogue that answered 503 — a product nobody could sell
    // through, for a reason nothing said at the time it was caused.
    let cap = state.config().catalog.resolved_max_plans();
    if PlanRepository::count_for_product(state.db(), req.product_id).await? as usize >= cap {
        return Err(ApiError::Refused {
            reason: sawabona_core::catalog::refusals::CATALOGUE_FULL,
            status: actix_web::http::StatusCode::CONFLICT,
            message: format!(
                "This product already holds {cap} plans, which is as many as \
                  this engine keeps. Delete one that nothing points at, or raise \
                  SAWABONA_CATALOG__MAX_PLANS."
            ),
            resets_at: None,
        });
    }

    // Everything below the authorization check is now the catalog service's:
    // the blank-tier refusal, the active-product check, both uniqueness checks,
    // the schema validation, the plan-and-revision transaction, and the
    // post-commit broadcast. The CLI writes these same rows and had none of it.
    let plan = catalog::create_plan(
        state.db(),
        catalog::NewPlan {
            product_id: req.product_id,
            name: req.name.clone(),
            slug: req.slug.clone(),
            tier: req.tier.clone(),
            price_monthly: req.price_monthly,
            price_annual: req.price_annual,
            max_devices: req.max_devices,
            max_api_calls: req.max_api_calls,
            description: req.description.clone(),
            features: req.features.clone(),
            lease_ttl_secs: req.lease_ttl_secs,
            device_capped: req.device_capped,
            metadata: req
                .metadata
                .clone()
                .unwrap_or_else(|| serde_json::json!({})),
            actor: actor_api_key_hash(&http_req),
        },
        state.plan_pubsub(),
    )
    .await?;

    Ok(HttpResponse::Created().json(plan))
}

/// Update a plan.  Records a new `plan_revisions` row on every
/// successful write that touches `metadata` (and bumps `updated_at`
/// regardless).
#[utoipa::path(
    patch,
    path = "/api/v1/plans/{id}",
    request_body = PatchPlanRequest,
    responses(
        (status = 200, description = "Plan updated", body = Plan),
        (status = 404, description = "Plan not found"),
        (status = 422, description = "Metadata does not match published schema"),
    )
)]
pub async fn patch_plan(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    req: Json<PatchPlanRequest>,
) -> Result<HttpResponse, ApiError> {
    // Global catalog mutation — admin-tier only (C1).
    crate::middleware::require_admin_or_confined(&http_req)?;
    let plan_id = path.into_inner();
    check_patch_plan_ranges(&req)?;

    let mut plan = PlanRepository::get_by_id(state.db(), plan_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Plan {plan_id} not found")))?;
    // A plan carries no tenant of its own; the product it belongs to does.
    assert_product_access(&http_req, &state, plan.product_id).await?;

    let metadata_changed = req.metadata.is_some();
    if let Some(new_meta) = &req.metadata {
        validate_metadata(&state, plan.product_id, new_meta).await?;
        plan.metadata = new_meta.clone();
    }
    if let Some(name) = &req.name {
        plan.name = name.clone();
    }
    // Tri-state (RFC 7396) for the nullable columns: the outer `Some` means the
    // key was sent, and its inner value — a value or `None` for `null` — is what
    // the column becomes. Absent leaves the column as it is.
    if let Some(desc) = &req.description {
        plan.description = desc.clone();
    }
    if let Some(p) = req.price_monthly {
        plan.price_monthly = p;
    }
    if let Some(p) = req.price_annual {
        plan.price_annual = p;
    }
    if let Some(d) = req.max_devices {
        plan.max_devices = d;
    }
    if let Some(a) = req.max_api_calls {
        plan.max_api_calls = a;
    }
    if let Some(features) = &req.features {
        plan.features = features.clone();
    }
    // Tri-state (RFC 7396): Some(Some(v)) sets, Some(None) clears, None leaves.
    match req.lease_ttl_secs {
        Some(Some(ttl)) => {
            if ttl < 1 {
                return Err(ApiError::BadRequest(
                    "lease_ttl_secs must be >= 1 (or null to clear)".to_string(),
                ));
            }
            plan.lease_ttl_secs = Some(ttl);
        }
        Some(None) => plan.lease_ttl_secs = None, // explicit clear → named-device
        None => {}                                // absent → unchanged
    }
    if let Some(active) = req.is_active {
        plan.is_active = active;
    }
    if let Some(dc) = req.device_capped {
        plan.device_capped = dc;
    }
    plan.updated_at = chrono::Utc::now();

    // C8: the metadata update (which advances the plan "head") and the new audit
    // revision must commit in ONE transaction — the head must never advance
    // without a matching chain entry. The revision is built only when metadata
    // actually changed; a price edit is not chain history.
    let revision = metadata_changed.then(|| {
        PlanRevision::new(
            plan.id,
            catalog::extract_schema_version(&plan.metadata),
            plan.metadata.clone(),
            actor_api_key_hash(&http_req),
        )
    });

    // One call: the transaction, the conditional revision, and the broadcast.
    // The CLI updates these same rows and announced nothing, so gateways served
    // the previous plan until their cache TTL expired.
    catalog::update_plan(state.db(), &plan, revision.as_ref(), state.plan_pubsub()).await?;

    // **A configuration built once is a catalogue frozen once.** The billing
    // portal's plan list is assembled from the product's prices and then
    // remembered, so a plan withdrawn here stayed on offer there — withdrawn
    // from the site, unknown to the gateway's registry, and still one click
    // from a paying customer. Forgetting it costs one rebuild on the next
    // portal open.
    if let Err(e) = sawabona_core::db::repositories::clear_product_portal_configuration(
        state.db(),
        plan.product_id,
    )
    .await
    {
        warn!(
            "Plan {} changed but the portal configuration for product {} could \
             not be forgotten ({e}) — it may still offer the old plan list",
            plan.id, plan.product_id
        );
    }

    Ok(HttpResponse::Ok().json(plan))
}

/// `DELETE /api/v1/plans/{id}`
///
/// **Until this existed a plan could only be deactivated.** That answers an
/// operator who wants it off the page, and nothing else: a plan created by
/// mistake stayed for ever, and anybody who may create plans could grow the
/// table without bound because nothing they added could be taken back. The
/// cap the engine had was checked where a catalogue SNAPSHOT is built, so the
/// consequence of passing it was a product nobody could sell through.
///
/// A plan somebody bought is refused, with what holds it named. A licence is
/// the record of a sale and outlives the plan it was sold on, so cascading
/// through it is not on offer at any price.
#[utoipa::path(
    delete,
    path = "/api/v1/plans/{id}",
    params(("id" = Uuid, Path, description = "Plan id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "No such plan"),
        (status = 409, description = "Something still points at it", body = sawabona_core::db::repositories::plan_repository::PlanHolders),
    ),
    tag = "products",
)]
pub async fn delete_plan(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    crate::middleware::require_admin_or_confined(&http_req)?;
    let plan_id = path.into_inner();

    let plan = PlanRepository::get_by_id(state.db(), plan_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Plan {plan_id} not found")))?;
    assert_product_access(&http_req, &state, plan.product_id).await?;

    let holders = PlanRepository::holders(state.db(), plan_id).await?;
    if !holders.is_empty() {
        return Err(ApiError::Refused {
            reason: sawabona_core::catalog::refusals::PLAN_IN_USE,
            status: actix_web::http::StatusCode::CONFLICT,
            message: format!(
                "Plan {} cannot be deleted: {} still point at it. \
                 Deactivate it instead (PATCH is_active=false) — it then leaves \
                 the catalogue and no new licence can be sold on it.",
                plan.slug,
                holders.describe()
            ),
            resets_at: None,
        });
    }

    PlanRepository::delete(state.db(), plan_id).await?;
    tracing::warn!(
        "Plan {} ({}) deleted from product {}",
        plan.slug,
        plan_id,
        plan.product_id
    );
    Ok(HttpResponse::NoContent().finish())
}

/// `DELETE /api/v1/products/{id}`
///
/// Takes the product's price mappings, store mappings, published plan schemas,
/// webhook endpoints and plans with it, in one transaction. Refused while a
/// licence, a usage right or an OPEN CHECKOUT points at it — somebody at a
/// payment page right now would otherwise pay for a product the engine can no
/// longer resolve, which is the shape that takes money and delivers nothing.
///
/// This is also what makes a departing vendor's erasure real. Offboarding
/// revoked their licences and then DEACTIVATED their products and plans,
/// because deactivation was all the engine offered — so a customer who asked
/// to be erased kept their catalogue in our database for ever.
#[utoipa::path(
    delete,
    path = "/api/v1/products/{id}",
    params(("id" = Uuid, Path, description = "Product id")),
    responses(
        (status = 204, description = "Deleted, with its plans and prices"),
        (status = 404, description = "No such product"),
        (status = 409, description = "Something still points at it", body = sawabona_core::db::repositories::product_repository::ProductHolders),
    ),
    tag = "products",
)]
pub async fn delete_product(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    crate::middleware::require_admin_or_confined(&http_req)?;
    let product_id = path.into_inner();

    let product = ProductRepository::get_by_id(state.db(), product_id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product {product_id} not found")))?;
    assert_product_access(&http_req, &state, product_id).await?;

    let holders = ProductRepository::holders(state.db(), product_id).await?;
    if !holders.is_empty() {
        return Err(ApiError::Refused {
            reason: sawabona_core::catalog::refusals::PRODUCT_IN_USE,
            status: actix_web::http::StatusCode::CONFLICT,
            message: format!(
                "Product {} cannot be deleted: {} still point at it. \
                 Deactivate it instead (PATCH is_active=false) — every licence \
                 on it then refuses, and nothing new can be bought.",
                product.slug,
                holders.describe()
            ),
            resets_at: None,
        });
    }

    ProductRepository::delete(state.db(), product_id).await?;
    tracing::warn!(
        "Product {} ({}) deleted with its plans and prices, tenant {}",
        product.slug,
        product_id,
        product.tenant_id
    );
    Ok(HttpResponse::NoContent().finish())
}

/// Get plan by ID
#[utoipa::path(
    get,
    path = "/api/v1/plans/{id}",
    responses(
        (status = 200, description = "Plan found", body = Plan),
        (status = 403, description = "Forbidden - plan does not belong to tenant"),
        (status = 404, description = "Plan not found"),
        (status = 500, description = "Internal server error")
    )
)]
pub async fn get_plan(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
) -> Result<HttpResponse, ApiError> {
    let id = path.into_inner();

    let plan = PlanRepository::get_by_id(state.db(), id)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Plan {} not found", id)))?;
    // A plan carries no tenant of its own; the product it belongs to does.
    assert_product_access(&http_req, &state, plan.product_id).await?;

    Ok(HttpResponse::Ok().json(plan))
}

/// List plans by product.  Accepts either a product UUID or a product slug
/// in the path — a gateway usually calls the slug variant.
#[utoipa::path(
    get,
    path = "/api/v1/products/{product_id_or_slug}/plans",
    params(
        ("limit" = Option<i64>, Query, description = "Page size (default 50, max 200)"),
        ("cursor" = Option<String>, Query, description = "Opaque cursor from the previous response's next_cursor"),
    ),
    responses(
        (status = 200, description = "Paginated list of plans", body = PlanListResponse),
        (status = 400, description = "Malformed cursor"),
        (status = 404, description = "Product not found"),
    )
)]
pub async fn list_product_plans(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<String>,
    query: web::Query<ListCatalogQuery>,
) -> Result<HttpResponse, ApiError> {
    use crate::handlers::pagination::{
        clamp_limit, decode_cursor, encode_cursor, ListCursorPayload,
    };

    let id_or_slug = path.into_inner();

    let product = if let Ok(uuid) = Uuid::parse_str(&id_or_slug) {
        ProductRepository::get_by_id(state.db(), uuid).await?
    } else {
        // Scope first for a slug, so its existence is not told apart.
        enforce_product_scope_slug(&http_req, &id_or_slug)?;
        // Products are global; the slug uniquely identifies a row.
        ProductRepository::get_by_slug(state.db(), &id_or_slug).await?
    };
    let product = product.ok_or_else(|| ApiError::NotFound("Product not found".to_string()))?;
    enforce_tenant_ownership(&http_req, &product.tenant_id)?;
    enforce_product_scope_slug(&http_req, &product.slug)?;

    let limit = clamp_limit(query.limit, LIST_DEFAULT_LIMIT, LIST_MAX_LIMIT);
    let cursor = match query.cursor.as_deref() {
        Some(c) if !c.is_empty() => {
            let p = decode_cursor(c)?;
            Some((p.created_at, p.id))
        }
        _ => None,
    };

    let plans =
        PlanRepository::list_by_product_paginated(state.db(), product.id, limit, cursor).await?;

    let next_cursor = if plans.len() as i64 == limit {
        plans.last().map(|p| {
            encode_cursor(&ListCursorPayload {
                created_at: p.created_at,
                id: p.id,
            })
        })
    } else {
        None
    };

    Ok(HttpResponse::Ok().json(PlanListResponse {
        items: plans,
        limit,
        next_cursor,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    // The tri-state lease_ttl_secs is the subtle part (serde can't natively
    // tell "absent" from "explicit null"); lock the RFC 7396 contract.
    #[test]
    fn test_patch_lease_ttl_tristate_distinguishes_absent_null_value() {
        // Absent → None (leave unchanged).
        let absent: PatchPlanRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(absent.lease_ttl_secs, None);

        // Explicit null → Some(None) (clear back to named-device).
        let cleared: PatchPlanRequest =
            serde_json::from_str(r#"{"lease_ttl_secs": null}"#).unwrap();
        assert_eq!(cleared.lease_ttl_secs, Some(None));

        // Value → Some(Some(v)) (set floating TTL).
        let set: PatchPlanRequest = serde_json::from_str(r#"{"lease_ttl_secs": 3600}"#).unwrap();
        assert_eq!(set.lease_ttl_secs, Some(Some(3600)));
    }

    // The same contract for the four nullable columns. A console that clears a
    // field sends null; a plain Option read null as absent, so the annual price,
    // the limits and the description could never be removed.
    #[test]
    fn test_patch_nullable_fields_distinguish_absent_null_value() {
        let absent: PatchPlanRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(absent.description, None);
        assert_eq!(absent.price_annual, None);
        assert_eq!(absent.max_devices, None);
        assert_eq!(absent.max_api_calls, None);

        let cleared: PatchPlanRequest = serde_json::from_str(
            r#"{"description": null, "price_annual": null, "max_devices": null, "max_api_calls": null}"#,
        )
        .unwrap();
        assert_eq!(cleared.description, Some(None));
        assert_eq!(cleared.price_annual, Some(None));
        assert_eq!(cleared.max_devices, Some(None));
        assert_eq!(cleared.max_api_calls, Some(None));
        assert!(
            check_patch_plan_ranges(&cleared).is_ok(),
            "null has no range"
        );

        let set: PatchPlanRequest = serde_json::from_str(
            r#"{"description": "For teams", "price_annual": 9900, "max_devices": 3, "max_api_calls": 5000}"#,
        )
        .unwrap();
        assert_eq!(set.description, Some(Some("For teams".to_string())));
        assert_eq!(set.price_annual, Some(Some(9900)));
        assert_eq!(set.max_devices, Some(Some(3)));
        assert_eq!(set.max_api_calls, Some(Some(5000)));
        assert!(check_patch_plan_ranges(&set).is_ok());

        for bad in [
            r#"{"max_devices": 0}"#,
            r#"{"max_devices": 100001}"#,
            r#"{"price_annual": -1}"#,
            r#"{"max_api_calls": -1}"#,
        ] {
            let req: PatchPlanRequest = serde_json::from_str(bad).unwrap();
            assert!(
                check_patch_plan_ranges(&req).is_err(),
                "{bad} must be refused"
            );
        }
    }
}
