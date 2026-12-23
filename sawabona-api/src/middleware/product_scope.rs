//! A key confined to one product.
//!
//! Three tiers existed: admin, write, read-only — and a tenant binding that
//! narrows any of them to one customer. None of that fits a gateway, which
//! acts for every one of its customers and needs a handful of admin routes for
//! its own product. So every gateway held an admin key, and on 2026-09-07 six
//! of them could mint, revoke and transfer any product's licences, read every
//! customer and configure every payment provider (security review, n° 4).
//!
//! A product key (`api_keys.product_keys`, `<key>:<slug>`) is a write-tier key
//! with two extra rules, both enforced here:
//!
//! * every resource it touches belongs to its product — a licence, a device,
//!   a checkout, a delivery endpoint, a plan; and
//! * the admin routes it may use are those of its product (prices, plan
//!   schema, delivery endpoints). Everything that belongs to a TENANT rather
//!   than to a product — its payment accounts, its signing key, its branding —
//!   and provider configuration, refunds, the unresolved queue, read tokens and
//!   product creation stay admin-only. See [`require_tenant_admin`].
//!
//! The scope is stamped by the auth middleware as the product SLUG. A handler
//! that holds a product id asks the database once for the slug; that lookup
//! happens only on product-scoped requests, so an unconfined key pays nothing.

use actix_web::{HttpMessage, HttpRequest};
use sawabona_core::db::repositories::{LicenseRepository, ProductRepository};
use uuid::Uuid;

use crate::error::ApiError;
use crate::middleware::auth::IsAdminRequest;
use crate::middleware::tenant::RequestTenantScope;
use crate::state::AppState;

/// The products an API key is confined to. Stamped on every API-key request;
/// `None` for an unconfined key (and for JWT auth).
///
/// A SET, because a bundle is sold per member: a gateway selling one publishes
/// a price for every product in it and the purchase mints one licence each.
#[derive(Clone, Debug, Default)]
pub struct RequestProductScope(pub Option<Vec<String>>);

fn scope_of(req: &HttpRequest) -> Option<Vec<String>> {
    req.extensions()
        .get::<RequestProductScope>()
        .and_then(|s| s.0.clone())
}

/// The product slugs this request's key is confined to, or `None` for an
/// unconfined key — what a listing filters on in its query.
pub fn product_scope_slugs(req: &HttpRequest) -> Option<Vec<String>> {
    scope_of(req)
}

/// How a refusal names what the key may reach, for a log line.
fn named(scope: &[String]) -> String {
    scope.join(", ")
}

fn is_admin(req: &HttpRequest) -> bool {
    req.extensions()
        .get::<IsAdminRequest>()
        .copied()
        .unwrap_or_default()
        .0
}

fn refused() -> ApiError {
    ApiError::Forbidden("This API key is confined to another product".to_string())
}

/// The resource belongs to one of the key's products, or the key is not
/// confined.
pub fn enforce_product_scope_slug(req: &HttpRequest, product_slug: &str) -> Result<(), ApiError> {
    match scope_of(req) {
        Some(scope) if !scope.iter().any(|s| s == product_slug) => Err(refused()),
        _ => Ok(()),
    }
}

/// The resource belongs to the product `product_id`, or the key is not
/// confined. One lookup, and only for a confined key.
pub async fn enforce_product_scope(
    req: &HttpRequest,
    state: &AppState,
    product_id: Uuid,
) -> Result<(), ApiError> {
    let Some(scope) = scope_of(req) else {
        return Ok(());
    };
    let product = ProductRepository::get_by_id(state.db(), product_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
    match product {
        Some(p) if scope.contains(&p.slug) => Ok(()),
        _ => Err(refused()),
    }
}

/// An admin route on a product: admin, or a key confined to THAT product.
pub fn require_admin_or_product_slug(
    req: &HttpRequest,
    product_slug: &str,
) -> Result<(), ApiError> {
    if is_admin(req) {
        return Ok(());
    }
    match scope_of(req) {
        Some(scope) if scope.iter().any(|s| s == product_slug) => Ok(()),
        _ => Err(ApiError::Forbidden(
            "Admin-tier API key, or a key confined to this product, required".to_string(),
        )),
    }
}

/// [`require_admin_or_product_slug`] for a handler holding the product id.
pub async fn require_admin_or_product(
    req: &HttpRequest,
    state: &AppState,
    product_id: Uuid,
) -> Result<(), ApiError> {
    if is_admin(req) {
        return Ok(());
    }
    let Some(scope) = scope_of(req) else {
        return Err(ApiError::Forbidden(
            "Admin-tier API key, or a key confined to this product, required".to_string(),
        ));
    };
    let product = ProductRepository::get_by_id(state.db(), product_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
    match product {
        Some(p) if scope.contains(&p.slug) => Ok(()),
        _ => Err(refused()),
    }
}

/// An admin route whose product is only known further down the handler:
/// admin, or a confined key — the product comparison follows once the
/// resource is loaded. Keeps the refusal before the existence check, so a
/// write key learns nothing from a 404.
pub fn require_admin_or_confined(req: &HttpRequest) -> Result<(), ApiError> {
    if is_admin(req) || scope_of(req).is_some() {
        Ok(())
    } else {
        Err(ApiError::Forbidden(
            "Admin-tier API key required".to_string(),
        ))
    }
}

/// A checkout sells a bundle; a confined key may sell it only when EVERY
/// product in it is one of the key's.
///
/// This accepted a bundle as soon as ONE member was in scope — written when a
/// key held a single slug, and kept when the scope became a set. An A-only key
/// could then open a checkout for an A+B price, and the payment minted B's
/// licence, which that key may not sell. A missing product, an empty member
/// list, or any member outside the scope is refused. One query for the whole
/// bundle.
pub async fn enforce_product_scope_all(
    req: &HttpRequest,
    state: &AppState,
    product_ids: &[Uuid],
) -> Result<(), ApiError> {
    let Some(scope) = scope_of(req) else {
        return Ok(());
    };
    let mut wanted = product_ids.to_vec();
    wanted.sort_unstable();
    wanted.dedup();
    if wanted.is_empty() {
        return Err(refused());
    }
    let found = ProductRepository::get_by_ids(state.db(), &wanted)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
    let all_in_scope = found.len() == wanted.len() && found.iter().all(|p| scope.contains(&p.slug));
    if all_in_scope {
        Ok(())
    } else {
        Err(refused())
    }
}

/// A device names a licence, and the licence names the product.
pub async fn enforce_product_scope_of_license(
    req: &HttpRequest,
    state: &AppState,
    license_id: Uuid,
) -> Result<(), ApiError> {
    if scope_of(req).is_none()
        && req
            .extensions()
            .get::<crate::middleware::auth::RequestEnvironment>()
            .is_none()
    {
        return Ok(());
    }
    let license = LicenseRepository::get_by_id(state.db(), license_id)
        .await
        .map_err(|e| ApiError::InternalServerError(e.to_string()))?;
    match license {
        Some(l) => {
            crate::middleware::auth::enforce_license_environment(req, &l.environment)?;
            enforce_product_scope(req, state, l.product_id).await
        }
        None => Err(refused()),
    }
}

/// The product ids a confined key is limited to — what a listing filters on.
/// `None` for an unconfined key. A confined key whose products do not exist is
/// refused rather than shown everything.
pub async fn scoped_product_ids(
    req: &HttpRequest,
    state: &AppState,
) -> Result<Option<Vec<Uuid>>, ApiError> {
    let Some(scope) = scope_of(req) else {
        return Ok(None);
    };
    let mut ids = Vec::with_capacity(scope.len());
    for slug in &scope {
        if let Some(p) = ProductRepository::get_by_slug(state.db(), slug)
            .await
            .map_err(|e| ApiError::InternalServerError(e.to_string()))?
        {
            ids.push(p.id);
        }
    }
    if ids.is_empty() {
        return Err(ApiError::Forbidden(format!(
            "This API key is confined to {}, and no such product exists",
            named(&scope)
        )));
    }
    Ok(Some(ids))
}

/// An admin route on a TENANT — its payment accounts, its signing key, its
/// branding: an admin-tier key, and when that key is restricted to a tenant
/// (bound to one, or narrowed by `X-Act-As-Tenant`), that tenant.
///
/// **A product key no longer qualifies, by acting as the tenant or otherwise.**
/// It did: a product key plus `X-Act-As-Tenant: T` opened T's tenant routes.
/// But that header is chosen by the caller and grants nothing — it NARROWS a
/// key that already reaches every tenant (see `middleware::tenant`). A product
/// key reaches every tenant only for ITS product's resources; a tenant's
/// signing key and payment accounts belong to no product. So the key for
/// product A could register its own signing key on vendor B, or point B's
/// checkouts at an account it controls, by naming B in a header. Nothing in
/// the engine records which tenants a product key's gateway serves, so there
/// is no authority to check the header against; until a delegation model
/// exists, these routes are an administrator's.
///
/// Reads follow the same rule: a tenant's provider configuration, even
/// redacted, says which providers and accounts that tenant uses, and no
/// gateway holding a product key reads it.
///
/// An admin key narrowed to tenant A is refused on tenant B — the ISV console
/// sends `X-Act-As-Tenant` for every request one ISV makes, and its key is an
/// admin key.
pub fn require_tenant_admin(req: &HttpRequest, tenant: &str) -> Result<(), ApiError> {
    if !is_admin(req) {
        return Err(ApiError::Forbidden(
            "Admin-tier API key required: a tenant's payment accounts, signing key \
             and branding are not a product's"
                .to_string(),
        ));
    }
    let restricted_to = req
        .extensions()
        .get::<RequestTenantScope>()
        .and_then(|s| s.0.clone());
    match restricted_to {
        Some(t) if t != tenant => Err(ApiError::Forbidden(format!(
            "this request is restricted to tenant {t:?} and cannot act for {tenant:?}"
        ))),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::test::TestRequest;

    fn req(product: Option<&str>, admin: bool, acting: Option<&str>) -> HttpRequest {
        let r = TestRequest::default().to_http_request();
        let scope = product.map(|p| p.split('+').map(str::to_string).collect::<Vec<_>>());
        r.extensions_mut().insert(RequestProductScope(scope));
        r.extensions_mut().insert(IsAdminRequest(admin));
        r.extensions_mut()
            .insert(RequestTenantScope(acting.map(str::to_string)));
        r
    }

    #[test]
    fn an_unconfined_key_touches_any_product() {
        assert!(enforce_product_scope_slug(&req(None, false, None), "litatoli").is_ok());
    }

    #[test]
    fn a_confined_key_touches_its_product_and_no_other() {
        let r = req(Some("litatoli"), false, None);
        assert!(enforce_product_scope_slug(&r, "litatoli").is_ok());
        assert!(enforce_product_scope_slug(&r, "nazelo").is_err());
    }

    #[test]
    fn a_key_that_sells_a_bundle_reaches_every_product_in_it_and_nothing_else() {
        let r = req(Some("litatoli+nazelo+pimatika"), false, None);
        for slug in ["litatoli", "nazelo", "pimatika"] {
            assert!(enforce_product_scope_slug(&r, slug).is_ok(), "{slug}");
        }
        assert!(enforce_product_scope_slug(&r, "widget").is_err());
        assert!(require_admin_or_product_slug(&r, "pimatika").is_ok());
        assert!(require_admin_or_product_slug(&r, "gizmo").is_err());
    }

    #[test]
    fn product_admin_routes_open_to_admin_and_to_the_products_own_key() {
        assert!(require_admin_or_product_slug(&req(None, true, None), "nazelo").is_ok());
        assert!(require_admin_or_product_slug(&req(Some("nazelo"), false, None), "nazelo").is_ok());
        assert!(
            require_admin_or_product_slug(&req(Some("nazelo"), false, None), "litatoli").is_err()
        );
        assert!(require_admin_or_product_slug(&req(None, false, None), "nazelo").is_err());
    }

    #[test]
    fn tenant_admin_routes_open_to_an_admin_and_to_no_product_key() {
        // The operator, unrestricted; and an admin narrowed to this tenant.
        assert!(require_tenant_admin(&req(None, true, None), "acme").is_ok());
        assert!(require_tenant_admin(&req(None, true, Some("acme")), "acme").is_ok());
        // An admin narrowed to ANOTHER tenant.
        assert!(require_tenant_admin(&req(None, true, Some("other")), "acme").is_err());
        // A product key naming the tenant in the header: the header is the
        // caller's own choice, so it is no authority.
        assert!(require_tenant_admin(&req(Some("nazelo"), false, Some("acme")), "acme").is_err());
        assert!(require_tenant_admin(&req(Some("nazelo"), false, None), "acme").is_err());
        // An unconfined write key acting as the tenant is still not admin.
        assert!(require_tenant_admin(&req(None, false, Some("acme")), "acme").is_err());
    }
}
