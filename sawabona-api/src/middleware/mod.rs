//! HTTP middleware for Actix-web

pub mod auth;
pub mod client_ip;
pub mod edge;
pub mod logging;
pub mod product_scope;
pub mod rate_limit;
pub mod security;
pub mod security_features;
pub mod tenant;

pub use auth::AuthMiddleware;
pub use edge::{EdgeAuthMiddleware, EdgeSource};
pub use logging::RequestLoggingMiddleware;
pub use product_scope::{
    enforce_product_scope, enforce_product_scope_all, enforce_product_scope_of_license,
    enforce_product_scope_slug, product_scope_slugs, require_admin_or_confined,
    require_admin_or_product, require_admin_or_product_slug, require_tenant_admin,
    scoped_product_ids, RequestProductScope,
};
pub use rate_limit::RateLimitMiddleware;
pub use security::SecurityHeadersMiddleware;
pub use security_features::{SecurityContext, SecurityValidator};
pub use tenant::TenantMiddleware;
