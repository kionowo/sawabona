//! API routes

use actix_cors::Cors;
use actix_http;
use actix_web::{middleware as actix_middleware, web, App};
use utoipa::OpenApi;
#[cfg(feature = "swagger-ui")]
use utoipa_swagger_ui::SwaggerUi;

use crate::catalog_cache::CatalogSnapshotCache;
use crate::error::ApiError;
use crate::handlers;
use crate::middleware;
use crate::state::AppState;

/// OpenAPI documentation
#[derive(OpenApi)]
#[openapi(
    paths(
        handlers::get_tenant_info,
        // Keep each annotated handler listed here: this derive is the machine-
        // readable API contract served at `/api-docs/openapi.json`.
        handlers::create_checkout,
        handlers::create_billing_portal,
        handlers::payment_capabilities,
        handlers::report_subscription_usage,
        handlers::resolve_usage_operation,
        handlers::settle_subscription_usage,
        handlers::list_selectable_providers,
        handlers::product_offers,
        handlers::change_subscription_plan,
        handlers::get_subscription,
        handlers::cancel_subscription_renewal,
        handlers::resume_subscription_renewal,
        handlers::reactivate_subscription,
        handlers::set_tenant_provider_config,
        handlers::clear_tenant_provider_config,
        handlers::map_product_price,
        handlers::list_product_prices,
        handlers::retire_product_prices,
        handlers::unmap_product_price,
        handlers::delete_product,
        handlers::delete_plan,
        handlers::delete_webhook_endpoint_by_url,
        handlers::get_usage_right,
        handlers::record_store_purchase,
        handlers::handle_store_notification,
        handlers::map_store_product,
        handlers::list_unattributed,
        handlers::list_unresolved,
        handlers::handle_tenant_webhook,
        handlers::get_tenant_branding,
        handlers::set_tenant_branding,
        handlers::clear_tenant_branding,
        handlers::signing_keys::get_signing_key,
        handlers::signing_keys::set_signing_key,
        handlers::signing_keys::set_managed_signing_key,
        handlers::signing_keys::clear_signing_key,
        handlers::list_tenant_provider_configs,
        handlers::create_license,
        handlers::get_license,
        handlers::lookup_license_by_key_post,
        handlers::validate_license,
        handlers::mint_package_entitlement,
        handlers::license_heartbeat,
        handlers::revoke_license,
        handlers::activate_license,
        handlers::create_product,
        handlers::get_product,
        handlers::get_product_by_slug,
        handlers::list_products,
        handlers::patch_product,
        handlers::list_package_owners,
        handlers::create_plan,
        handlers::get_plan,
        handlers::list_product_plans,
        handlers::patch_plan,
        handlers::publish_plan_schema,
        handlers::get_plan_by_slug,
        handlers::list_plan_revisions,
        handlers::generate_challenge,
        handlers::verify_proof,
        handlers::track_license_usage_keyless,
        handlers::list_devices,
        handlers::deactivate_device,
        handlers::delete_device,
        handlers::create_webhook_endpoint,
        handlers::list_webhook_endpoints,
        handlers::delete_webhook_endpoint,
        handlers::health::health_check,
        handlers::list_licenses,
        handlers::list_issued_licenses,
        handlers::get_issued_license,
        handlers::list_issued_license_devices,
        handlers::revoke_issued_license,
        handlers::rotate_license,
        handlers::reissue_license,
        handlers::transfer_license,
        handlers::get_pending_license_key,
        handlers::issue_offline_license_token,
        handlers::issue_own_offline_token,
        handlers::get_catalog_snapshot,
        handlers::get_catalog_public_key,
        handlers::get_catalogue,
        handlers::get_markets,
        handlers::list_product_audit,
        handlers::list_unresolved_attempts,
        handlers::summarise_unresolved_attempts,
        handlers::release_own_device,
        handlers::patch_webhook_endpoint,
        handlers::create_read_token,
        handlers::list_read_tokens,
        handlers::revoke_read_token,
        handlers::handle_webhook,
        handlers::list_providers,
        handlers::get_provider,
        handlers::get_tenant_provider_config,
        handlers::update_provider,
        handlers::test_provider_health,
        handlers::list_refund_queue,
        handlers::record_refund_completed,
        handlers::resolve_payment_incident,
    ),
    components(
        schemas(
            handlers::ResolveUsageOperationRequest,
            handlers::RefundRecorded,
            handlers::MarketsResponse,
            handlers::MarketLine,
            handlers::signing_keys::RegisterSigningKey,
            handlers::signing_keys::ManagedSigningKey,
            handlers::CreateLicenseRequest,
            handlers::LicenseResponse,
            handlers::licenses::LookupLicenseResponse,
            handlers::ReissueLicenseRequest,
            handlers::ValidateLicenseRequest,
            handlers::ServerValidationResponse,
            handlers::MintPackageEntitlementRequest,
            handlers::PackageEntitlementResponse,
            handlers::HeartbeatRequest,
            handlers::HeartbeatResponse,
            handlers::CreateWebhookEndpointRequest,
            handlers::WebhookEndpointResponse,
            handlers::ProofSubmission,
            handlers::TrackUsageKeylessRequest,
            handlers::TrackUsageResponse,
            handlers::CreateProductRequest,
            handlers::CreatePlanRequest,
            handlers::PatchPlanRequest,
            handlers::PublishPlanSchemaRequest,
            handlers::ChallengeRequest,
            handlers::ChallengeResponse,
            handlers::ProofRequest,
            handlers::ProofResponse,
            handlers::DeviceResponse,
            handlers::IssuerDeviceResponse,
            handlers::GeometricOp,
            handlers::ListLicensesQuery,
            handlers::ListIssuedLicensesQuery,
            handlers::LicenseListResponse,
            handlers::ListCatalogQuery,
            handlers::ProductListResponse,
            handlers::PackageOwnersResponse,
            handlers::PlanListResponse,
            handlers::PendingKeyResponse,
            handlers::TransferLicenseRequest,
            handlers::OfflineTokenEnvelope,
            handlers::IssueOfflineTokenQuery,
            handlers::SelfOfflineTokenRequest,
            handlers::TenantInfoResponse,
            handlers::CreateReadTokenRequest,
            handlers::CreateReadTokenResponse,
            handlers::ReadTokenInfo,
            handlers::PatchProductRequest,
            handlers::WebhookResponse,
            handlers::ProviderStatusResponse,
            handlers::UpdateProviderConfigRequest,
            sawabona_core::models::Product,
            sawabona_core::models::Plan,
        )
    ),
    info(
        title = "Sawabona API",
        description = "REST API for Sawabona licensing platform",
        version = env!("CARGO_PKG_VERSION"),
    )
)]
pub struct ApiDoc;

/// Create the main Actix-web application
#[allow(clippy::type_complexity)]
pub fn create_router(
    state: web::Data<AppState>,
) -> App<
    impl actix_web::dev::ServiceFactory<
        actix_web::dev::ServiceRequest,
        Config = (),
        Response = actix_web::dev::ServiceResponse<
            actix_web::body::EitherBody<
                actix_web::body::EitherBody<
                    actix_web::body::EitherBody<
                        actix_http::encoding::Encoder<actix_web::body::BoxBody>,
                    >,
                >,
            >,
        >,
        Error = actix_web::Error,
        InitError = (),
    >,
> {
    // Build CORS from config
    //
    // **The lists have to hold everything the routes below actually serve.** A
    // browser asks before it sends, and a method or header missing here is a
    // preflight the browser refuses on its own — the request never reaches the
    // handler, so nothing in the engine logs it and the route looks broken from
    // the outside only.
    //
    // `PATCH` was missing while three routes served it (a product, a plan, a
    // webhook endpoint), and `X-Act-As-Tenant` was missing while it is the
    // header a caller uses to narrow itself to one tenant — without it a
    // cross-origin console can only act unscoped, which is the opposite of what
    // it is for.
    //
    // Stated once so the two branches cannot drift: they differed in nothing
    // but the origin rule, and a change made to one of them was a change made
    // to half the deployments.
    const CORS_METHODS: [&str; 6] = ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
    // `X-TOTP-Code` is here because the second factor is a PERSON's, and a
    // person may reach this engine from a browser tool on another origin. A
    // preflight that rejects the header turns "TOTP is on" into "this console
    // cannot authenticate at all", with a CORS error that names nothing about
    // TOTP. Machines are exempt from TOTP entirely — see
    // `ApiKeyConfig::is_service_key` — so a gateway never sends it.
    const CORS_HEADERS: [&str; 5] = [
        "Authorization",
        "Content-Type",
        "X-Tenant-Id",
        "X-Act-As-Tenant",
        "X-TOTP-Code",
    ];
    let cors = {
        let config = &state.config;
        let allowed_origins = &config.cors.allowed_origins;
        if allowed_origins.is_empty() {
            Cors::default()
                .allow_any_origin()
                .allowed_methods(CORS_METHODS)
                .allowed_headers(CORS_HEADERS)
                .max_age(3600)
        } else {
            let mut cors = Cors::default();
            for origin in allowed_origins {
                cors = cors.allowed_origin(origin);
            }
            cors.allowed_methods(CORS_METHODS)
                .allowed_headers(CORS_HEADERS)
                .max_age(3600)
        }
    };

    // Process-level cache for signed catalog snapshots (built once per catalog
    // revision, reused across concurrent gateway-boot reads; see
    // `catalog_cache`). Registered as its own `Data` so `create_router`
    // callers (incl. every test) get it without touching `AppState`.
    let catalog_cache = web::Data::new(CatalogSnapshotCache::new());

    let (json_config, validated_json_config) = json_refusal_configs();
    let (path_config, query_config) = url_refusal_configs();

    let mut app = App::new()
        .app_data(state.clone())
        .app_data(catalog_cache)
        .app_data(json_config.clone())
        .app_data(validated_json_config.clone())
        .app_data(path_config.clone())
        .app_data(query_config.clone())
        // Middleware
        .wrap(actix_middleware::Compress::default())
        .wrap(cors)
        .wrap(middleware::RequestLoggingMiddleware)
        .wrap(middleware::SecurityHeadersMiddleware)
        .wrap(middleware::TenantMiddleware)
        .wrap(middleware::AuthMiddleware::with_state(state.clone()))
        // Shared by every worker: one set of buckets per process, not per worker.
        .wrap(state.rate_limiter.get_or_init(
            &state.config.rate_limit,
            &state.config.security.trusted_proxies,
            state.config.redis.as_ref(),
        ))
        // Above the rate limiter and the auth middleware, below the edge.
        //
        // `wrap` builds inwards: the LAST one wrapped sees a request first. It
        // used to be wrapped first, which made it the last to run — so a path
        // was normalised after it had been authenticated and routed, and
        // `POST /api/v1/licenses/validate/` (one trailing slash) answered 401
        // instead of validating. Failing closed, but on a request whose only
        // fault was a slash, with a message about credentials.
        //
        // It stays BELOW the edge guard: a request that did not come through a
        // door we control is refused before anything, path included, is
        // touched on its behalf.
        .wrap(actix_middleware::NormalizePath::trim())
        // Outermost: a request that did not come through a door we control is
        // refused before anything reads it (see `middleware::edge`).
        .wrap(middleware::EdgeAuthMiddleware::from_config(
            &state.config.security,
        ))
        // Health check (deep — checks DB connectivity)
        .route("/health", web::get().to(handlers::health_check))
        // Tenant info endpoint
        .route("/api/v1/tenant", web::get().to(handlers::get_tenant_info))
        // License endpoints
        // Hosted-checkout creation (provider-agnostic). A product gateway
        // calls this to open a first-payment session; the resulting webhook
        // mints the license under the tenant carried in the metadata.
        .route(
            "/api/v1/checkout",
            web::post().to(handlers::create_checkout),
        )
        // What a gateway may offer, so a catalogue never advertises what the
        // configured provider cannot collect.
        .route(
            "/api/v1/payment-capabilities",
            web::get().to(handlers::payment_capabilities),
        )
        .route(
            "/api/v1/payment-providers",
            web::get().to(handlers::list_selectable_providers),
        )
        // The catalogue, from the one place its prices and durations were
        // declared. A gateway reads it instead of holding a second copy.
        .route(
            "/api/v1/products/{product}/offers",
            web::get().to(handlers::product_offers),
        )
        // Where a plan change happens: the provider collects the card a
        // free-tier customer never gave, and shows the invoices.
        .route(
            "/api/v1/billing-portal",
            web::post().to(handlers::create_billing_portal),
        )
        // A plan change from inside the product. The portal above stays: it is
        // the only route for a provider that cannot move a subscription, and
        // the only place a card can be replaced.
        .route(
            "/api/v1/subscription/plan",
            web::post().to(handlers::change_subscription_plan),
        )
        // The rest of a "Plan & billing" page, the same for every provider:
        // what the subscription is, the customer's cancel (renewals stop,
        // access is kept to the end of the paid period) and taking it back.
        .route(
            "/api/v1/subscription",
            web::get().to(handlers::get_subscription),
        )
        .route(
            "/api/v1/subscription/cancel",
            web::post().to(handlers::cancel_subscription_renewal),
        )
        .route(
            "/api/v1/subscription/resume",
            web::post().to(handlers::resume_subscription_renewal),
        )
        // A subscription the provider suspended after failed payments,
        // brought back by its owner once they have seen and confirmed what it
        // charges. Never called by anything of ours on its own.
        .route(
            "/api/v1/subscription/reactivate",
            web::post().to(handlers::reactivate_subscription),
        )
        .route(
            "/api/v1/subscription/usage",
            web::post().to(handlers::report_subscription_usage),
        )
        .route(
            "/api/v1/subscription/usage/settle",
            web::post().to(handlers::settle_subscription_usage),
        )
        .route(
            "/api/v1/admin/usage-operations/{id}/resolve",
            web::post().to(handlers::resolve_usage_operation),
        )
        .route("/api/v1/licenses", web::post().to(handlers::create_license))
        .route("/api/v1/licenses", web::get().to(handlers::list_licenses))
        // The vendor's view: licences issued on its products, whoever holds
        // them. Beside the holder routes, not instead of them.
        .route(
            "/api/v1/issuer/licenses",
            web::get().to(handlers::list_issued_licenses),
        )
        .route(
            "/api/v1/issuer/licenses/{id}",
            web::get().to(handlers::get_issued_license),
        )
        .route(
            "/api/v1/issuer/licenses/{id}/devices",
            web::get().to(handlers::list_issued_license_devices),
        )
        .route(
            "/api/v1/issuer/licenses/{id}/revoke",
            web::post().to(handlers::revoke_issued_license),
        )
        // The licence-less half of the catalogue: an account, a product, and
        // whether it may be used. No key, no proof, no device — an app that
        // signs its user in has none of the three.
        .route(
            "/api/v1/usage-rights",
            web::get().to(handlers::get_usage_right),
        )
        // The store doors. An app presents a purchase it made on a platform
        // that will not let anyone else take the money; a store says what
        // became of it. Neither can mint a licence.
        .route(
            "/api/v1/store-purchases",
            web::post().to(handlers::record_store_purchase),
        )
        .route(
            "/api/v1/store-notifications/{store}",
            web::post().to(handlers::handle_store_notification),
        )
        .route(
            "/api/v1/admin/stores/{store}/products",
            web::put().to(handlers::map_store_product),
        )
        .route(
            "/api/v1/licenses/{id}",
            web::get().to(handlers::get_license),
        )
        .route(
            "/api/v1/licenses/key/lookup",
            web::post().to(handlers::lookup_license_by_key_post),
        )
        .route(
            "/api/v1/licenses/validate",
            web::post().to(handlers::validate_license),
        )
        .route(
            "/api/v1/licenses/package-entitlement",
            web::post().to(handlers::mint_package_entitlement),
        )
        .route(
            "/api/v1/licenses/heartbeat",
            web::post().to(handlers::license_heartbeat),
        )
        .route(
            "/api/v1/licenses/{id}/revoke",
            web::post().to(handlers::revoke_license),
        )
        .route(
            "/api/v1/licenses/{id}/activate",
            web::post().to(handlers::activate_license),
        )
        .route(
            "/api/v1/licenses/{id}/rotate",
            web::post().to(handlers::rotate_license),
        )
        .route(
            "/api/v1/licenses/{id}/reissue",
            web::post().to(handlers::reissue_license),
        )
        .route(
            "/api/v1/licenses/{id}/transfer",
            web::post().to(handlers::transfer_license),
        )
        .route(
            "/api/v1/licenses/{id}/pending-key",
            // POST: the call SPENDS the key, and every caller already sent one.
            web::post().to(handlers::get_pending_license_key),
        )
        // The same token for its holder, with the key alone, where the
        // licence's plan allows it. Registered before `{id}` so `self` is
        // never read as an id.
        .route(
            "/api/v1/licenses/self/offline-token",
            web::post().to(handlers::issue_own_offline_token),
        )
        // Air-gapped offline-token — admin-only ; signs an Ed25519
        // envelope the customer carries with their air-gapped image.
        .route(
            "/api/v1/licenses/{id}/offline-token",
            web::post().to(handlers::issue_offline_license_token),
        )
        // Keyless usage tracking — license derived from the license JWT
        // (Authorization: Bearer). The plaintext key never appears in the URL,
        // query, or logs.
        .route(
            "/api/v1/licenses/usage",
            web::post().to(handlers::track_license_usage_keyless),
        )
        // Product endpoints
        .route("/api/v1/products", web::post().to(handlers::create_product))
        .route("/api/v1/products", web::get().to(handlers::list_products))
        .route(
            "/api/v1/products/by-slug/{slug}",
            web::get().to(handlers::get_product_by_slug),
        )
        .route(
            "/api/v1/products/{id}",
            web::get().to(handlers::get_product),
        )
        .route(
            "/api/v1/products/{id}",
            web::patch().to(handlers::patch_product),
        )
        // With its plans, prices, schemas and webhook endpoints. This is also
        // what makes a departing vendor's erasure real: offboarding could only
        // DEACTIVATE a product, so a customer who asked to be erased kept
        // their catalogue here for ever.
        .route(
            "/api/v1/products/{id}",
            web::delete().to(handlers::delete_product),
        )
        .route(
            "/api/v1/packages",
            web::get().to(handlers::list_package_owners),
        )
        // Plan endpoints
        .route("/api/v1/plans", web::post().to(handlers::create_plan))
        .route("/api/v1/plans/{id}", web::get().to(handlers::get_plan))
        .route("/api/v1/plans/{id}", web::patch().to(handlers::patch_plan))
        // Removing a plan, not just taking it off the page. Deactivation was
        // the only answer the engine had, so a plan created by mistake stayed
        // for ever and anything that may create plans could grow the table
        // without bound.
        .route(
            "/api/v1/plans/{id}",
            web::delete().to(handlers::delete_plan),
        )
        .route(
            "/api/v1/plans/{id}/revisions",
            web::get().to(handlers::list_plan_revisions),
        )
        .route(
            "/api/v1/products/{product_id}/plans",
            web::get().to(handlers::list_product_plans),
        )
        // Licence audit trail — who did what to which licence, scoped to one
        // vendor's own product. The answer to "why was my key refused?" and to
        // "who revoked this?", neither of which was recorded anywhere before.
        .route(
            "/api/v1/products/{product_id}/audit",
            web::get().to(handlers::list_product_audit),
        )
        // Keys that matched nothing — operator scope, because an unresolved
        // key cannot be attributed to a product without trusting the caller.
        .route(
            "/api/v1/audit/unresolved",
            web::get().to(handlers::list_unresolved_attempts),
        )
        // Grouped by (key, address): the raw list is inflated by SDK retries,
        // so judging a sweep from it is wrong by the retry factor.
        .route(
            "/api/v1/audit/unresolved/summary",
            web::get().to(handlers::summarise_unresolved_attempts),
        )
        // Plan schemas + canonical slug-based fetch
        .route(
            "/api/v1/products/{slug}/plan-schema",
            web::put().to(handlers::publish_plan_schema),
        )
        .route(
            "/api/v1/products/{slug}/plans/{plan_slug}",
            web::get().to(handlers::get_plan_by_slug),
        )
        // Catalog snapshot — signed Ed25519, consumed by gateway boot path
        .route(
            "/api/v1/products/{slug}/catalog-snapshot",
            web::get().to(handlers::get_catalog_snapshot),
        )
        .route(
            "/api/v1/catalog/public-key",
            web::get().to(handlers::get_catalog_public_key),
        )
        // Public price list — the single number the site and the in-app
        // upgrade button both render, so neither can hardcode a stale one.
        .route("/api/v1/catalogue", web::get().to(handlers::get_catalogue))
        // Where a prepaid period can actually be bought. Public for the same
        // reason the catalogue is: a pricing page needs it before it can offer
        // mobile money at all, and a country list typed into a site is a list
        // that ages.
        .route(
            "/api/v1/catalogue/markets",
            web::get().to(handlers::get_markets),
        )
        // Read-token admin (mint / list / revoke).  Plaintext is shown
        // exactly once at create; only the SHA-256 hash is persisted.
        .route(
            "/api/v1/admin/read-tokens",
            web::post().to(handlers::create_read_token),
        )
        .route(
            "/api/v1/admin/read-tokens",
            web::get().to(handlers::list_read_tokens),
        )
        .route(
            "/api/v1/admin/read-tokens/{id}",
            web::delete().to(handlers::revoke_read_token),
        )
        // Device endpoints
        .route(
            "/api/v1/licenses/{license_id}/devices",
            web::get().to(handlers::list_devices),
        )
        .route(
            "/api/v1/devices/{id}/deactivate",
            web::post().to(handlers::deactivate_device),
        )
        // Self-service seat release. Freeing a seat required an admin key, so a
        // developer swapping laptops had to open a ticket — the friction that
        // makes a tight per-seat allowance expensive to support.
        .route(
            "/api/v1/licenses/self/devices/release",
            web::post().to(handlers::release_own_device),
        )
        .route(
            "/api/v1/devices/{id}",
            web::delete().to(handlers::delete_device),
        )
        .route(
            "/api/v1/webhook-endpoints",
            web::post().to(handlers::create_webhook_endpoint),
        )
        .route(
            "/api/v1/webhook-endpoints",
            web::get().to(handlers::list_webhook_endpoints),
        )
        .route(
            "/api/v1/webhook-endpoints/{id}",
            web::delete().to(handlers::delete_webhook_endpoint),
        )
        // By destination, which is what a gateway holds. Rotating a signing
        // secret means replacing the endpoint — the engine cannot change one
        // in place — and that needed a listing first just to find the id.
        .route(
            "/api/v1/webhook-endpoints",
            web::delete().to(handlers::delete_webhook_endpoint_by_url),
        )
        // Widen or narrow a subscription without rotating the signing secret,
        // which delete-and-recreate would force.
        .route(
            "/api/v1/webhook-endpoints/{id}",
            web::patch().to(handlers::patch_webhook_endpoint),
        )
        // Geometric proof endpoints
        .route(
            "/api/v1/geometric-proof/challenge",
            web::post().to(handlers::generate_challenge),
        )
        .route(
            "/api/v1/geometric-proof/prove",
            web::post().to(handlers::verify_proof),
        )
        // Webhook endpoints
        .route(
            "/api/v1/webhooks/{provider}",
            web::post().to(handlers::handle_webhook),
        )
        // An ISV collecting on their own payment account registers THIS url
        // with their provider. The signature can only be checked with the
        // secret of the account that sent it, and nothing inside a signed
        // payload can be trusted before that check — so whose account it is has
        // to be in the path.
        .route(
            "/api/v1/webhooks/{provider}/t/{tenant}",
            web::post().to(handlers::handle_tenant_webhook),
        )
        // Payment admin endpoints
        .route(
            "/api/v1/admin/payments/providers",
            web::get().to(handlers::list_providers),
        )
        .route(
            "/api/v1/admin/payments/providers/{provider}",
            web::get().to(handlers::get_provider),
        )
        .route(
            "/api/v1/admin/payments/providers/{provider}",
            web::put().to(handlers::update_provider),
        )
        // An ISV's own payment account: their customers pay them, not us.
        // `{provider}`, not `stripe`. Every provider could already be READ per
        // tenant — all five config tables carry `tenant_id` and the webhook
        // intake is `/webhooks/{provider}/t/{tenant}` — but only Stripe could be
        // written, so an ISV who brought their own Flutterwave account had
        // nowhere to put it.
        .route(
            "/api/v1/admin/payments/tenants/{tenant}",
            web::get().to(handlers::list_tenant_provider_configs),
        )
        // Whose name is on what an ISV's customers see: the prefix leading
        // every licence key they issue, and the heading on the billing portal
        // this engine builds on THEIR payment account.
        .route(
            "/api/v1/admin/branding/tenants/{tenant}",
            web::get().to(handlers::get_tenant_branding),
        )
        .route(
            "/api/v1/admin/branding/tenants/{tenant}",
            web::put().to(handlers::set_tenant_branding),
        )
        .route(
            "/api/v1/admin/branding/tenants/{tenant}",
            web::delete().to(handlers::clear_tenant_branding),
        )
        // Whose key signs an ISV's entitlements. Two doors in — a seed they
        // generated in their own HSM, or one the engine makes and returns
        // once — and the same price for both: they cost us the same to run,
        // so the difference between them is assurance and not cost.
        .route(
            "/api/v1/admin/signing-key/tenants/{tenant}",
            web::get().to(handlers::signing_keys::get_signing_key),
        )
        .route(
            "/api/v1/admin/signing-key/tenants/{tenant}",
            web::put().to(handlers::signing_keys::set_signing_key),
        )
        .route(
            "/api/v1/admin/signing-key/tenants/{tenant}/managed",
            web::put().to(handlers::signing_keys::set_managed_signing_key),
        )
        .route(
            "/api/v1/admin/signing-key/tenants/{tenant}",
            web::delete().to(handlers::signing_keys::clear_signing_key),
        )
        .route(
            "/api/v1/admin/payments/tenants/{tenant}/{provider}",
            web::get().to(handlers::get_tenant_provider_config),
        )
        .route(
            "/api/v1/admin/payments/tenants/{tenant}/{provider}",
            web::put().to(handlers::set_tenant_provider_config),
        )
        .route(
            "/api/v1/admin/payments/tenants/{tenant}/{provider}",
            web::delete().to(handlers::clear_tenant_provider_config),
        )
        .route(
            "/api/v1/admin/payments/providers/{provider}/test",
            web::post().to(handlers::test_provider_health),
        )
        // Putting a price on sale without a Postgres role. Until these existed
        // the only way to map one was an INSERT into the engine's own database,
        // which an ISV cannot do — and mapping is what carries `duration_days`,
        // so a prepaid period was unsellable through any supported interface.
        .route(
            "/api/v1/admin/products/{product}/prices",
            web::put().to(handlers::map_product_price),
        )
        .route(
            "/api/v1/admin/products/{product}/prices",
            web::get().to(handlers::list_product_prices),
        )
        // Taking a retired price out of the history, once nobody renews
        // through it. Until this existed a vendor who changed provider kept
        // every one of the old provider's prices for ever.
        // Taking a price off sale without replacing it — "we no longer sell
        // through this provider". A current mapping refuses deletion, and the
        // only way to retire one was to map a replacement at the SAME
        // provider, which is absurd when the point is to stop using it.
        .route(
            "/api/v1/admin/products/{product}/prices",
            web::patch().to(handlers::retire_product_prices),
        )
        .route(
            "/api/v1/admin/products/{product}/prices",
            web::delete().to(handlers::unmap_product_price),
        )
        // Paid purchases that arrived without a tenant reference and are
        // waiting to be claimed onto the right tenant.
        .route(
            "/api/v1/admin/unattributed-licenses",
            web::get().to(handlers::list_unattributed),
        )
        // Paid, and the engine could not tell what for. The provider is still
        // retrying; this is what tells a person there is a mapping to pin
        // before those retries run out.
        .route(
            "/api/v1/admin/unresolved-payments",
            web::get().to(handlers::list_unresolved),
        )
        // Paid for, never delivered, owed a refund the engine cannot issue.
        .route(
            "/api/v1/admin/refund-queue",
            web::get().to(handlers::list_refund_queue),
        )
        .route(
            "/api/v1/admin/refund-queue/{intent_id}/refunded",
            web::post().to(handlers::record_refund_completed),
        )
        .route(
            "/api/v1/admin/refund-queue/incidents/{incident_id}/resolved",
            web::post().to(handlers::resolve_payment_incident),
        );

    // OpenAPI documentation. Public only when the operator opened it
    // (`server.public_api_docs`). Closed, an engine-operator key reads the
    // description, and Swagger UI — a page that cannot send that key — is not
    // mounted. Registered as a resource rather than with the route method:
    // the route inventories in `tests/` read each route-method call in this
    // file as an API path to document, and this one is not part of the API.
    if state.config.server.public_api_docs {
        #[cfg(feature = "swagger-ui")]
        {
            app = app.service(
                SwaggerUi::new("/swagger-ui/{_:.*}")
                    .url("/api-docs/openapi.json", ApiDoc::openapi()),
            );
        }
    } else {
        app = app.service(
            web::resource("/api-docs/openapi.json")
                .guard(actix_web::guard::Get())
                .to(operator_openapi),
        );
    }

    app
}

/// `GET /api-docs/openapi.json` while the description is closed: an
/// engine-operator key only, so a key scoped to one tenant or one product —
/// a gateway's — is refused too.
async fn operator_openapi(
    req: actix_web::HttpRequest,
) -> Result<actix_web::HttpResponse, ApiError> {
    middleware::auth::require_operator(&req)?;
    Ok(actix_web::HttpResponse::Ok().json(ApiDoc::openapi()))
}

/// The two JSON extractor configs, so a body this API cannot read is refused
/// the way everything else is refused.
///
/// Without them actix answers the extractor's own `400 text/plain`: a client
/// that parses our envelope got a parse error of its own while being told its
/// JSON was unparseable, which is a confusing way to learn you sent a trailing
/// comma. Both extractors are in use — `web::Json` and the validating one —
/// and each carries its own config, so both are registered.
pub fn json_refusal_configs() -> (web::JsonConfig, actix_web_validator::JsonConfig) {
    let json_config = web::JsonConfig::default().error_handler(|err, _req| {
        ApiError::BadRequest(format!("the request body is not valid JSON: {err}")).into()
    });
    let validated = actix_web_validator::JsonConfig::default().error_handler(|err, _req| {
        // Two different failures share this handler: a body that did not parse,
        // and one that parsed and broke a field's constraint. The second is not
        // a malformed body and must not say that it is.
        let message = match &err {
            actix_web_validator::Error::Validate(e) => {
                format!("the request body is not acceptable: {e}")
            }
            other => format!("the request body is not valid JSON: {other}"),
        };
        ApiError::BadRequest(message).into()
    });
    (json_config, validated)
}

/// The path and query extractor configs, for the same reason as
/// [`json_refusal_configs`]: an identifier in the URL that is not a UUID, or a
/// query parameter of the wrong type, is refused in the error envelope —
/// `400 bad_request` — rather than with actix's own `text/plain` body.
pub fn url_refusal_configs() -> (web::PathConfig, web::QueryConfig) {
    let path_config = web::PathConfig::default().error_handler(|err, _req| {
        ApiError::BadRequest(format!("the request path is not valid: {err}")).into()
    });
    let query_config = web::QueryConfig::default().error_handler(|err, _req| {
        ApiError::BadRequest(format!("the query string is not valid: {err}")).into()
    });
    (path_config, query_config)
}
