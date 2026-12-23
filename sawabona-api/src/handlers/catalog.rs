//! Catalog snapshot handlers.
//!
//! Exposes the *signed* current catalog of plans for a given product
//! slug.  Consumer gateways embed this snapshot in their image at
//! build time (resilient default) and can optionally re-fetch the
//! live snapshot at boot to pick up plan-config changes without a
//! redeploy.
//!
//! See ``sawabona_core::catalog::snapshot`` for the wire format.

use std::sync::Arc;

use actix_web::http::header::{ETAG, IF_NONE_MATCH};
use actix_web::{web, HttpRequest, HttpResponse};
use chrono::{DateTime, Utc};
use sawabona_core::catalog::{
    build_snapshot, public_key_b64_from_seed, sign_snapshot, signing_key_from_b64, PlanEntry,
};
use sawabona_core::db::{PlanRepository, ProductRepository};
use sha2::{Digest, Sha256};

use crate::catalog_cache::{CachedSnapshot, CatalogSnapshotCache};
use crate::error::ApiError;
use crate::state::AppState;

/// Bounded extra rebuilds when a mutation advances the catalog revision WHILE a
/// snapshot build is in flight. Each retry re-reads the authoritative revision
/// and rebuilds under it; after this many retries the last build is accepted
/// (at most one racing window) rather than spinning under a continuous writer.
/// A tiny bound suffices — plan/product mutations are rare relative to reads.
const CATALOG_BUILD_MAX_RETRIES: usize = 3;

/// Convert a stored ``Plan`` row into the public ``PlanEntry`` shape
/// used in the snapshot.  Strips ``created_at`` / ``updated_at`` —
/// those are audit columns, not part of the catalog contract.
fn plan_to_entry(plan: sawabona_core::models::Plan) -> PlanEntry {
    PlanEntry {
        id: plan.id,
        product_id: plan.product_id,
        slug: plan.slug,
        tier: plan.tier,
        name: plan.name,
        description: plan.description,
        price_monthly: plan.price_monthly,
        price_annual: plan.price_annual,
        max_devices: plan.max_devices,
        max_api_calls: plan.max_api_calls,
        is_active: plan.is_active,
        metadata: plan.metadata,
    }
}

/// Verify the optional read-token gate.  Returns ``Ok(())`` when the
/// gate is disabled, or when a valid token is presented.  Otherwise
/// returns a 401 ``ApiError``.
async fn check_read_token(req: &HttpRequest, state: &AppState) -> Result<(), ApiError> {
    if !state.config().catalog.read_token_required {
        return Ok(());
    }

    let header = req
        .headers()
        .get(actix_web::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            ApiError::Unauthorized(
                "Missing Authorization header (expected 'ReadToken <token>')".to_string(),
            )
        })?;

    let token = header
        .strip_prefix("ReadToken ")
        .ok_or_else(|| {
            ApiError::Unauthorized("Authorization scheme must be 'ReadToken <token>'".to_string())
        })?
        .trim();
    if token.is_empty() {
        return Err(ApiError::Unauthorized("Empty ReadToken".to_string()));
    }

    // Hash and look up.  We treat the token as opaque bytes; only its
    // sha256 is stored in the DB.
    let mut h = Sha256::new();
    h.update(token.as_bytes());
    let token_hash = hex::encode(h.finalize());

    let row = sqlx::query_as::<
        _,
        (
            chrono::DateTime<chrono::Utc>,
            Option<chrono::DateTime<chrono::Utc>>,
        ),
    >("SELECT expires_at, revoked_at FROM read_tokens WHERE token_hash = $1")
    .bind(&token_hash)
    .fetch_optional(state.db())
    .await
    .map_err(|e| ApiError::InternalError(format!("DB error verifying read token: {e}")))?;

    let (expires_at, revoked_at) =
        row.ok_or_else(|| ApiError::Unauthorized("Invalid ReadToken".to_string()))?;
    if revoked_at.is_some() {
        return Err(ApiError::Unauthorized("Revoked ReadToken".to_string()));
    }
    if expires_at < chrono::Utc::now() {
        return Err(ApiError::Unauthorized("Expired ReadToken".to_string()));
    }
    Ok(())
}

/// Compute a strong ETag (`"<sha256-hex>"`, quoted per RFC 7232) over the
/// exact bytes returned to the client.
fn strong_etag(body: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(body);
    format!("\"{}\"", hex::encode(h.finalize()))
}

/// Does an `If-None-Match` header value match `etag`? Handles the wildcard
/// `*`, comma-separated lists, and a weak `W/` prefix. Our ETags are strong,
/// but a client echoing back a weak comparator still counts as a match for the
/// purpose of a conditional GET (RFC 7232 §3.2 uses weak comparison for INM).
fn if_none_match_matches(header: &str, etag: &str) -> bool {
    header.split(',').any(|tok| {
        let tok = tok.trim();
        tok == "*" || tok == etag || tok.strip_prefix("W/").map(|s| s.trim()) == Some(etag)
    })
}

/// ``GET /api/v1/products/{slug}/catalog-snapshot``
///
/// Returns the signed snapshot of every plan for the given product.
///
/// The signed payload is **cached per `(product, catalog revision)`** and
/// reused across reads (see [`crate::catalog_cache`]); the revision is derived
/// from committed DB state so any plan/product mutation invalidates it
/// automatically. Responses carry a strong `ETag`; a matching `If-None-Match`
/// gets `304 Not Modified` with no body. `X-Catalog-Cache: hit|miss` reports
/// whether the signed bytes were served from cache or freshly built.
#[utoipa::path(
    get,
    path = "/api/v1/products/{slug}/catalog-snapshot",
    params(("slug" = String, Path, description = "Product slug")),
    responses(
        (status = 200, description = "Signed catalog snapshot"),
        (status = 304, description = "Not modified (If-None-Match matched)"),
        (status = 401, description = "Read token required / invalid (when gate is on)"),
        (status = 404, description = "Product not found"),
        (status = 503, description = "Catalog signing key not configured / plan cap exceeded"),
    )
)]
pub async fn get_catalog_snapshot(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    cache: web::Data<CatalogSnapshotCache>,
    path: web::Path<String>,
) -> Result<HttpResponse, ApiError> {
    check_read_token(&http_req, &state).await?;

    let signing_key_b64 = state
        .config()
        .catalog
        .signing_key_b64
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::ServiceUnavailable(
                "Catalog signing key is not configured (set \
                 SAWABONA_CATALOG__SIGNING_KEY_B64)"
                    .to_string(),
            )
        })?;

    let product_slug = path.into_inner();
    let product = ProductRepository::get_by_slug(state.db(), &product_slug)
        .await?
        .ok_or_else(|| ApiError::NotFound(format!("Product '{product_slug}' not found")))?;

    let inm = http_req
        .headers()
        .get(IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    // Resolve the entry, coalescing concurrent cold misses AND guarding against a
    // revision that advances during the (slow) build. `read_revision` re-reads
    // the authoritative revision from committed DB state; the cache re-reads it
    // after each build and, if a mutation advanced it mid-build, discards the
    // stale snapshot and retries under the new revision (bounded). At most ONE
    // request loads every plan + recomputes the Ed25519 signature per
    // `(product, revision)`; peers await that build and share its bytes. The
    // build runs OUTSIDE the cache locks (see `catalog_cache`).
    let signing_key_b64 = signing_key_b64.to_string();
    let product_id = product.id;

    // Revision reader: (plan_count, max(plans.updated_at), product.updated_at),
    // re-read from committed state each time — a cheap indexed aggregate, far
    // cheaper than load+sign. Also re-checks the plan-count cap, so a catalog
    // that grows past the cap mid-flight is refused on the retry too. Re-reads
    // product.updated_at (not the stale row loaded above) so a product mutation
    // during the build advances the revision as well.
    let read_revision = {
        let rev_state = state.clone();
        move || {
            let st = rev_state.clone();
            async move {
                let (plan_count, max_updated): (i64, Option<DateTime<Utc>>) = sqlx::query_as(
                    "SELECT COUNT(*), MAX(updated_at) FROM plans WHERE product_id = $1",
                )
                .bind(product_id)
                .fetch_one(st.db())
                .await
                .map_err(|e| {
                    ApiError::InternalError(format!("Failed to read catalog revision: {e}"))
                })?;

                // Hard cap: refuse a pathologically large catalog rather than
                // materialize + sign an unbounded payload. Env-overridable via
                // SAWABONA_CATALOG__MAX_PLANS.
                let max_plans = st.config().catalog.resolved_max_plans();
                if plan_count as usize > max_plans {
                    tracing::error!(
                        product_id = %product_id,
                        plan_count,
                        max_plans,
                        "catalog snapshot refused: plan count exceeds cap",
                    );
                    return Err(ApiError::ServiceUnavailable(format!(
                        "Catalog for product {product_id} has {plan_count} plans, exceeding the \
                         cap of {max_plans} (raise SAWABONA_CATALOG__MAX_PLANS if legitimate)"
                    )));
                }

                let product_updated: DateTime<Utc> =
                    sqlx::query_scalar("SELECT updated_at FROM products WHERE id = $1")
                        .bind(product_id)
                        .fetch_one(st.db())
                        .await
                        .map_err(|e| {
                            ApiError::InternalError(format!("Failed to read product revision: {e}"))
                        })?;

                Ok::<String, ApiError>(format!(
                    "{plan_count}:{}:{}",
                    max_updated.map(|t| t.timestamp_micros()).unwrap_or(0),
                    product_updated.timestamp_micros(),
                ))
            }
        }
    };

    // Build closure: stamps the CachedSnapshot with the revision it is handed so
    // the published bytes and their revision label always agree.
    let build = {
        let build_state = state.clone();
        let build_slug = product.slug.clone();
        let build_signing = signing_key_b64;
        move |revision: String| {
            let st = build_state.clone();
            let slug = build_slug.clone();
            let signing = build_signing.clone();
            async move {
                let build_started = std::time::Instant::now();
                let seed = signing_key_from_b64(&signing)
                    .map_err(|e| ApiError::InternalError(format!("Invalid signing key: {e}")))?;

                let plans = PlanRepository::get_by_product(st.db(), product_id).await?;
                let entries: Vec<PlanEntry> = plans.into_iter().map(plan_to_entry).collect();

                let snap = build_snapshot(slug.clone(), entries);
                let signed = sign_snapshot(&snap, &seed).map_err(|e| {
                    ApiError::InternalError(format!("Failed to sign snapshot: {e}"))
                })?;
                let body = serde_json::to_vec(&signed).map_err(|e| {
                    ApiError::InternalError(format!("Failed to serialize snapshot: {e}"))
                })?;
                let etag = strong_etag(&body);

                tracing::debug!(
                    product = %slug,
                    payload_bytes = body.len(),
                    build_ms = build_started.elapsed().as_millis() as u64,
                    "catalog snapshot built (cache miss)",
                );

                Ok::<_, ApiError>(Arc::new(CachedSnapshot {
                    etag,
                    body,
                    revision,
                }))
            }
        }
    };

    let (cached, _revision, built) = cache
        .get_or_build_revalidated(
            &product.slug,
            CATALOG_BUILD_MAX_RETRIES,
            read_revision,
            build,
        )
        .await?;

    // Metrics (structured tracing — no prometheus registry in this crate).
    tracing::debug!(
        product = %product.slug,
        built,
        cache_hits = cache.hits(),
        cache_misses = cache.misses(),
        cache_builds = cache.builds(),
        "catalog snapshot resolved",
    );

    let cache_status = if built { "miss" } else { "hit" };
    if inm
        .as_deref()
        .is_some_and(|h| if_none_match_matches(h, &cached.etag))
    {
        return Ok(HttpResponse::NotModified()
            .insert_header((ETAG, cached.etag.clone()))
            .finish());
    }
    Ok(HttpResponse::Ok()
        .content_type("application/json")
        .insert_header((ETAG, cached.etag.clone()))
        .insert_header(("X-Catalog-Cache", cache_status))
        .body(cached.body.clone()))
}

/// ``GET /api/v1/catalog/public-key``
///
/// Returns the current Ed25519 public key (base64) used to sign
/// catalog snapshots.  Useful for ops tooling or for bootstrapping a
/// gateway when the embedded pubkey file has been lost.  This endpoint
/// is *informational only* — gateways MUST NOT trust it as the source
/// of truth (that would defeat the signature contract).  Their
/// embedded copy is the trust anchor.
#[utoipa::path(
    get,
    path = "/api/v1/catalog/public-key",
    responses(
        (status = 200, description = "Base64-encoded Ed25519 public key"),
        (status = 503, description = "Catalog signing key not configured"),
    )
)]
pub async fn get_catalog_public_key(state: web::Data<AppState>) -> Result<HttpResponse, ApiError> {
    let signing_key_b64 = state
        .config()
        .catalog
        .signing_key_b64
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::ServiceUnavailable("Catalog signing key is not configured".to_string())
        })?;
    let seed = signing_key_from_b64(signing_key_b64)
        .map_err(|e| ApiError::InternalError(format!("Invalid signing key: {e}")))?;

    Ok(HttpResponse::Ok().json(serde_json::json!({
        "public_key_b64": public_key_b64_from_seed(&seed),
        "algorithm": "Ed25519",
        // The kid this key signs under — SDKs pin {kid -> public_key} so the
        // signer can rotate. Informational only: a client MUST pin its keys
        // at build time, never trust this endpoint as the source of truth
        // (the adversary is frequently the client operator).
        "kid": state.config().catalog.resolved_signing_key_id(),
    })))
}

/// One purchasable line: a plan, an interval, its price, and the provider
/// price id to open a checkout with.
/// One place the owner can take money for a prepaid period, and in what.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MarketLine {
    pub provider: String,
    /// ISO 3166-1 alpha-3. A checkout through a mobile-money provider has to be
    /// GIVEN this: the currency cannot stand in for it, because four countries
    /// pay in XOF.
    pub country: String,
    pub display_name: String,
    /// International dialling prefix, where the provider states one.
    pub prefix: Option<String>,
    pub currencies: Vec<String>,
    /// The operators a buyer there would recognise.
    pub operators: Vec<String>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct MarketsResponse {
    pub items: Vec<MarketLine>,
}

/// How long a market list is reused before the provider is asked again.
///
/// This is a PUBLIC endpoint in front of somebody else's API. Without a cache
/// every visitor to a pricing page would spend one call at pawaPay, which is
/// their rate limit to pay and their downtime to inherit. Short enough that a
/// market opening or closing shows up the same day, long enough that a page
/// under load asks once.
const MARKETS_TTL: std::time::Duration = std::time::Duration::from_secs(900);

type MarketCache = std::sync::RwLock<Option<(std::time::Instant, Vec<MarketLine>)>>;

fn markets_cache() -> &'static MarketCache {
    static CACHE: std::sync::OnceLock<MarketCache> = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::RwLock::new(None))
}

/// `GET /api/v1/catalogue/markets[?provider=…]`
///
/// Where a prepaid period can actually be bought. Beside `/api/v1/catalogue`
/// and public for the same reason: it states what is for sale and where, which
/// is what a pricing page needs before it can offer mobile money at all.
///
/// **Read from the provider, never typed here.** A country list in our source
/// is a list that ages — a market opens, nobody edits the file, and a buyer is
/// told we cannot serve them while the provider happily would.
///
/// Scoped to the engine owner's own account, exactly as the catalogue is: a
/// vendor's markets are a page of theirs to publish, not ours.
///
/// An empty list is not "no market". A provider that does not limit its
/// markets says nothing, and so does one whose adapter has not been taught to
/// ask; the question only applies where `mobile_money` is declared.
#[utoipa::path(
    get,
    path = "/api/v1/catalogue/markets",
    params(("provider" = Option<String>, Query, description = "Narrow to one provider")),
    responses(
        (status = 200, description = "Markets the owner can be paid from", body = MarketsResponse),
        (status = 400, description = "Unknown provider"),
        (status = 503, description = "A provider would not state its configuration"),
    ),
    tag = "catalog",
)]
pub async fn get_markets(
    state: web::Data<AppState>,
    query: web::Query<std::collections::HashMap<String, String>>,
) -> Result<HttpResponse, ApiError> {
    let wanted = query.get("provider").map(|s| s.as_str());
    if let Some(name) = wanted {
        if name
            .parse::<sawabona_core::services::PaymentProvider>()
            .is_err()
        {
            return Err(ApiError::BadRequest(format!(
                "unknown payment provider: {name}"
            )));
        }
    }

    // The cache holds every provider's markets; the filter is applied after, so
    // one page asking for one provider does not refresh on behalf of the rest.
    let fresh = {
        let held = markets_cache().read().ok().and_then(|g| {
            g.as_ref()
                .filter(|(at, _)| at.elapsed() < MARKETS_TTL)
                .map(|(_, v)| {
                    v.iter()
                        .map(|m| MarketLine {
                            provider: m.provider.clone(),
                            country: m.country.clone(),
                            display_name: m.display_name.clone(),
                            prefix: m.prefix.clone(),
                            currencies: m.currencies.clone(),
                            operators: m.operators.clone(),
                        })
                        .collect::<Vec<_>>()
                })
        });
        held
    };

    let all = match fresh {
        Some(v) => v,
        None => {
            sawabona_core::services::initialize_payments();
            let factory =
                sawabona_core::services::PaymentProviderFactory::new(state.db.as_ref().clone());
            let owner = state.config().tenancy.seed_owner().to_string();
            let mut out = Vec::new();
            let mut unconfigured: Vec<&str> = Vec::new();
            for provider in sawabona_core::services::PaymentProvider::ALL {
                // Only a provider that says markets are a question for it.
                let Ok(instance) = factory.get_provider_for(*provider, Some(&owner)).await else {
                    // Registered in the build, with no account on this engine.
                    // Said out loud below: an empty list and "nobody installed
                    // the credentials" look identical to a reader, and that is
                    // how a market stays closed with nothing in a log.
                    unconfigured.push(provider.slug());
                    continue;
                };
                if !instance.capabilities().mobile_money {
                    continue;
                }
                let markets = instance.supported_markets().await.map_err(|e| {
                    // Not "no markets": the provider would not say. Answering an
                    // empty list would have a page tell a buyer their country is
                    // not served, which is a different and wrong statement.
                    ApiError::ServiceUnavailable(format!(
                        "{provider} would not state its markets: {e}"
                    ))
                })?;
                for m in markets {
                    if !m.accepting_payments {
                        // Deposits are down there right now. Offering it sends a
                        // buyer to a checkout that cannot complete.
                        continue;
                    }
                    out.push(MarketLine {
                        provider: provider.slug().to_string(),
                        country: m.country,
                        display_name: m.display_name,
                        prefix: m.prefix,
                        currencies: m.currencies,
                        operators: m.operators,
                    });
                }
            }
            if !unconfigured.is_empty() && out.is_empty() {
                tracing::info!(
                    providers = %unconfigured.join(", "),
                    "No market is published: these providers are built in but have \
                     no account on this engine, so none of them could be asked \
                     where it collects. A wallet price stays unsellable until one \
                     of them is configured."
                );
            }
            // **An answer nobody gave is not cached.** When a provider could
            // not be asked at all, `out` is empty for a reason that has
            // nothing to do with which countries are served — and stamping
            // that makes the engine repeat it for the next quarter of an
            // hour. Measured: pawaPay was switched on with a dead token and
            // `/catalogue/markets` kept answering `[]` with HTTP 200, where
            // the uncached path answers 503. The next caller retries instead.
            if !unconfigured.is_empty() {
                return Ok(HttpResponse::Ok().json(MarketsResponse {
                    items: match wanted {
                        Some(name) => out.into_iter().filter(|m| m.provider == name).collect(),
                        None => out,
                    },
                }));
            }
            if let Ok(mut g) = markets_cache().write() {
                *g = Some((
                    std::time::Instant::now(),
                    out.iter()
                        .map(|m| MarketLine {
                            provider: m.provider.clone(),
                            country: m.country.clone(),
                            display_name: m.display_name.clone(),
                            prefix: m.prefix.clone(),
                            currencies: m.currencies.clone(),
                            operators: m.operators.clone(),
                        })
                        .collect(),
                ));
            }
            out
        }
    };

    let items = match wanted {
        Some(name) => all.into_iter().filter(|m| m.provider == name).collect(),
        None => all,
    };
    Ok(HttpResponse::Ok().json(MarketsResponse { items }))
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CatalogueLine {
    /// Who collects for this line: `stripe`, `paddle`, … . A price id alone
    /// does not say which checkout opens it, and during a move between
    /// providers both sell the same plan.
    pub provider: String,
    pub product: String,
    pub plan: String,
    pub tier: String,
    /// Minor units (cents). `null` for a contract-based plan.
    pub amount: Option<i64>,
    pub currency: String,
    /// A subscription's cadence. A prepaid period may state one as the length
    /// it mirrors, and may state none — `one_off` and `days` are what say what
    /// the line actually commits the buyer to.
    pub interval: Option<String>,
    /// **Paid once, and it expires.** Nothing renews it: the buyer comes back
    /// or their licence stops. A different commitment from a subscription, not
    /// a different way to pay for one — so a page must not put the two in one
    /// column.
    pub one_off: bool,
    /// How long a prepaid period lasts. `null` on a subscription.
    pub days: Option<i32>,
    pub price_id: String,
    /// Machines one seat may activate. `null` when the plan does not say, in
    /// which case the engine applies its own floor.
    pub machines_per_seat: Option<i32>,
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct CatalogueResponse {
    pub items: Vec<CatalogueLine>,
}

/// What can be bought right now, and at which provider price.
///
/// Exists so a published tariff and a charged tariff cannot be two different
/// numbers. An amount kept in three hand-kept places — the marketing site's
/// HTML, the `plans` table and Stripe — drifts: the site can advertise 79 EUR
/// while the mapped price bills 119. A site that
/// renders from here, and an in-app upgrade button that resolves its price id
/// from here, cannot drift by construction.
///
/// Deliberately unauthenticated: a price list is public information, it is
/// what the marketing site renders, and requiring a key to read it is what
/// pushes people back to hardcoding the numbers.
///
/// Only rows flagged `is_current` are listed. Retired prices still resolve on
/// the reverse path (a grandfathered subscriber renewing on an old price)
/// but must never be offered to a new buyer.
#[utoipa::path(
    get,
    path = "/api/v1/catalogue",
    responses((status = 200, description = "Sellable catalogue", body = CatalogueResponse)),
    tag = "catalog",
)]
pub async fn get_catalogue(
    state: web::Data<AppState>,
    query: web::Query<std::collections::HashMap<String, String>>,
) -> Result<HttpResponse, ApiError> {
    // `?provider=paddle` narrows the page to one checkout. Absent, every
    // provider's lines are returned: a catalogue that silently showed one
    // provider's was the defect this replaced.
    let provider = query.get("provider").map(|s| s.as_str());
    let entries = sawabona_core::db::repositories::payment_repository::list_current_catalogue(
        state.db.as_ref(),
        provider,
    )
    .await
    .map_err(|e| match e {
        sawabona_core::error::Error::ValidationError(m) => ApiError::BadRequest(m),
        other => ApiError::InternalError(format!("Could not read catalogue: {other}")),
    })?;

    let items = entries
        .into_iter()
        .map(|e| CatalogueLine {
            product: e.product_slug,
            plan: e.plan_name,
            tier: e.tier,
            amount: e.amount,
            // The mapping's own currency where the provider was told one. A
            // provider that owns the figure stores none, and those plans are
            // priced in euros — stated here rather than assumed by the reader.
            //
            // Lower case, always. An operator maps a price with "XOF" and
            // another with "xof", and a page that compares the string to the
            // one it was quoted in then shows a prepaid period to nobody.
            currency: e
                .currency
                .map(|c| c.to_lowercase())
                .unwrap_or_else(|| "eur".to_string()),
            provider: e.provider,
            interval: e.billing_interval,
            one_off: e.one_off,
            days: e.duration_days,
            price_id: e.price_id,
            machines_per_seat: e.machines_per_seat,
        })
        .collect();

    Ok(HttpResponse::Ok().json(CatalogueResponse { items }))
}
