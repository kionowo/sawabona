//! Hosted-checkout creation.
//!
//! The single place a first payment is initiated. A gateway (a vendor's own
//! SaaS front end) that has authenticated its own customer calls this with the
//! provider price and the tenant the purchase is for; the engine opens a
//! provider-hosted checkout session and returns its URL. The tenant slug is
//! stamped into the provider metadata so the resulting webhook can attribute
//! the minted license — a closed loop entirely inside the engine.
//!
//! Provider-agnostic by construction: the concrete provider is resolved from
//! the request and driven through `PaymentProviderTrait::create_checkout_session`.
//! Nothing here is Stripe-specific.

use actix_web::http::StatusCode;
use actix_web::{web, HttpMessage, HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use tracing::{error, info};

use chrono::Utc;
use sawabona_core::db::repositories::{
    attach_provider_session, create_checkout_intent, current_mapping_for_checkout,
    current_offers_for_product_via, current_stripe_prices_for_product, mark_abandoned,
    set_product_portal_configuration, CheckoutPrice, PlanRepository, ProductRepository,
};
use sawabona_core::error::Result;
use sawabona_core::key_generation::{is_valid_tenant_slug, looks_like_uuid, MAX_TENANT_SLUG_LEN};
use sawabona_core::services::{
    initialize_payments, AccountPolicy, CheckoutParams, PaymentProvider, PaymentProviderFactory,
    PlanOffer, Proration, TENANT_METADATA_KEY, TENANT_SLUG_METADATA_KEY,
};
use uuid::Uuid;

use crate::error::refusal;
use crate::state::AppState;

/// Open a hosted checkout session for a first payment.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateCheckoutRequest {
    /// Provider slug: `stripe` | `flutterwave` | `paypal` | `paddle` | `mollie`.
    pub provider: String,
    /// The provider price/plan identifier being bought.
    pub price_id: String,
    /// Where the provider returns the browser. The calling gateway is
    /// responsible for validating these against its own origin.
    pub success_url: String,
    pub cancel_url: String,
    /// Tenant IDENTIFIER the resulting license is attributed to. Stamped into
    /// the provider metadata and read back off the webhook. A gateway that
    /// needs id-parity with its own tenant row sends its UUID here.
    pub tenant: String,
    /// Optional human-readable tenant slug embedded in the minted license key
    /// (`saw_{slug}_wid_live_…`). Customer-chosen where the gateway offers the
    /// choice, otherwise derived from the name given at checkout.
    ///
    /// Kept separate from `tenant`: that field is an identity and wants a
    /// UUID, this one is what a customer reads off their key and wants
    /// `acme-corp`. Omit it and the key falls back to the engine's default
    /// tenant segment — attribution is unaffected either way.
    #[serde(default)]
    pub tenant_slug: Option<String>,
    /// Sell a ONE-OFF licence rather than a subscription.
    ///
    /// The only way to sell to a customer whose payment method cannot be
    /// charged again by the provider: mobile money cannot be tokenised, and a
    /// card blocked or capped for international e-commerce is the norm in
    /// several markets. They pay once and hold a licence for the period the
    /// price mapping declares; nothing renews it and nothing cuts it off early.
    ///
    /// The price must be a ONE-TIME price at the provider.
    #[serde(default)]
    pub one_off: bool,
    /// How many SEATS are being bought. Defaults to 1.
    ///
    /// The engine both charges for this and sizes the licence from it: a seat
    /// is a person, and the plan says how many machines a person may activate.
    /// Before this existed the checkout line was hard-coded to one seat and the
    /// licence took a flat machine count, so per-seat pricing was advertised,
    /// uncharged and unenforced at the same time.
    #[serde(default = "one_seat")]
    pub seats: u32,
    /// Which SELLER's price `price_id` is, as a tenant identifier.
    ///
    /// **Why the caller has to say.** A provider-local price id is unique only
    /// within a payment account. Stripe generates its own, but Flutterwave plan
    /// ids and our Mollie identifiers are chosen by hand, so two ISVs will
    /// both call something `standard-monthly`. The engine used to discover the
    /// seller FROM the price — the mapping names a product, the product names
    /// its owner — which meant a shared price id matched both sellers' rows,
    /// the engine could not say whose money it was, and it withdrew the price
    /// from BOTH of them. Each ISV made the other's offer unsellable by picking
    /// a name.
    ///
    /// Naming the seller first breaks that: the account is settled from the
    /// seller, and the price is then looked up inside that account only. It is
    /// checked against the product's real owner, not taken on trust — declaring
    /// somebody else's tenant does not move their price into your shop.
    ///
    /// **Usually there is nothing to send.** A credential bound to a vendor —
    /// or one narrowed to them with `X-Act-As-Tenant` — already says who is
    /// selling, and that is a better answer than a body field because a bound
    /// key cannot widen itself. This field is for the remaining case: an
    /// unbound gateway that multiplexes vendors and has not narrowed the
    /// request. Sent alongside a bound scope it must agree with it.
    ///
    /// Neither present means the engine owner sells, which is every deployment
    /// that has no ISV selling through it.
    #[serde(default)]
    pub seller: Option<String>,
    /// Optional extra metadata carried onto the webhook (e.g. product/plan
    /// labels for audit). Never a place for customer PII.
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    /// The gateway's own page that HOSTS the payment.
    ///
    /// Not `success_url`, which is where the buyer goes afterwards: this is
    /// the page the payment form is drawn on. Paddle has no checkout page of
    /// its own to send anyone to — the seller serves one, on a domain Paddle
    /// has approved — and only the gateway knows whose product is being
    /// bought, so only it can say which domain the buyer should stay on.
    ///
    /// Omitted, the payment falls back to the single page configured
    /// account-wide at the provider. That page belongs to whoever configured
    /// it, so every other product's customers would pay somewhere that does
    /// not carry their product's name.
    ///
    /// Ignored by providers that host their own checkout.
    #[serde(default)]
    pub checkout_page_url: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CreateCheckoutResponse {
    pub session_id: String,
    pub checkout_url: String,
}

fn one_seat() -> u32 {
    1
}

/// Refuse an implausible seat count rather than open a checkout for it. The
/// ceiling is not a business rule about team size — it is a guard against a
/// typo or a hostile caller charging someone for 100 000 seats.
const MAX_SEATS: u32 = 1_000;

fn resolve_provider(slug: &str) -> Option<PaymentProvider> {
    // The enum owns the spellings. This was a hand-written match of five, and
    // its `None` for a sixth was not a refusal anywhere it was used — every
    // caller fell back to Stripe, so asking for pawaPay's catalogue answered
    // with Stripe's, in euros, and the gateway then refused the price it had
    // just been told to sell as one it does not sell.
    slug.parse().ok()
}

/// The metadata key carrying the intent id to the provider and back.
///
/// The session id is attached in a second write that can fail; this travels
/// with the payment itself, so a webhook can always find what it is paying for.
pub use sawabona_core::services::payments::INTENT_METADATA_KEY;

/// How long an intent stands.
///
/// A hosted checkout that has not been paid in a day is abandoned, and an
/// intent that outlives its session is a promise about a price nobody is being
/// shown. Long enough for a bank redirect and a distracted customer; short
/// enough that a stale one cannot be paid into next month's catalogue.
const CHECKOUT_INTENT_TTL_HOURS: i64 = 48;

/// A response the handler sends instead of going on, from a helper that decided
/// it. Boxed because an `HttpResponse` is large (128 bytes and more since
/// actix-web 4.18) and a `Result` is as big as its biggest variant: every `Ok`
/// would otherwise carry the size of a refusal it rarely is.
type Refusal = Box<HttpResponse>;

/// The tenant a payment operation may act for.
///
/// A tenant-bound API key carries its tenant in the request scope; the body's
/// `tenant` field is caller-supplied and decides who the licence is minted for,
/// whose subscription is read and whose provider account collects. Trusting the
/// body alone let one tenant's key open another tenant's billing portal and
/// stamp a purchase onto a tenant it does not own.
///
/// An unbound caller — the trusted SaaS gateway, or an operator key — still
/// selects the tenant explicitly, because multiplexing tenants is its job.
fn authorized_tenant(
    http_req: &HttpRequest,
    body_tenant: &str,
) -> std::result::Result<String, Refusal> {
    let scope = http_req
        .extensions()
        .get::<crate::middleware::tenant::RequestTenantScope>()
        .and_then(|s| s.0.clone());
    match scope {
        Some(bound) if bound != body_tenant => Err(Box::new(refusal(
            StatusCode::FORBIDDEN,
            Some("tenant_not_allowed"),
            "This API key may not act for another tenant",
        ))),
        Some(bound) => Ok(bound),
        None => Ok(body_tenant.to_string()),
    }
}

/// The vendor this credential is acting for, if it is bound to one.
///
/// **Not [`authorized_tenant`], which answers a different question.** That one
/// checks the credential against the tenant the licence is FOR — the buyer, the
/// vendor's own customer. This one asks who is SELLING. They are two parties
/// and a storefront names both: the key says whose shop it is, the body says
/// whose licence it is.
fn seller_scope(http_req: &HttpRequest) -> Option<String> {
    http_req
        .extensions()
        .get::<crate::middleware::tenant::RequestTenantScope>()
        .and_then(|s| s.0.clone())
}

/// The tenant whose payment account should collect for `product_id`.
///
/// **The product's OWNER, not the buyer.** A buyer is a customer; the money for
/// a product belongs to whoever sells it. Reading the buyer's tenant here would
/// look for a Stripe account belonging to the person paying, find none, and
/// quietly fall back to ours — which is the exact failure this whole column
/// exists to prevent, made invisible by the fallback.
///
/// `None` when the product cannot be read or belongs to the engine owner, and
/// the owner's account is then used — what every single-vendor deployment does.
async fn collecting_tenant(state: &AppState, product_id: Uuid) -> Option<String> {
    let product = ProductRepository::get_by_id(state.db(), product_id)
        .await
        .ok()
        .flatten()?;
    let owner = product.tenant_id;
    if owner == state.config().tenancy.default_tenant {
        return None;
    }
    Some(owner)
}

#[utoipa::path(
    post,
    path = "/api/v1/checkout",
    request_body = CreateCheckoutRequest,
    responses(
        (status = 200, description = "Checkout session created", body = CreateCheckoutResponse),
        (status = 400, description = "Unknown provider"),
        (status = 502, description = "Provider rejected the checkout request"),
        (status = 503, description = "Provider not configured / hosted checkout unsupported"),
    ),
    tag = "checkout",
)]
pub async fn create_checkout(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<CreateCheckoutRequest>,
) -> Result<HttpResponse> {
    let Some(provider) = resolve_provider(&body.provider) else {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            None,
            format!("Unknown payment provider: {}", body.provider),
        ));
    };
    if body.tenant.trim().is_empty() {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            None,
            "tenant must not be empty",
        ));
    }
    // ── The buyer, which is NOT the actor ───────────────────────────────
    //
    // `tenant` on a checkout names who the licence is FOR — a vendor's own
    // customer. It used to go through `authorized_tenant`, which compares the
    // body against the credential's scope and refuses when they differ. That is
    // right on the billing portal, where the body names the subscription's
    // owner, and it made every ISV sale impossible here: the storefront sends
    // the vendor in the key and the customer in the body, so the two ALWAYS
    // differ and every checkout answered 403. Nothing noticed because no test
    // drove both sides of that call.
    //
    // The check that belongs here is on the SELLER, and it is made below: the
    // account comes from the credential and is verified against the product's
    // real owner. Whose customer this is, is the seller's own business.
    let tenant = body.tenant.clone();

    // Reject a malformed slug LOUDLY instead of embedding it. Silently
    // accepting whatever arrives is exactly how a tenant UUID ended up as the
    // customer-visible segment of minted keys; an underscore would be worse
    // still, shifting every later segment while the checksum still validates.
    if let Some(slug) = body.tenant_slug.as_deref() {
        if !is_valid_tenant_slug(slug) {
            let hint = if looks_like_uuid(slug) {
                " — that is a tenant id, not a slug; send it in `tenant` instead"
            } else {
                ""
            };
            return Ok(refusal(
                StatusCode::BAD_REQUEST,
                None,
                format!(
                    "tenant_slug must be 1-{MAX_TENANT_SLUG_LEN} chars of [a-z0-9-], \
                     no leading/trailing dash{hint}"
                ),
            ));
        }
    }

    if body.seats == 0 || body.seats > MAX_SEATS {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            None,
            format!("seats must be between 1 and {MAX_SEATS}"),
        ));
    }

    // ── Who is selling ──────────────────────────────────────────────────
    //
    // In order of authority:
    //
    //   1. **the credential's own scope** — a key bound to a vendor, or one
    //      narrowed to them with `X-Act-As-Tenant`, IS the seller. It cannot be
    //      widened, so it is worth more than anything in the body;
    //   2. **`seller` on the body** — for an unbound gateway that multiplexes
    //      vendors and has not narrowed this request;
    //   3. **the engine owner** — every deployment with no ISV selling through
    //      it, which is what the whole fallback exists for.
    //
    // A bound caller sending a DIFFERENT `seller` is a bound credential trying
    // to move sideways, and is refused rather than quietly narrowed — a caller
    // that believes it is selling for somebody else must be told it is not.
    let seller = match (seller_scope(&http_req), body.seller.as_deref()) {
        (Some(bound), Some(named)) if bound != named => {
            return Ok(refusal(
                StatusCode::FORBIDDEN,
                Some("seller_not_allowed"),
                "This API key may not sell for another tenant",
            ));
        }
        (Some(bound), _) => Some(bound),
        (None, Some(named)) if named.trim().is_empty() => {
            return Ok(refusal(
                StatusCode::BAD_REQUEST,
                Some("invalid_seller"),
                "seller must not be empty; omit it to sell as the engine owner",
            ));
        }
        (None, named) => named.map(str::to_string),
    };

    initialize_payments();

    // ── Who is selling, decided BEFORE the price is read ────────────────
    //
    // **The account that will actually collect, and its credentials, from one
    // decision.** Deciding the account here and loading the credentials
    // separately is how the two come to disagree — one falls back to the owner,
    // the other does not, and the checkout is then recorded under an account
    // the webhook will never name.
    //
    // It also has to come FIRST. A provider-local price id is unique only
    // within an account, so "which price is this?" has no answer until "whose
    // shop is this?" does. Asked the other way round, two ISVs sharing a price
    // id matched each other's rows and the checkout was refused for a
    // misconfiguration neither of them had.
    let factory = PaymentProviderFactory::new(state.db.as_ref().clone());
    let resolved = match factory
        .resolve_for_account(provider, seller.as_deref(), AccountPolicy::FallBackToOwner)
        .await
    {
        Ok(Some(resolved)) => resolved,
        // Neither the seller nor the engine owner holds an account for this
        // provider. This was an `unreachable!`, and it was reachable: a
        // checkout that named no seller on an engine whose owner never
        // configured the provider killed the worker instead of answering.
        Ok(None) => {
            error!(
                "Checkout refused: no {:?} account for {:?} or the owner",
                provider, seller
            );
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                Some("provider_not_configured"),
                format!("{provider:?} is not configured for this seller"),
            ));
        }
        // Switched off: no session is opened on it, and the owner's account is
        // not borrowed in its place.
        Err(sawabona_core::error::Error::ProviderDisabled(why)) => {
            error!("Checkout refused: {}", why);
            return Ok(refusal(
                StatusCode::CONFLICT,
                Some("payment_account_disabled"),
                "The seller's payment account is disabled; no payment can be taken on it",
            ));
        }
        Err(e) => {
            // A database that cannot say who collects is not a licence to guess.
            // Refused before a session exists, so nothing is payable that this
            // engine could not later attribute.
            error!(
                "Checkout: cannot resolve the payment account for {:?}: {}",
                provider, e
            );
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                Some("payment_account_unavailable"),
                "Payment configuration unavailable; please retry",
            ));
        }
    };
    let provider_account = resolved.account;
    let provider_instance = resolved.provider;

    // What this price buys — and, for a provider that is told an amount rather
    // than given a price id, what to charge. Both come from the same mapping
    // row, because it is the only thing the caller sends that names a product
    // at all.
    // Looked up in THIS provider's mapping table, not always Stripe's.
    //
    // Resolving against Stripe's mapping regardless of provider is invisible
    // while one provider exists and wrong the moment a second does: a Flutterwave
    // price mapped with an amount resolves nothing, so the checkout refuses with
    // "the price mapping states none" about a row sitting there, correct, in
    // another table.
    //
    // **On sale today, or refuse.** The plain reverse lookup answers what a
    // price BOUGHT, and keeps resolving retired ones so a grandfathered
    // subscriber renews. Opening a new checkout is the opposite question. Asked
    // the permissive way, this handler opened a session against a superseded
    // mapping — charging a tariff the seller had withdrawn — and, because the
    // error was swallowed with `.ok()`, a database failure looked exactly like
    // a price that simply is not mapped.
    let bundle = match current_mapping_for_checkout(
        state.db(),
        &body.provider.to_lowercase(),
        &provider_account,
        &body.price_id,
    )
    .await
    {
        Ok(CheckoutPrice::OnSale(b)) => b,
        Ok(CheckoutPrice::NotMapped) => {
            return Ok(refusal(
                StatusCode::BAD_REQUEST,
                Some("price_not_mapped"),
                "This price buys nothing: it is not mapped to any product",
            ));
        }
        Ok(CheckoutPrice::Withdrawn(why)) => {
            // Said in the engine's own words. "Not on sale" without the reason
            // is what sends an operator to support for something they can fix.
            return Ok(refusal(
                StatusCode::BAD_REQUEST,
                Some("price_not_on_sale"),
                format!("This price is not on sale: {why}"),
            ));
        }
        Err(e) => {
            error!(
                "Checkout: mapping lookup failed for {}: {}",
                body.price_id, e
            );
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                Some("mapping_lookup_failed"),
                "Could not read the price mapping",
            ));
        }
    };
    // A confined key sells its products — alone, or in a bundle whose every
    // member is one of them.
    let member_products: Vec<uuid::Uuid> = bundle.members.iter().map(|m| m.product_id).collect();
    if let Err(refusal) =
        crate::middleware::enforce_product_scope_all(&http_req, state.get_ref(), &member_products)
            .await
    {
        use actix_web::ResponseError;
        return Ok(refusal.error_response());
    }
    let mapped_one_off = bundle.one_off;
    // The shape is a fact about the mapping, not a request parameter: a caller
    // must not be able to have a subscription price collected as a prepaid
    // period.
    if body.one_off != mapped_one_off {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("sale_shape_mismatch"),
            format!(
                "This price is mapped as a {}; the request asks for a {}",
                if mapped_one_off {
                    "prepaid period"
                } else {
                    "subscription"
                },
                if body.one_off {
                    "prepaid period"
                } else {
                    "subscription"
                },
            ),
        ));
    }
    // ── A buyer may not be ANOTHER vendor ───────────────────────────────
    //
    // The buyer is free text, which is what a vendor's own customer namespace
    // is. The one string it must not be is a DIFFERENT tenant that sells here:
    // the licence would be filed under that vendor's tenant, for a product they
    // do not own, paid on an account that is not theirs. Nothing is stolen —
    // the money and the product stay with the seller — but their licence list
    // would carry rows they cannot explain, and a support conversation about a
    // licence nobody sold is expensive.
    //
    // Selling to YOURSELF is allowed: a vendor buying their own product is an
    // ordinary thing to do, and it is the shape the tests use.
    //
    // A database that cannot answer refuses, rather than letting the write
    // through on a question it could not ask.
    if tenant != provider_account {
        match sawabona_core::db::repositories::configured_payment_account(
            state.db(),
            provider,
            Some(&tenant),
        )
        .await
        {
            Ok(Some(_)) => {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    Some("buyer_is_another_vendor"),
                    "The buyer named on this request is another vendor on \
                              this engine; a licence cannot be filed under their tenant",
                ));
            }
            Ok(None) => {}
            Err(e) => {
                error!(
                    "Checkout: cannot check whether buyer {} is a vendor: {}",
                    tenant, e
                );
                return Ok(refusal(
                    StatusCode::SERVICE_UNAVAILABLE,
                    Some("payment_account_unavailable"),
                    "Payment configuration unavailable; please retry",
                ));
            }
        }
    }

    // ── The declared seller must be the product's real seller ───────────
    //
    // `seller` decided which account was opened, and the mapping was then read
    // inside it. That is already narrow — a mapping's account is stamped from
    // its product's owner when the price is mapped — but it rests on a stamp,
    // and a stamp can be wrong: a row backfilled from stale ownership, an
    // operator's hand-edit, a product transferred after its price was mapped.
    // Checked against the product itself, so `seller` is authoritative rather
    // than merely believed.
    //
    // Every member agrees on `collecting_tenant` (the bundle check above
    // refuses a price whose products have different owners), so one derivation
    // answers for the whole bundle.
    let owning_account = match sawabona_core::db::repositories::payment_account_for_product(
        state.db(),
        provider,
        bundle.members[0].product_id,
        &state.config().tenancy.default_tenant,
    )
    .await
    {
        Ok(a) => a,
        Err(e) => {
            error!(
                "Checkout: cannot say who collects for product {}: {}",
                bundle.members[0].product_id, e
            );
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                Some("payment_account_unavailable"),
                "Payment configuration unavailable; please retry",
            ));
        }
    };
    if owning_account != provider_account {
        // Refused before a session exists. Opening one would take money into
        // the account the caller named for a product somebody else sells.
        error!(
            "Checkout: price {} is stamped {} but product {} collects to {} — refusing",
            body.price_id, provider_account, bundle.members[0].product_id, owning_account
        );
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("price_seller_mismatch"),
            "This price is not sold by the seller named on the request",
        ));
    }

    // ── Refuse what this provider cannot collect ────────────────────────
    //
    // Before opening anything. A gateway that advertises a prepaid tier its
    // configured provider cannot sell sends a buyer to a checkout that will not
    // open — and the buyer, not the operator, is the one who finds out. The
    // capability is declared by the provider, so a new one cannot silently
    // inherit a claim it has not implemented.
    let caps = provider_instance.capabilities();
    if !caps.hosted_checkout {
        return Ok(refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            None,
            format!("{provider:?} cannot open a hosted checkout"),
        ));
    }
    if mapped_one_off && !caps.one_off_checkout {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            None,
            format!(
                "{provider:?} sells subscriptions only; it cannot collect a one-off \
                 purchase. Offer this plan as a subscription, or configure a provider \
                 that can."
            ),
        ));
    }

    // The tenant is authoritative and set by the engine; any caller-supplied
    // metadata is merged UNDER it so a gateway cannot override the attribution.
    let mut metadata = body.metadata.clone();
    metadata.insert(TENANT_METADATA_KEY.to_string(), tenant.clone());
    // A checkout session carries NO line items, so `checkout.session.completed`
    // has nothing the price extractor can read — it falls back to this key, and
    // nothing was writing it. The event therefore failed to resolve a product,
    // returned 503, and Stripe retried it until it dead-lettered; only the
    // first invoice event saved the purchase. Stamp the price the session was
    // opened for, which is the one thing the session itself cannot report.
    // **Under the neutral name.** This was `stripe_price_id`, written for every
    // provider — so a vendor selling through Paddle found one of our keys
    // carrying a competitor's name in their own dashboard, on a product whose
    // argument is that the provider is a swappable part. `PLAN_METADATA_KEY` is
    // what the other four already stamp; this is the one path that did not.
    metadata.insert(
        sawabona_core::services::payments::hosted::PLAN_METADATA_KEY.to_string(),
        body.price_id.clone(),
    );
    // Same reason as the price above: `checkout.session.completed` carries no
    // line items, so the seat count on the line is invisible to the event that
    // mints the licence. Stamp it where that event can read it.
    metadata.insert("seats".to_string(), body.seats.to_string());

    // **Written before the provider is asked to open anything.**
    //
    // Recorded afterwards, a failure to record leaves a payable URL in a
    // customer's browser with no record of what it buys — and fulfilment falls
    // back to whatever the catalogue says an hour later, which is the defect
    // the intent exists to remove. Written first, a session cannot exist at the
    // provider without an intent here.
    //
    // The id travels in the provider's metadata, so a webhook finds its intent
    // even if attaching the session id afterwards fails.
    let members: Vec<(uuid::Uuid, uuid::Uuid)> = bundle
        .members
        .iter()
        .filter_map(|m| m.plan_id.map(|plan| (m.product_id, plan)))
        .collect();
    let intent_id = match create_checkout_intent(
        state.db(),
        &body.provider.to_lowercase(),
        &provider_account,
        &tenant,
        body.tenant_slug.as_deref(),
        mapped_one_off,
        bundle.billing_interval.as_deref(),
        bundle.duration_days,
        bundle.amount_minor,
        bundle.currency.as_deref(),
        body.seats as i32,
        &members,
        CHECKOUT_INTENT_TTL_HOURS,
    )
    .await
    {
        Ok(id) => id,
        Err(e) => {
            error!("Refusing to open a checkout whose intent cannot be recorded: {e}");
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                Some("intent_not_recorded"),
                "Could not record what this checkout is for; nothing was opened",
            ));
        }
    };
    metadata.insert(INTENT_METADATA_KEY.to_string(), intent_id.to_string());
    if let Some(slug) = body.tenant_slug.as_deref() {
        metadata.insert(TENANT_SLUG_METADATA_KEY.to_string(), slug.to_string());
    }

    let mut params = CheckoutParams {
        one_off: mapped_one_off,
        price_id: body.price_id.clone(),
        seats: body.seats,
        // Read from the mapping, never from the request. A caller able to state
        // its own amount could buy anything for a penny.
        amount_minor: bundle.amount_minor,
        currency: bundle.currency.clone(),
        success_url: body.success_url.clone(),
        cancel_url: body.cancel_url.clone(),
        checkout_page_url: body.checkout_page_url.clone(),
        metadata,
    };

    // ── The provider customer, for a provider that needs one made ───────
    //
    // Mollie's subscription is charged against a mandate that belongs to a
    // customer the engine creates. One per buyer per collecting account, so a
    // buyer who subscribes again keeps their customer: the engine remembers it
    // under a digest of the buyer's email (no email is stored), the provider
    // confirms it still exists or makes another, and what it answers is
    // remembered. A checkout naming no buyer email gets a fresh customer.
    // Every other provider answers `None` and nothing is stored.
    let buyer_email = params
        .metadata
        .get("customer_email")
        .map(|e| e.trim().to_string())
        .filter(|e| !e.is_empty());
    let provider_slug = provider.slug();
    let remembered = match buyer_email.as_deref() {
        Some(email) if !mapped_one_off => {
            sawabona_core::db::repositories::provider_customer_for(
                state.db(),
                provider_slug,
                &provider_account,
                email,
            )
            .await
            // Not knowing costs a duplicate customer, not a sale.
            .unwrap_or_else(|e| {
                error!("Checkout: cannot read the remembered {provider:?} customer: {e}");
                None
            })
        }
        _ => None,
    };
    match provider_instance
        .checkout_customer(remembered.as_deref(), &params)
        .await
    {
        Ok(Some(customer)) => {
            if let Some(email) = buyer_email.as_deref() {
                if remembered.as_deref() != Some(customer.as_str()) {
                    if let Err(e) = sawabona_core::db::repositories::remember_provider_customer(
                        state.db(),
                        provider_slug,
                        &provider_account,
                        email,
                        &customer,
                    )
                    .await
                    {
                        tracing::warn!(
                            "Checkout: could not remember {provider:?} customer {customer}: {e}"
                        );
                    }
                }
            }
            params.metadata.insert(
                sawabona_core::services::payments::PROVIDER_CUSTOMER_METADATA_KEY.to_string(),
                customer,
            );
        }
        Ok(None) => {}
        Err(e) => {
            error!("Checkout: {provider:?} could not provide a customer: {e}");
            let _ = mark_abandoned(
                state.db(),
                intent_id,
                "the provider could not provide a customer for the checkout",
            )
            .await;
            return Ok(refusal(
                StatusCode::BAD_GATEWAY,
                None,
                "Payment provider rejected the checkout request",
            ));
        }
    }

    match provider_instance.create_checkout_session(&params).await {
        Ok(session) => {
            info!(
                "Checkout session {} opened ({:?}, price {}) for tenant {}",
                session.id, provider, body.price_id, tenant
            );
            // The session belongs to its intent, or the customer never sees it.
            //
            // Handing back a URL whose intent is still `pending` would let a
            // payment arrive for a session the engine cannot resolve. The
            // intent is already durable and carries the reason, so the session
            // is left to expire at the provider — unpaid, because nobody was
            // given the link.
            if let Err(e) = attach_provider_session(state.db(), intent_id, &session.id).await {
                error!(
                    "Checkout session {} opened but could not be attached to intent {}: {}. \
                     No URL returned; the session is left unpaid.",
                    session.id, intent_id, e
                );
                // Abandoned, not a debt. Nobody was given the link, so nobody
                // paid; the refund queue is for payments that actually
                // arrived, and putting an unpaid checkout in it sends an
                // operator looking for money that was never taken.
                let _ = mark_abandoned(
                    state.db(),
                    intent_id,
                    "the provider session could not be attached; no URL was returned",
                )
                .await;
                return Ok(refusal(
                    StatusCode::SERVICE_UNAVAILABLE,
                    Some("session_not_attached"),
                    "Could not record the checkout session; nothing is payable",
                ));
            }
            Ok(HttpResponse::Ok().json(CreateCheckoutResponse {
                session_id: session.id,
                checkout_url: session.url,
            }))
        }
        Err(e) => {
            error!(
                "Checkout session creation failed ({:?}, price {}): {}",
                provider, body.price_id, e
            );
            // Same reasoning: the checkout never became payable.
            let _ = mark_abandoned(
                state.db(),
                intent_id,
                "the provider refused to open a checkout session",
            )
            .await;
            Ok(refusal(
                StatusCode::BAD_GATEWAY,
                None,
                "Payment provider rejected the checkout request",
            ))
        }
    }
}

// ── Billing portal ──────────────────────────────────────────────────────────

/// The portal configuration for `product_id`, built on first use and cached.
///
/// Built rather than configured by hand because it has to match the catalogue:
/// a configuration lists the prices a customer may switch to, and a tariff that
/// was superseded last week must not still be on offer. Cached on the product
/// because a provider expects a configuration to be a stable object it can be
/// pointed at, not one created per visit.
///
/// `None` on any failure, and the portal still opens — on the provider's
/// default, which at least lets the customer see their invoices. A customer
/// locked out of billing entirely is worse than one who has to write to us to
/// change plan.
async fn portal_configuration_for(
    state: &AppState,
    provider: &dyn sawabona_core::services::PaymentProviderTrait,
    // The account the configuration is built AT. A price id from another
    // account is not a plan this customer can be switched onto — the provider
    // would reject it, and the portal would open with no plan change at all,
    // silently, which is the failure this configuration exists to prevent.
    provider_account: &str,
    product_id: Uuid,
    return_url: &str,
) -> Option<String> {
    // Whose page this is. Read before the cache check would be wasted work, so
    // it is read after — a configuration already built keeps the headline it
    // was built with, and is rebuilt only when the product's prices move.
    let mut headline: Option<String> = None;
    if let Ok(Some(product)) = ProductRepository::get_by_id(state.db(), product_id).await {
        if let Some(existing) = product.portal_configuration_id {
            return Some(existing);
        }
        headline =
            sawabona_core::db::repositories::get_tenant_branding(state.db(), &product.tenant_id)
                .await
                .ok()
                .and_then(|b| b.display_name);
    }
    let prices =
        match current_stripe_prices_for_product(state.db(), provider_account, product_id).await {
            Ok(p) => p,
            Err(e) => {
                error!(
                    "Portal: cannot list prices for product {}: {}",
                    product_id, e
                );
                return None;
            }
        };
    if prices.is_empty() {
        // Said out loud: a silent None here is a portal that quietly offers no
        // plan change, which is indistinguishable from the feature not existing.
        error!(
            "Portal: product {} has no current price mapping — the portal will \
             open without a plan change",
            product_id
        );
        return None;
    }
    info!(
        "Portal: building a configuration for product {} over {} price(s)",
        product_id,
        prices.len()
    );
    match provider
        .ensure_portal_configuration(&prices, return_url, headline.as_deref())
        .await
    {
        Ok(id) => {
            if let Err(e) = set_product_portal_configuration(state.db(), product_id, &id).await {
                // Not fatal: the configuration exists at the provider and works
                // for this visit; it will simply be rebuilt next time.
                error!("Could not cache portal configuration {}: {}", id, e);
            }
            Some(id)
        }
        Err(e) => {
            error!(
                "Could not build a portal configuration for product {}: {} — \
                 opening the provider's default, which may not offer a plan change",
                product_id, e
            );
            None
        }
    }
}

/// Open the provider's hosted billing portal for a tenant that already bought.
#[derive(Debug, serde::Deserialize, utoipa::ToSchema)]
pub struct BillingPortalRequest {
    /// The tenant whose subscription is to be managed. The engine resolves the
    /// provider customer from the licences it funds — the gateway never holds a
    /// provider id.
    pub tenant: String,
    /// Where the provider sends the customer back when they are done.
    pub return_url: String,
    /// Defaults to `stripe`.
    #[serde(default = "default_provider")]
    pub provider: String,
}

fn default_provider() -> String {
    "stripe".to_string()
}

/// The subscription a billing route acts on, and the account that holds it.
struct BilledSubscription {
    subscription_ref: String,
    product_id: Uuid,
    plan_id: Option<Uuid>,
    provider_account: String,
}

/// The most recent subscription this request may manage for `tenant`.
///
/// **Both kinds of purchase.** A keyless product records its subscription
/// beside a usage right, not a licence; reading `license_subscriptions` alone
/// answered 404 to a customer who was paying.
///
/// **Inside the key's reach.** A key confined to a product, or to the test
/// environment, only ever sees subscriptions it could have sold: picking the
/// tenant's latest and stopping there let a product-A key open product B's
/// portal, and a test key move a live subscription.
///
/// **On the account recorded at sale.** The account that took the money is the
/// only one that can see the subscription; recomputing it from today's
/// configuration moved the call onto the owner's account once a vendor's
/// credentials were removed.
async fn billed_subscription(
    http_req: &HttpRequest,
    state: &AppState,
    tenant: &str,
    provider: PaymentProvider,
) -> std::result::Result<Option<BilledSubscription>, Refusal> {
    let products = crate::middleware::product_scope_slugs(http_req);
    let environment = http_req
        .extensions()
        .get::<crate::middleware::auth::RequestEnvironment>()
        .map(|e| e.0.clone());
    let row: Option<(String, Uuid, Option<Uuid>, String, String)> = sqlx::query_as(
        "SELECT subscription_ref, product_id, plan_id, provider_account, environment FROM ( \
             SELECT s.subscription_ref, l.product_id, l.plan_id, s.provider_account, \
                    l.environment, l.tenant_id, s.provider, s.created_at \
               FROM license_subscriptions s JOIN licenses l ON l.id = s.license_id \
             UNION ALL \
             SELECT s.subscription_ref, r.product_id, r.plan_id, s.provider_account, \
                    r.environment, r.tenant_id, s.provider, s.created_at \
               FROM usage_right_subscriptions s JOIN usage_rights r ON r.id = s.usage_right_id \
         ) billed JOIN products p ON p.id = billed.product_id \
          WHERE billed.tenant_id = $1 AND billed.provider = $2 \
            AND ($3::text[] IS NULL OR p.slug = ANY($3)) \
            AND ($4::text IS NULL OR billed.environment = $4) \
          ORDER BY billed.created_at DESC LIMIT 1",
    )
    .bind(tenant)
    .bind(format!("{:?}", provider))
    .bind(products)
    .bind(environment)
    .fetch_optional(state.db.as_ref())
    .await
    .map_err(|e| {
        error!("Billing: subscription lookup failed: {}", e);
        Box::new(refusal(
            StatusCode::INTERNAL_SERVER_ERROR,
            None,
            "subscription lookup failed",
        ))
    })?;
    let Some((subscription_ref, product_id, plan_id, provider_account, environment)) = row else {
        return Ok(None);
    };
    // The query already filtered; these say so again where the rules live, so a
    // change to either cannot leave this route behind.
    let refused =
        |e: crate::error::ApiError| Box::new(actix_web::ResponseError::error_response(&e));
    crate::middleware::enforce_product_scope(http_req, state, product_id)
        .await
        .map_err(refused)?;
    crate::middleware::auth::enforce_license_environment(http_req, &environment)
        .map_err(refused)?;
    Ok(Some(BilledSubscription {
        subscription_ref,
        product_id,
        plan_id,
        provider_account,
    }))
}

/// The provider instance for the account recorded on a subscription, or the
/// refusal to send. No fallback: another account cannot see the subscription.
async fn provider_for_recorded_account(
    state: &AppState,
    provider: PaymentProvider,
    account: &str,
    route: &str,
) -> std::result::Result<Box<dyn sawabona_core::services::PaymentProviderTrait>, Refusal> {
    if matches!(account, "@legacy" | "@unreconciled") {
        return Err(Box::new(refusal(
            StatusCode::CONFLICT,
            Some("account_unreconciled"),
            "The subscription collecting account requires reconciliation",
        )));
    }
    initialize_payments();
    PaymentProviderFactory::new(state.db.as_ref().clone())
        .get_provider_for_recorded_account(provider, account)
        .await
        .map_err(|e| {
            let (reason, message) = why_the_provider_is_unavailable(&e);
            error!(
                "{route}: provider {:?} unavailable for {account}: {}",
                provider, e
            );
            Box::new(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                Some(reason),
                message,
            ))
        })
}

/// A cadence as callers spell it, in the catalogue's vocabulary.
///
/// The route documents `monthly` | `annual` and defaults to `monthly`; the
/// price mappings store `month` | `year`. Passed through unchanged, every
/// documented value failed the price lookup as a 500.
fn catalogue_interval(cadence: &str) -> Option<&'static str> {
    match cadence.trim().to_ascii_lowercase().as_str() {
        "monthly" | "month" => Some("month"),
        "annual" | "yearly" | "year" => Some("year"),
        _ => None,
    }
}

#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct BillingPortalResponse {
    pub portal_url: String,
}

/// `POST /api/v1/billing-portal` — where a plan change actually happens.
///
/// **Why the provider's portal and not our own screen.** Changing plan needs two
/// things we do not have. A card: a customer who signed up on a free tier gave
/// none, so switching them to a paid plan fails at the provider outright — found
/// on 2026-08-01, Stripe answers "This customer has no attached payment source".
/// And invoices: the provider already issues numbered, downloadable ones, and
/// the portal is where a customer expects to find them.
///
/// The engine opens it because the engine owns the payment provider. A gateway
/// holds no provider credentials and no customer ids; it knows which tenant is
/// asking, which is exactly what this takes.
#[utoipa::path(
    post,
    path = "/api/v1/billing-portal",
    request_body = BillingPortalRequest,
    responses(
        (status = 200, description = "Portal session opened", body = BillingPortalResponse),
        (status = 400, description = "Unknown provider or empty tenant"),
        (status = 404, description = "This tenant has no subscription to manage"),
        (status = 502, description = "Provider rejected the request"),
        (status = 503, description = "Provider not configured / no hosted portal"),
    ),
    tag = "checkout",
)]
pub async fn create_billing_portal(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<BillingPortalRequest>,
) -> Result<HttpResponse> {
    let Some(provider) = resolve_provider(&body.provider) else {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            None,
            format!("Unknown payment provider: {}", body.provider),
        ));
    };
    if body.tenant.trim().is_empty() || body.return_url.trim().is_empty() {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            None,
            "tenant and return_url must not be empty",
        ));
    }
    // The subscription read below, and the portal it opens, belong to whoever
    // this resolves to — not to whoever the body names.
    let tenant = match authorized_tenant(&http_req, &body.tenant) {
        Ok(t) => t,
        Err(refusal) => return Ok(*refusal),
    };

    // The most recent subscription this request may manage. A tenant with
    // several (two products, say) lands on one portal; Stripe shows every
    // subscription that customer has, so picking one is not picking a subset.
    let billed = match billed_subscription(&http_req, &state, &tenant, provider).await {
        Ok(Some(b)) => b,
        // Not an error the customer caused: they may simply never have bought.
        Ok(None) => {
            return Ok(refusal(
                StatusCode::NOT_FOUND,
                Some("no_subscription"),
                "No subscription found for this tenant",
            ))
        }
        Err(refusal) => return Ok(*refusal),
    };
    let subscription_ref = billed.subscription_ref;
    let subscribed_product = Some(billed.product_id);
    // Same account that took the money must be the one that manages it: a
    // portal opened on another account cannot see the subscription.
    let portal_account = billed.provider_account;
    let provider_instance =
        match provider_for_recorded_account(&state, provider, &portal_account, "Billing portal")
            .await
        {
            Ok(p) => p,
            Err(refusal) => return Ok(*refusal),
        };

    let customer = match provider_instance
        .customer_for_subscription(&subscription_ref)
        .await
    {
        Ok(c) => c,
        Err(e) => {
            error!(
                "Billing portal: cannot resolve customer for {}: {}",
                subscription_ref, e
            );
            return Ok(refusal(
                StatusCode::BAD_GATEWAY,
                None,
                "Could not resolve the customer for this subscription",
            ));
        }
    };

    // What the portal is allowed to offer. Without this it falls back to the
    // provider's dashboard default, which offers cancelling — a customer could
    // update their card and read their invoices, and the one thing an upgrade
    // needs was the one thing missing.
    let configuration = match subscribed_product {
        Some(product_id) => {
            portal_configuration_for(
                &state,
                provider_instance.as_ref(),
                &portal_account,
                product_id,
                &body.return_url,
            )
            .await
        }
        None => {
            error!(
                "Portal: no product behind subscription {} — opening the \
                 provider's default, which may not offer a plan change",
                subscription_ref
            );
            None
        }
    };

    match provider_instance
        .create_billing_portal_session(
            &customer,
            &subscription_ref,
            &body.return_url,
            configuration.as_deref(),
        )
        .await
    {
        Ok(portal_url) => {
            info!(
                "Billing portal opened for tenant {} (subscription {})",
                tenant, subscription_ref
            );
            Ok(HttpResponse::Ok().json(BillingPortalResponse { portal_url }))
        }
        Err(e) => {
            error!("Billing portal for tenant {} failed: {}", tenant, e);
            Ok(refusal(
                StatusCode::BAD_GATEWAY,
                None,
                "The payment provider refused to open a billing portal",
            ))
        }
    }
}

// ── Changing plan without leaving the product ───────────────────────────────

/// Move the subscription a tenant already pays onto a different plan.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ChangePlanRequest {
    /// Whose subscription. Checked against the request's scope, never trusted.
    pub tenant: String,
    /// The plan to move onto, by its slug, within the product already
    /// subscribed. A slug and not a price id: a caller that named a price could
    /// aim its subscription at another product's tariff, or at a retired one.
    pub plan_slug: String,
    /// `monthly` | `annual`. The cadence is not changed by this route — it
    /// states which of the plan's prices to move onto.
    #[serde(default = "default_interval")]
    pub billing_interval: String,
    /// Defaults to `stripe`.
    #[serde(default = "default_provider")]
    pub provider: String,
}

fn default_interval() -> String {
    "monthly".to_string()
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ChangePlanResponse {
    pub from_plan: String,
    pub to_plan: String,
    /// `immediately` for an upgrade, `at_renewal` for a downgrade.
    pub effective: &'static str,
    /// When the customer actually moves. Equal to now for an upgrade; the end
    /// of the period they have paid for, for a downgrade.
    pub effective_at: chrono::DateTime<Utc>,
}

/// `POST /api/v1/subscription/plan` — a plan change from inside the product.
///
/// **What it is for.** Changing plan meant leaving: a button, an email, an
/// inbox, a link, and the provider's own page. Every step is somewhere a
/// customer stops. Here they pick a tier where they are, and the subscription
/// they already pay moves.
///
/// **It writes no licence, on purpose.** The engine has always moved every
/// licence on a subscription onto the plan a PAID invoice names — that is how a
/// change made in the provider's portal has always landed. This route asks the
/// provider to raise that invoice; the licence follows the money through the
/// path that already exists, and there is no second mechanism that could
/// disagree with what the customer was charged.
///
/// **Which way it goes is decided on the amount, not on a tier name.** More
/// money is an upgrade and is billed now, because charging for capability at
/// the moment it is granted is what a customer expects. Less money, or the
/// same, is billed at renewal: they paid for the period they are in, and taking
/// it back early would be keeping money for something withdrawn.
///
/// **Not every provider can do this**, and the refusal says so with a code. On
/// three of the five a subscription is bound to its plan when it is created,
/// and "changing plan" there is cancelling one and starting another — a
/// different act, with a different first charge. A product asks
/// `GET /api/v1/payment-capabilities` before offering the button.
#[utoipa::path(
    post,
    path = "/api/v1/subscription/plan",
    request_body = ChangePlanRequest,
    responses(
        (status = 200, description = "The subscription moved", body = ChangePlanResponse),
        (status = 400, description = "Unknown provider, plan or cadence"),
        (status = 402, description = "The provider refused the payment"),
        (status = 404, description = "This tenant has no subscription to move"),
        (status = 501, description = "This provider cannot change a plan in place"),
        (status = 503, description = "Provider not configured"),
    ),
    tag = "checkout",
)]
pub async fn change_subscription_plan(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<ChangePlanRequest>,
) -> Result<HttpResponse> {
    let Some(provider) = resolve_provider(&body.provider) else {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("unknown_provider"),
            format!("Unknown payment provider: {}", body.provider),
        ));
    };
    if body.tenant.trim().is_empty() || body.plan_slug.trim().is_empty() {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("invalid_request"),
            "tenant and plan_slug must not be empty",
        ));
    }
    let tenant = match authorized_tenant(&http_req, &body.tenant) {
        Ok(t) => t,
        Err(refusal) => return Ok(*refusal),
    };

    let Some(interval) = catalogue_interval(&body.billing_interval) else {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("unknown_interval"),
            format!(
                "Unknown billing interval {:?}; expected monthly or annual",
                body.billing_interval
            ),
        ));
    };

    // The subscription, the product it funds and the plan it funds TODAY, in
    // one read. The current plan is what decides the direction, and reading it
    // from the licence or right rather than from the request means a caller
    // cannot declare an upgrade to have a downgrade billed.
    let billed = match billed_subscription(&http_req, &state, &tenant, provider).await {
        Ok(Some(b)) => b,
        // Nothing to move. Not a fault: a customer on a free tier has no
        // subscription, and the answer for them is a checkout, not this.
        Ok(None) => {
            return Ok(refusal(
                StatusCode::NOT_FOUND,
                Some("no_subscription"),
                "This tenant has no subscription to move; buy the plan instead",
            ))
        }
        Err(refusal) => return Ok(*refusal),
    };
    let subscription_ref = billed.subscription_ref.clone();
    let product_id = billed.product_id;
    let current_plan_id = billed.plan_id;

    let target = match PlanRepository::get_by_product_and_slug(
        state.db(),
        product_id,
        body.plan_slug.trim(),
    )
    .await
    {
        Ok(Some(p)) => p,
        Ok(None) => {
            // Scoped to the subscribed product on purpose: a slug that exists
            // under another product must read as unknown here, not as a plan
            // this subscription could be moved to.
            return Ok(refusal(
                StatusCode::BAD_REQUEST,
                Some("unknown_plan"),
                "This product has no such plan",
            ));
        }
        Err(e) => {
            error!("Plan change: plan lookup failed: {}", e);
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                Some("plan_lookup_failed"),
                "Could not read the plan",
            ));
        }
    };
    if !target.is_active {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("plan_not_offered"),
            "This plan is no longer offered",
        ));
    }
    if current_plan_id == Some(target.id) {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("already_on_plan"),
            "This subscription is already on that plan",
        ));
    }

    // What the provider will charge, on each side. Read from the plans and not
    // from the request: the direction decides whether the customer is billed
    // today, and a caller must not be able to choose that.
    let amount_of = |plan: &sawabona_core::models::Plan| -> i64 {
        match interval {
            "year" => plan.price_annual.unwrap_or(plan.price_monthly * 12),
            _ => plan.price_monthly,
        }
    };
    let current_amount = match current_plan_id {
        Some(id) => match PlanRepository::get_by_id(state.db(), id).await {
            Ok(Some(p)) => amount_of(&p),
            // No current plan to compare with: treat the move as a downgrade,
            // which is the side that charges nothing. Guessing the other way
            // would take money on a comparison we could not make.
            _ => i64::MAX,
        },
        None => i64::MAX,
    };
    let proration = Proration::for_move(current_amount, amount_of(&target));

    // The account that took the money is the one that must move it, as it was
    // recorded at sale: another account cannot touch this subscription.
    //
    // Resolved BEFORE the price is looked up, because the price has to be one
    // this account will recognise. Asked without the account, two sellers
    // offering the same plan at the same cadence are two current rows and the
    // lookup returned whichever the planner reached first — quoting the OTHER
    // account's price id to this account's subscription.
    let change_account = billed.provider_account;
    let provider_instance =
        match provider_for_recorded_account(&state, provider, &change_account, "Plan change").await
        {
            Ok(p) => p,
            Err(refusal) => return Ok(*refusal),
        };

    // The STANDALONE offer for the target plan. A plan change must not land on
    // a bundle price: that price buys other products too, and switching a
    // subscription onto it would silently sell them.
    let Some(new_price_id) = sawabona_core::db::repositories::standalone_price_for(
        state.db(),
        &body.provider.to_lowercase(),
        &change_account,
        product_id,
        target.id,
        interval,
        false,
    )
    .await
    .map_err(|e| {
        error!("Plan change: price lookup failed: {}", e);
        sawabona_core::error::Error::InternalError("price lookup failed".into())
    })?
    else {
        // The plan exists and is offered, but nothing was ever put on sale for
        // it at this cadence on this provider. Refused rather than sent to the
        // provider with an empty price, which fails as an opaque provider error.
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("plan_not_sellable"),
            format!(
                "{} is not on sale {} through this provider",
                target.name, body.billing_interval
            ),
        ));
    };

    // Asked before it is attempted, so the refusal names the reason rather than
    // relaying whatever the provider says when told to do something it has no
    // endpoint for.
    let caps = provider_instance.capabilities();
    if !caps.changes_plan_in_place {
        return Ok(refusal(
            StatusCode::NOT_IMPLEMENTED,
            Some("provider_cannot_change_plan"),
            "This payment provider cannot change a plan in place; \
                      open the billing portal instead",
        ));
    }

    // The amount travels with the id: a provider with no price object is told
    // what to charge, and the mapping is the only place it is written.
    let (unit_amount, currency) = match price_amount(
        state.db(),
        &body.provider.to_lowercase(),
        &change_account,
        &new_price_id,
    )
    .await
    {
        Ok(found) => found,
        Err(e) => {
            error!("Plan change: amount lookup failed: {}", e);
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                Some("plan_lookup_failed"),
                "Could not read the price",
            ));
        }
    };
    let offer = PlanOffer {
        price_id: new_price_id.clone(),
        unit_amount,
        currency,
        billing_interval: interval.to_string(),
    };

    match provider_instance
        .change_subscription_plan(&subscription_ref, &offer, proration)
        .await
    {
        Ok(subscription) => {
            // What the provider will actually do, not what was asked: one that
            // cannot bill a difference moves every change to the renewal, and
            // telling a customer "immediately" there is telling them something
            // that does not happen.
            let (effective, effective_at) = match proration {
                Proration::Immediate if caps.bills_plan_change_now => ("immediately", Utc::now()),
                _ => ("at_renewal", subscription.current_period_end),
            };
            info!(
                "Tenant {} moved subscription {} to plan {} ({})",
                tenant, subscription_ref, target.slug, effective
            );
            Ok(HttpResponse::Ok().json(ChangePlanResponse {
                from_plan: current_plan_id.map(|id| id.to_string()).unwrap_or_default(),
                to_plan: target.slug.clone(),
                effective,
                effective_at,
            }))
        }
        Err(e) => {
            // 402, and the provider's own sentence. "This customer has no
            // attached payment source" and "your card was declined" need
            // different things from the customer, and one flat message hides
            // which — the portal is the answer to the first, a new card to the
            // second.
            error!(
                "Plan change for tenant {} on {}: {}",
                tenant, subscription_ref, e
            );
            Ok(refusal(
                StatusCode::PAYMENT_REQUIRED,
                Some("provider_refused"),
                e.to_string(),
            ))
        }
    }
}

/// The amount and currency a mapped price charges, for a provider that is
/// told amounts. `(None, None)` for a provider that owns its prices.
async fn price_amount(
    pool: &sqlx::PgPool,
    provider: &str,
    account: &str,
    price_id: &str,
) -> std::result::Result<(Option<i64>, Option<String>), sqlx::Error> {
    let row: Option<(Option<i64>, Option<String>)> = sqlx::query_as(
        "SELECT amount_minor, currency FROM provider_price_mappings \
          WHERE lower(provider) = lower($1) AND provider_account = $2 AND price_id = $3 \
          ORDER BY is_current DESC LIMIT 1",
    )
    .bind(provider)
    .bind(account)
    .bind(price_id)
    .fetch_optional(pool)
    .await?;
    Ok(row.unwrap_or((None, None)))
}

// ── The customer's own subscription: read it, stop it, take the stop back ──
//
// **Why the engine and not each product.** These are the operations behind a
// "Plan & billing" page, and every one of them needs the provider: its
// credentials, its customer, its subscription. A product that did them itself
// would hold a copy of all three, for one provider. Here they are the same
// three calls whoever collects the money, and a page asks
// `GET /api/v1/subscription` what it may offer instead of guessing from the
// provider's name.
//
// **Server-side only.** The tenant is checked against the request's scope
// like every billing route: a gateway key confined to a product reaches that
// product's subscriptions and no other, and a browser never holds such a key —
// it talks to its gateway, which asks here.

/// Whose subscription, through which provider.
#[derive(Debug, Deserialize, utoipa::ToSchema, utoipa::IntoParams)]
pub struct SubscriptionRequest {
    /// Checked against the request's scope, never trusted.
    pub tenant: String,
    /// Defaults to `stripe`.
    #[serde(default = "default_provider")]
    pub provider: String,
}

/// A subscription as a customer's billing page shows it.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SubscriptionStateResponse {
    pub provider: String,
    pub plan_slug: Option<String>,
    pub plan_name: Option<String>,
    /// `active`, `trialing`, `past_due`, `paused` (the customer paused it),
    /// `suspended` (the provider stopped it after failed payments; nothing is
    /// charged while it lasts), `incomplete`, `unpaid`; `canceling` — set to
    /// stop renewing, still paid for; `canceled` — over.
    pub status: &'static str,
    /// Whether another payment is coming.
    pub renews: bool,
    /// The day it renews, or — when it does not — the day access ends.
    pub current_period_end: Option<chrono::DateTime<Utc>>,
    /// What the customer may do here, from what the provider can do.
    pub can_cancel: bool,
    pub can_resume: bool,
    pub can_change_plan: bool,
    /// False where a plan change, up or down, lands at the next renewal.
    pub plan_change_billed_now: bool,
    /// The provider hosts a page for the card and the invoices.
    pub billing_portal: bool,
    /// `suspended`, and the provider can bring it back at its owner's
    /// request (`POST /api/v1/subscription/reactivate`). False whenever the
    /// debt could not be read: nothing is offered whose price nobody can say.
    pub can_reactivate: bool,
    /// What reactivating charges NOW, in minor units — the outstanding balance
    /// the provider states. Absent when nothing is owed. Show it before the
    /// customer confirms, and send it back as what they confirmed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_due: Option<i64>,
    /// ISO 4217, alongside `amount_due`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
}

/// What a cancellation or a resume did.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct RenewalChangedResponse {
    /// `canceling` after a cancellation, `active` after a resume.
    pub status: &'static str,
    pub renews: bool,
    /// When access ends (after a cancellation) or the next payment is due.
    pub current_period_end: Option<chrono::DateTime<Utc>>,
}

/// The latest expiry among the live licences and rights a subscription funds.
async fn access_until(
    pool: &sqlx::PgPool,
    provider: PaymentProvider,
    account: &str,
    subscription_ref: &str,
) -> std::result::Result<Option<chrono::DateTime<Utc>>, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT max(expires_at) FROM ( \
             SELECT l.expires_at FROM license_subscriptions s JOIN licenses l ON l.id = s.license_id \
              WHERE s.provider = $1 AND s.provider_account = $2 AND s.subscription_ref = $3 \
                AND l.status IN ('active', 'pending_activation') \
             UNION ALL \
             SELECT r.expires_at FROM usage_right_subscriptions s \
               JOIN usage_rights r ON r.id = s.usage_right_id \
              WHERE s.provider = $1 AND s.provider_account = $2 AND s.subscription_ref = $3 \
                AND r.status = 'active' \
         ) live",
    )
    .bind(format!("{:?}", provider))
    .bind(account)
    .bind(subscription_ref)
    .fetch_one(pool)
    .await
}

/// The subscription a request may manage, its provider, and the provider
/// instance for the account that holds it — or the refusal to send.
async fn managed_subscription(
    http_req: &HttpRequest,
    state: &AppState,
    body: &SubscriptionRequest,
    route: &str,
) -> std::result::Result<
    (
        PaymentProvider,
        BilledSubscription,
        Box<dyn sawabona_core::services::PaymentProviderTrait>,
    ),
    Refusal,
> {
    let Some(provider) = resolve_provider(&body.provider) else {
        return Err(Box::new(refusal(
            StatusCode::BAD_REQUEST,
            Some("unknown_provider"),
            format!("Unknown payment provider: {}", body.provider),
        )));
    };
    if body.tenant.trim().is_empty() {
        return Err(Box::new(refusal(
            StatusCode::BAD_REQUEST,
            Some("invalid_request"),
            "tenant must not be empty",
        )));
    }
    let tenant = authorized_tenant(http_req, &body.tenant)?;
    let billed = match billed_subscription(http_req, state, &tenant, provider).await? {
        Some(b) => b,
        None => {
            return Err(Box::new(refusal(
                StatusCode::NOT_FOUND,
                Some("no_subscription"),
                "This tenant has no subscription",
            )))
        }
    };
    let instance =
        provider_for_recorded_account(state, provider, &billed.provider_account, route).await?;
    Ok((provider, billed, instance))
}

/// `GET /api/v1/subscription` — what a billing page shows, and may offer.
///
/// Read from the provider each time: a customer may have cancelled on the
/// provider's own page, and a state remembered here would then be a second,
/// wrong answer. The day access ends is read from the licence, which is what
/// actually stops validating.
#[utoipa::path(
    get,
    path = "/api/v1/subscription",
    params(SubscriptionRequest),
    responses(
        (status = 200, description = "The subscription", body = SubscriptionStateResponse),
        (status = 404, description = "This tenant has no subscription"),
        (status = 502, description = "The provider could not be read"),
        (status = 503, description = "Provider not configured"),
    ),
    tag = "checkout",
)]
pub async fn get_subscription(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<SubscriptionRequest>,
) -> Result<HttpResponse> {
    let (provider, billed, instance) =
        match managed_subscription(&http_req, &state, &query, "Subscription").await {
            Ok(found) => found,
            Err(refusal) => return Ok(*refusal),
        };
    let caps = instance.capabilities();
    let plan = match billed.plan_id {
        Some(id) => PlanRepository::get_by_id(state.db(), id)
            .await
            .ok()
            .flatten(),
        None => None,
    };
    let access = access_until(
        state.db(),
        provider,
        &billed.provider_account,
        &billed.subscription_ref,
    )
    .await
    .unwrap_or_else(|e| {
        error!("Subscription: access lookup failed: {}", e);
        None
    });

    let live = match instance.subscription_state(&billed.subscription_ref).await {
        Ok(s) => s,
        Err(e) => {
            error!(
                "Subscription {} could not be read from {:?}: {}",
                billed.subscription_ref, provider, e
            );
            return Ok(refusal(
                StatusCode::BAD_GATEWAY,
                Some("provider_unreadable"),
                "The payment provider could not be read",
            ));
        }
    };

    use sawabona_core::services::SubscriptionStatus as S;
    let still_paid = access.is_some_and(|a| a > Utc::now());
    let (status, renews) = match live.status {
        // Mollie, PayPal and Flutterwave report a stopped subscription as
        // cancelled at once; the period paid for is still the customer's.
        S::Canceled if still_paid => ("canceling", false),
        S::Canceled => ("canceled", false),
        _ if live.cancel_at_period_end => ("canceling", false),
        S::Active => ("active", true),
        S::Trialing => ("trialing", true),
        S::PastDue => ("past_due", true),
        S::Paused => ("paused", false),
        // The provider stopped it after failed payments. Not `paused`: that
        // is the customer's own, and costs nothing to undo; this carries a
        // debt, and only its owner may agree to pay it.
        S::Suspended => ("suspended", false),
        S::Unpaid => ("unpaid", false),
        S::Incomplete => ("incomplete", false),
    };
    let current_period_end = if renews {
        Some(live.current_period_end)
    } else {
        access.or(Some(live.current_period_end))
    };

    // A suspension carries a debt, and the page that offers to lift it must
    // state the amount before the customer agrees to anything. A debt that
    // cannot be read offers nothing: a button whose charge nobody can state
    // is exactly what the reactivation rule forbids.
    let (can_reactivate, owed) = if status == "suspended" && caps.reactivates_suspended {
        match instance.outstanding_balance(&billed.subscription_ref).await {
            Ok(owed) => (true, owed),
            Err(e) => {
                error!(
                    "Subscription {}: outstanding balance unreadable at {:?}: {} — \
                     reactivation not offered",
                    billed.subscription_ref, provider, e
                );
                (false, None)
            }
        }
    } else {
        (false, None)
    };

    Ok(HttpResponse::Ok().json(SubscriptionStateResponse {
        provider: format!("{:?}", provider).to_lowercase(),
        plan_slug: plan.as_ref().map(|p| p.slug.clone()),
        plan_name: plan.as_ref().map(|p| p.name.clone()),
        status,
        renews,
        current_period_end,
        can_cancel: caps.cancels_at_period_end && renews,
        can_resume: caps.resumes_cancellation && status == "canceling",
        can_change_plan: caps.changes_plan_in_place && renews,
        plan_change_billed_now: caps.bills_plan_change_now,
        billing_portal: caps.billing_portal,
        can_reactivate,
        amount_due: owed.as_ref().map(|o| o.amount_minor),
        currency: owed.map(|o| o.currency),
    }))
}

/// `POST /api/v1/subscription/cancel` — the customer's cancel.
///
/// **It stops the renewals and nothing else.** The customer paid for the
/// period they are in and keeps it, to the day; the licence then expires, or
/// is ended by the provider's own notification when the period closes.
/// Distinct from `POST /api/v1/licenses/{id}/revoke`, which is the vendor
/// ending access now.
///
/// The renewal grace is withdrawn here, as the scheduled-cancellation webhook
/// does for providers that send one: with no renewal coming, those days
/// protect nobody. For a provider that sends nothing (Mollie), this is the only
/// place it can happen.
#[utoipa::path(
    post,
    path = "/api/v1/subscription/cancel",
    request_body = SubscriptionRequest,
    responses(
        (status = 200, description = "Renewals stopped; access kept until the period ends", body = RenewalChangedResponse),
        (status = 404, description = "This tenant has no subscription"),
        (status = 501, description = "This provider cannot stop renewals without ending access"),
        (status = 502, description = "The provider refused"),
    ),
    tag = "checkout",
)]
pub async fn cancel_subscription_renewal(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<SubscriptionRequest>,
) -> Result<HttpResponse> {
    let (provider, billed, instance) =
        match managed_subscription(&http_req, &state, &body, "Cancellation").await {
            Ok(found) => found,
            Err(refusal) => return Ok(*refusal),
        };
    if !instance.capabilities().cancels_at_period_end {
        return Ok(refusal(
            StatusCode::NOT_IMPLEMENTED,
            Some("provider_cannot_cancel_at_period_end"),
            "This payment provider cannot stop the renewals without ending \
                      access at once",
        ));
    }
    let stopped = match instance
        .cancel_subscription_at_period_end(&billed.subscription_ref)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            error!(
                "Cancellation of {} at {:?} refused: {}",
                billed.subscription_ref, provider, e
            );
            return Ok(refusal(
                StatusCode::BAD_GATEWAY,
                Some("provider_refused"),
                e.to_string(),
            ));
        }
    };
    // Trimmed only to a date in the future. A provider that could not say
    // when the period ends answers "now", and trimming to it would cut off
    // the period the customer paid for.
    let paid_through = Some(stopped.current_period_end).filter(|d| *d > Utc::now());
    if let Some(paid_through) = paid_through {
        if let Err(e) = crate::handlers::webhooks::set_renewal_grace(
            &state,
            provider,
            &billed.provider_account,
            &billed.subscription_ref,
            paid_through,
            true,
        )
        .await
        {
            // The renewals are stopped at the provider; the grace is a few
            // days of slack, and refusing now would tell the customer their
            // cancel failed when it did not.
            error!(
                "Renewals of {} stopped, but its grace was not withdrawn: {}",
                billed.subscription_ref, e
            );
        }
    }
    let access = access_until(
        state.db(),
        provider,
        &billed.provider_account,
        &billed.subscription_ref,
    )
    .await
    .ok()
    .flatten();
    info!(
        "Subscription {} ({:?}) set to stop renewing; access until {:?}",
        billed.subscription_ref, provider, access
    );
    Ok(HttpResponse::Ok().json(RenewalChangedResponse {
        status: "canceling",
        renews: false,
        current_period_end: paid_through.or(access),
    }))
}

/// `POST /api/v1/subscription/resume` — the customer changed their mind.
///
/// Only while the period they paid for runs: after it, there is nothing to
/// resume and the answer is a new purchase. Where the provider has to
/// subscribe them afresh (Mollie), what the subscription funds is re-linked
/// to the new reference, so the next renewal finds the licence.
#[utoipa::path(
    post,
    path = "/api/v1/subscription/resume",
    request_body = SubscriptionRequest,
    responses(
        (status = 200, description = "Renewing again", body = RenewalChangedResponse),
        (status = 404, description = "This tenant has no subscription"),
        (status = 409, description = "The paid period is over; buy again"),
        (status = 501, description = "This provider cannot take a cancellation back"),
        (status = 502, description = "The provider refused"),
    ),
    tag = "checkout",
)]
pub async fn resume_subscription_renewal(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<SubscriptionRequest>,
) -> Result<HttpResponse> {
    let (provider, billed, instance) =
        match managed_subscription(&http_req, &state, &body, "Resume").await {
            Ok(found) => found,
            Err(refusal) => return Ok(*refusal),
        };
    if !instance.capabilities().resumes_cancellation {
        return Ok(refusal(
            StatusCode::NOT_IMPLEMENTED,
            Some("provider_cannot_resume"),
            "This payment provider cannot take a cancellation back",
        ));
    }
    let access = access_until(
        state.db(),
        provider,
        &billed.provider_account,
        &billed.subscription_ref,
    )
    .await
    .ok()
    .flatten();
    let Some(paid_through) = access.filter(|a| *a > Utc::now()) else {
        return Ok(refusal(
            StatusCode::CONFLICT,
            Some("period_over"),
            "The period this subscription paid for is over; buy the plan again",
        ));
    };

    let resumed = match instance
        .resume_subscription(&billed.subscription_ref, paid_through)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            error!(
                "Resume of {} at {:?} refused: {}",
                billed.subscription_ref, provider, e
            );
            return Ok(refusal(
                StatusCode::BAD_GATEWAY,
                Some("provider_refused"),
                e.to_string(),
            ));
        }
    };

    let current_ref = resumed.provider_subscription_id.clone();
    if !current_ref.is_empty() && current_ref != billed.subscription_ref {
        if let Err(e) = relink_subscription(
            state.db(),
            provider,
            &billed.provider_account,
            &billed.subscription_ref,
            &current_ref,
        )
        .await
        {
            // The provider will charge on the new subscription; a licence
            // still linked to the old one would not be extended by it. Loud,
            // and a 500 so the caller does not report success.
            error!(
                "Subscription {} resumed as {}, but re-linking failed: {}",
                billed.subscription_ref, current_ref, e
            );
            return Ok(refusal(
                StatusCode::INTERNAL_SERVER_ERROR,
                Some("relink_failed"),
                "Renewing again at the provider, but the licence could not be \
                          re-linked; contact support",
            ));
        }
    }
    // A renewal is expected again: give the slack back, as the webhook does
    // when a provider announces a cancellation taken back.
    //
    // From the day the provider says it charges next, not from the licence's
    // expiry: that expiry already carries the grace once the subscription
    // renews, and a second resume counted from it added the grace again.
    let renews_on = Some(resumed.current_period_end)
        .filter(|d| *d > Utc::now())
        .unwrap_or(paid_through);
    if let Err(e) = crate::handlers::webhooks::set_renewal_grace(
        &state,
        provider,
        &billed.provider_account,
        &current_ref,
        renews_on,
        false,
    )
    .await
    {
        error!(
            "Resumed {}, but the grace was not restored: {}",
            current_ref, e
        );
    }
    info!(
        "Subscription {} ({:?}) renewing again",
        current_ref, provider
    );
    Ok(HttpResponse::Ok().json(RenewalChangedResponse {
        status: "active",
        renews: true,
        current_period_end: Some(renews_on),
    }))
}

/// What the customer confirmed on their page, to bring back a suspended
/// subscription.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ReactivateRequest {
    /// Checked against the request's scope, never trusted.
    pub tenant: String,
    /// Defaults to `stripe`.
    #[serde(default = "default_provider")]
    pub provider: String,
    /// The amount the customer was shown and CONFIRMED, in minor units — the
    /// `amount_due` of `GET /api/v1/subscription`, or `0` when it stated none.
    ///
    /// Required, so that no caller can reactivate without having shown a
    /// figure: the engine charges this amount or nothing, and refuses with
    /// `amount_changed` when the provider's balance moved in between.
    pub amount_due: i64,
    /// ISO 4217 of `amount_due`; required when `amount_due` is above zero.
    #[serde(default)]
    pub currency: Option<String>,
}

/// What `POST /api/v1/subscription/reactivate` set in motion.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ReactivationResponse {
    /// Always `reactivating`: the provider was asked and accepted. The licence
    /// is NOT back yet — it returns when the provider confirms the payment.
    pub status: &'static str,
    /// What was charged now for the outstanding balance, in minor units;
    /// absent when nothing was owed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amount_due: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub currency: Option<String>,
}

/// `POST /api/v1/subscription/reactivate` — the customer brings back a
/// subscription the provider SUSPENDED after failed payments.
///
/// # The rule
///
/// **Nothing is charged and nothing is reactivated without the customer's
/// explicit confirmation.** This route is the only caller of
/// `reactivate_suspended_subscription` (a test reads the source to hold that
/// line): no job, sweep or retry of ours brings a suspended subscription
/// back. Provider dunning — the automatic retries the customer agreed to when
/// they subscribed — is the provider's own and is not touched; a SUSPENDED
/// subscription is past it, and only its owner restarts it.
///
/// The customer's page shows `amount_due` from `GET /api/v1/subscription`;
/// they confirm it; the confirmed figure is sent here and is the only amount
/// that can be charged — a balance that moved in between is refused.
///
/// **It writes nothing to the licence.** The licence returns when the
/// provider confirms the payment (PayPal: `PAYMENT.SALE.COMPLETED`), through
/// the webhook that confirms every renewal: the billing suspension is lifted
/// there, the licence extended, and `license.renewed` announced with
/// `reactivated: true`. The provider's announcement of the activation alone
/// restores nothing: no money has moved yet.
///
/// **Why a route of its own, not `/resume` branching on the status.** Resume
/// takes back a cancellation and charges nothing; this charges money now. A
/// client that meant one must never trigger the other, and the confirmed
/// amount this route requires has no meaning on resume.
#[utoipa::path(
    post,
    path = "/api/v1/subscription/reactivate",
    request_body = ReactivateRequest,
    responses(
        (status = 200, description = "Asked of the provider; the licence returns when the payment is confirmed", body = ReactivationResponse),
        (status = 400, description = "`amount_due` negative, or without a currency"),
        (status = 402, description = "The provider declined the payment; nothing was reactivated"),
        (status = 404, description = "This tenant has no subscription"),
        (status = 409, description = "Not suspended, or the balance is not the one confirmed"),
        (status = 501, description = "This provider cannot reactivate a suspended subscription"),
        (status = 502, description = "The provider could not be read, or refused"),
    ),
    tag = "checkout",
)]
pub async fn reactivate_subscription(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<ReactivateRequest>,
) -> Result<HttpResponse> {
    use sawabona_core::services::payments::OutstandingBalance;
    use sawabona_core::services::SubscriptionStatus as S;

    let who = SubscriptionRequest {
        tenant: body.tenant.clone(),
        provider: body.provider.clone(),
    };
    let (provider, billed, instance) =
        match managed_subscription(&http_req, &state, &who, "Reactivation").await {
            Ok(found) => found,
            Err(refusal) => return Ok(*refusal),
        };
    if !instance.capabilities().reactivates_suspended {
        return Ok(refusal(
            StatusCode::NOT_IMPLEMENTED,
            Some("provider_cannot_reactivate"),
            "This payment provider cannot reactivate a suspended subscription",
        ));
    }
    let confirmed = match (body.amount_due, body.currency.as_deref().map(str::trim)) {
        (n, _) if n < 0 => {
            return Ok(refusal(
                StatusCode::BAD_REQUEST,
                Some("invalid_request"),
                "amount_due must not be negative",
            ))
        }
        (0, _) => None,
        (n, Some(c)) if !c.is_empty() => Some(OutstandingBalance {
            amount_minor: n,
            currency: c.to_uppercase(),
        }),
        _ => {
            return Ok(refusal(
                StatusCode::BAD_REQUEST,
                Some("invalid_request"),
                "currency is required with a non-zero amount_due",
            ))
        }
    };

    let unreadable = |e: sawabona_core::error::Error| {
        error!(
            "Reactivation of {} at {:?}: the subscription could not be read: {}",
            billed.subscription_ref, provider, e
        );
        refusal(
            StatusCode::BAD_GATEWAY,
            Some("provider_unreadable"),
            "The payment provider could not be read",
        )
    };
    let live = match instance.subscription_state(&billed.subscription_ref).await {
        Ok(s) => s,
        Err(e) => return Ok(unreadable(e)),
    };
    if !matches!(live.status, S::Suspended) {
        return Ok(refusal(
            StatusCode::CONFLICT,
            Some("not_suspended"),
            "This subscription is not suspended; there is nothing to reactivate",
        ));
    }
    let owed = match instance.outstanding_balance(&billed.subscription_ref).await {
        Ok(owed) => owed,
        Err(e) => return Ok(unreadable(e)),
    };
    if owed != confirmed {
        return Ok(crate::error::refusal_with(
            StatusCode::CONFLICT,
            Some("amount_changed"),
            "The outstanding balance is not the one the customer confirmed; show the new \
             amount and ask again",
            &[
                ("amount_due", json!(owed.as_ref().map(|o| o.amount_minor))),
                ("currency", json!(owed.as_ref().map(|o| o.currency.clone()))),
            ],
        ));
    }

    // The one call in the engine that brings a suspended subscription back.
    // Nothing below writes to a licence.
    match instance
        .reactivate_suspended_subscription(&billed.subscription_ref, owed.as_ref())
        .await
    {
        Ok(done) => {
            info!(
                "Subscription {} ({:?}) reactivation asked by its owner; charged now: {:?} — \
                 the licence waits for the provider's confirmation of the payment",
                billed.subscription_ref, provider, done.charged
            );
            Ok(HttpResponse::Ok().json(ReactivationResponse {
                status: "reactivating",
                amount_due: done.charged.as_ref().map(|c| c.amount_minor),
                currency: done.charged.map(|c| c.currency),
            }))
        }
        Err(sawabona_core::error::Error::Conflict(m)) => {
            Ok(refusal(StatusCode::CONFLICT, Some("state_changed"), m))
        }
        Err(sawabona_core::error::Error::Unprocessable(m)) => Ok(refusal(
            StatusCode::PAYMENT_REQUIRED,
            Some("payment_declined"),
            m,
        )),
        Err(e) => {
            error!(
                "Reactivation of {} at {:?} refused: {}",
                billed.subscription_ref, provider, e
            );
            Ok(refusal(
                StatusCode::BAD_GATEWAY,
                Some("provider_refused"),
                e.to_string(),
            ))
        }
    }
}

/// Point every licence and right a subscription funds at its replacement.
async fn relink_subscription(
    pool: &sqlx::PgPool,
    provider: PaymentProvider,
    account: &str,
    old_ref: &str,
    new_ref: &str,
) -> std::result::Result<(), sqlx::Error> {
    let provider = format!("{:?}", provider);
    let mut tx = pool.begin().await?;
    for table in ["license_subscriptions", "usage_right_subscriptions"] {
        sqlx::query(&format!(
            "UPDATE {table} SET subscription_ref = $4 \
              WHERE provider = $1 AND provider_account = $2 AND subscription_ref = $3"
        ))
        .bind(&provider)
        .bind(account)
        .bind(old_ref)
        .bind(new_ref)
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

// ── What a product measured, and who invoices it ────────────────────────────

/// A period total a product measured, on its way to an invoice.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ReportUsageRequest {
    #[serde(default)]
    pub subscription_ref: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    /// Whose subscription. Checked against the request's scope, never trusted.
    pub tenant: String,
    /// What was measured, as the product and the provider both name it.
    pub meter: String,
    /// The **total** for the period, not an increment. Cumulative is what makes
    /// the report replayable: sending it twice changes nothing, and a lost one
    /// is repaired by the next.
    pub quantity: u64,
    /// The period the total belongs to, e.g. `"2026-09"`.
    pub period: String,
    /// How many units make one charged block, as the product sells it.
    ///
    /// Stripe applies it on the price itself; a provider that can only raise a
    /// charge is billed in blocks, and only the product knows the number. One
    /// means the unit is the block.
    #[serde(default = "default_block_size")]
    pub block_size: u64,
    /// Defaults to `stripe`.
    #[serde(default = "default_provider")]
    pub provider: String,
}

fn default_block_size() -> u64 {
    1
}

/// Settle what has been measured and not yet billed.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct SettleUsageRequest {
    #[serde(default)]
    pub subscription_ref: Option<String>,
    #[serde(default)]
    pub product: Option<String>,
    pub tenant: String,
    pub meter: String,
    pub period: String,
    /// Charge now rather than on the next invoice. True when the subscription
    /// is ending: a charge queued for a next billing period that never comes is
    /// never raised.
    #[serde(default)]
    pub immediate: bool,
    #[serde(default = "default_provider")]
    pub provider: String,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct SettleUsageResponse {
    pub settled_blocks: u64,
    pub already_settled: u64,
    pub immediate: bool,
    pub operation_pending: bool,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ReportUsageResponse {
    pub accepted: bool,
    pub meter: String,
    pub period: String,
    pub quantity: u64,
    pub delivered_total: u64,
    pub operation_pending: bool,
}
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct ResolveUsageOperationRequest {
    pub applied: bool,
    pub evidence_ref: String,
}
/// Record an operator's authoritative provider reconciliation of an uncertain operation.
#[utoipa::path(post,path="/api/v1/admin/usage-operations/{id}/resolve",
    params(("id"=Uuid,Path,description="Immutable usage-operation ID")),
    request_body=ResolveUsageOperationRequest,
    responses((status=200,description="Reconciled"),(status=403,description="Unconfined operator in the matching environment required"),
        (status=409,description="Operation is still in flight or is not the oldest outstanding operation")),
    tag="checkout")]
pub async fn resolve_usage_operation(
    req: HttpRequest,
    state: web::Data<AppState>,
    path: web::Path<Uuid>,
    body: web::Json<ResolveUsageOperationRequest>,
) -> std::result::Result<HttpResponse, crate::error::ApiError> {
    use crate::error::ApiError;
    crate::middleware::auth::require_operator(&req)?;
    if body.evidence_ref.trim().is_empty() || body.evidence_ref.len() > 512 {
        return Err(ApiError::BadRequest(
            "A provider transaction or support evidence reference is required".into(),
        ));
    }
    let id = path.into_inner();
    let row: Option<(String, serde_json::Value)> =
        sqlx::query_as("SELECT scope_key,scope FROM metered_usage_operations WHERE id=$1")
            .bind(id)
            .fetch_optional(state.db())
            .await
            .map_err(|e| ApiError::InternalError(e.to_string()))?;
    let (key, data) = row.ok_or_else(|| ApiError::NotFound("Usage operation not found".into()))?;
    let scope: crate::services::metered_usage::Scope =
        serde_json::from_value(data).map_err(|e| ApiError::InternalError(e.to_string()))?;
    crate::middleware::auth::enforce_license_environment(&req, &scope.environment)?;
    let mut tx = state
        .db()
        .begin()
        .await
        .map_err(|e| ApiError::InternalError(e.to_string()))?;
    sqlx::query("SELECT scope_key FROM metered_usage_reports WHERE scope_key=$1 FOR UPDATE")
        .bind(&key)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| ApiError::InternalError(e.to_string()))?;
    let (status,until,kind,total):(String,Option<chrono::DateTime<Utc>>,String,i64)=sqlx::query_as(
        "SELECT status,lease_until,kind,to_total FROM metered_usage_operations WHERE id=$1 FOR UPDATE")
        .bind(id).fetch_one(&mut *tx).await.map_err(|e|ApiError::InternalError(e.to_string()))?;
    if status == "applied" {
        tx.commit()
            .await
            .map_err(|e| ApiError::InternalError(e.to_string()))?;
        return Ok(HttpResponse::Ok().json(json!({"status":"applied","id":id})));
    }
    if status == "dispatching" && until.is_some_and(|until| until > Utc::now()) {
        return Err(ApiError::Conflict(
            "This operation is still in flight".into(),
        ));
    }
    let oldest:Uuid=sqlx::query_scalar("SELECT id FROM metered_usage_operations WHERE scope_key=$1 AND status<>'applied' ORDER BY sequence LIMIT 1")
        .bind(&key).fetch_one(&mut *tx).await.map_err(|e|ApiError::InternalError(e.to_string()))?;
    if oldest != id {
        return Err(ApiError::Conflict(
            "Reconcile earlier operations first".into(),
        ));
    }
    let actor = req
        .headers()
        .get("Authorization")
        .and_then(|h| h.to_str().ok())
        .map(|key| sawabona_core::crypto::sha256_hex(key.as_bytes()));
    let resolution = json!({"applied":body.applied,"evidence_ref":body.evidence_ref,"operator_key_hash":actor,"resolved_at":Utc::now()});
    sqlx::query("UPDATE metered_usage_operations SET status=$2,resolution=$3,lease_until=NULL,lease_token=NULL,attempts=0,last_error=NULL,applied_at=CASE WHEN $2='applied' THEN NOW() ELSE NULL END WHERE id=$1")
        .bind(id).bind(if body.applied{"applied"}else{"pending"}).bind(resolution).execute(&mut *tx).await.map_err(|e|ApiError::InternalError(e.to_string()))?;
    if body.applied {
        let update = if kind == "report" {
            "UPDATE metered_usage_reports SET reported_total=GREATEST(reported_total,$2) WHERE scope_key=$1"
        } else {
            "UPDATE metered_usage_reports SET settled_total=GREATEST(settled_total,$2) WHERE scope_key=$1"
        };
        sqlx::query(update)
            .bind(&key)
            .bind(total)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiError::InternalError(e.to_string()))?;
    }
    tx.commit()
        .await
        .map_err(|e| ApiError::InternalError(e.to_string()))?;
    Ok(
        HttpResponse::Ok()
            .json(json!({"status":if body.applied{"applied"}else{"pending"},"id":id})),
    )
}

/// `POST /api/v1/subscription/usage` — a measured quantity, sent to invoice.
///
/// **Why a product does not do this itself.** The engine owns the payment
/// providers: the credentials, the customer ids, the subscription. A gateway
/// that reported usage directly would need a copy of all three and would work
/// for exactly one provider — and a checkout already comes here for that
/// reason.
///
/// **And not every provider can.** Usage-based billing is a feature of two of
/// the five; on the others a subscription is a fixed amount decided when it is
/// created. A product asks `GET /api/v1/payment-capabilities` first and, where
/// `meters_usage` is false, must stop charging and degrade something the
/// customer can see rather than accept volume nothing will invoice.
///
/// **The idempotency key is derived here, not accepted from the caller.** One
/// key per tenant, meter and period is exactly what makes a replayed total
/// harmless, and a caller that could choose the key could also send two
/// different totals under one — or the same total under two.
#[utoipa::path(
    post,
    path = "/api/v1/subscription/usage",
    request_body = ReportUsageRequest,
    responses(
        (status = 202, description = "The provider accepted the total", body = ReportUsageResponse),
        (status = 400, description = "Unknown provider, or an empty field"),
        (status = 404, description = "This tenant has no subscription to meter"),
        (status = 501, description = "This provider cannot invoice a measured quantity"),
        (status = 503, description = "Provider not configured, or it refused"),
    ),
    tag = "checkout",
)]
pub async fn report_subscription_usage(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<ReportUsageRequest>,
) -> Result<HttpResponse> {
    let Some(provider) = resolve_provider(&body.provider) else {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("unknown_provider"),
            format!("Unknown payment provider: {}", body.provider),
        ));
    };
    let tenant = match authorized_tenant(&http_req, &body.tenant) {
        Ok(tenant) => tenant,
        Err(refusal) => return Ok(*refusal),
    };
    let scope = match crate::services::metered_usage::resolve(
        &http_req,
        &state,
        &tenant,
        &format!("{provider:?}"),
        body.subscription_ref.as_deref(),
        body.product.as_deref(),
    )
    .await
    {
        Ok(scope) => scope,
        Err(error) => return Ok(actix_web::error::ResponseError::error_response(&error)),
    };
    initialize_payments();
    let factory = PaymentProviderFactory::new(state.db().clone());
    let provider = match factory
        .get_provider_for_recorded_account(provider, &scope.provider_account)
        .await
    {
        Ok(provider) => provider,
        Err(error) => {
            return Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                Some("provider_not_configured"),
                error.to_string(),
            ))
        }
    };
    if provider
        .is_test_mode()
        .is_some_and(|test| test != (scope.environment == "test"))
    {
        return Ok(refusal(
            StatusCode::FORBIDDEN,
            Some("provider_environment_mismatch"),
            "A test credential for a live subscription, or the reverse",
        ));
    }
    if !provider.capabilities().meters_usage {
        return Ok(refusal(
            StatusCode::NOT_IMPLEMENTED,
            Some("usage_not_metered"),
            "This provider cannot bill usage",
        ));
    }
    let key = scope.key(&body.meter, &body.period);
    crate::services::metered_usage::reserve(
        state.db(),
        &scope,
        &body.meter,
        &body.period,
        Some(body.quantity),
        Some(body.block_size),
        false,
    )
    .await?;
    match crate::services::metered_usage::drain(state.db(), &key, provider.as_ref()).await {
        Ok(summary) => Ok(HttpResponse::Accepted().json(
            json!({"accepted":true,"meter":body.meter,"period":body.period,"quantity":body.quantity,
            "delivered_total":summary.reported_total,"operation_pending":summary.pending}),
        )),
        Err(error) => Ok(refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            Some("usage_delivery_pending"),
            error.to_string(),
        )),
    }
}

/// Bill what a subscription has used and not yet been charged for.
///
/// **Shared, because two callers need exactly this.** A period closing asks for
/// it on the next invoice; a subscription ending asks for it now — and the
/// second is the one that would otherwise be lost. Everything else about them
/// is identical, so it is written once.
///
/// Returns `(blocks settled now, blocks already settled before)`.
pub async fn settle_measured_usage(
    state: &web::Data<AppState>,
    provider: sawabona_core::services::PaymentProvider,
    tenant: &str,
    meter: &str,
    period: &str,
    immediate: bool,
) -> std::result::Result<(u64, u64), String> {
    let scopes = crate::services::metered_usage::internal_scopes(
        state.db(),
        tenant,
        &format!("{provider:?}"),
        None,
        None,
    )
    .await
    .map_err(|e| e.to_string())?;
    if scopes.len() != 1 {
        return Err("Specify an explicit subscription and product for settlement".into());
    }
    let (now, already, _) = settle_usage_scope(state, &scopes[0], meter, period, immediate)
        .await
        .map_err(|e| e.to_string())?;
    Ok((now, already))
}

/// Settle every period this tenant still owes on this provider.
///
/// **Called when a subscription is ending**, and it is the answer to the
/// question a cancellation asks: a charge queued for the next billing period is
/// never raised when there is no next one, so what has been measured and not
/// billed has to be charged before the subscription goes.
///
/// The engine does not know a product's meters, and does not need to: it
/// settles the rows it recorded, whichever meter and whichever period. A
/// provider that meters continuously does nothing here — Stripe has already
/// billed it, and its cancellation raises the invoice on the way out.
pub async fn settle_pending_usage(
    state: &web::Data<AppState>,
    provider: sawabona_core::services::PaymentProvider,
    tenant: &str,
    subscription_ref: &str,
    provider_account: &str,
    immediate: bool,
) -> std::result::Result<u64, String> {
    let scopes = crate::services::metered_usage::internal_scopes(
        state.db(),
        tenant,
        &format!("{provider:?}"),
        Some(subscription_ref),
        None,
    )
    .await
    .map_err(|e| e.to_string())?;
    let mut settled = 0;
    for scope in scopes
        .into_iter()
        .filter(|scope| scope.provider_account == provider_account)
    {
        let rows:Vec<(String,String)>=sqlx::query_as("SELECT meter,period FROM metered_usage_reports WHERE tenant_id=$1 AND provider=$2
            AND ((subscription_ref=$3 AND provider_account=$4 AND environment=$5 AND product_id=$6) OR subscription_ref='')")
            .bind(tenant).bind(&scope.provider).bind(subscription_ref).bind(provider_account).bind(&scope.environment).bind(scope.product_id)
            .fetch_all(state.db()).await.map_err(|e|e.to_string())?;
        for (meter, period) in rows {
            let (blocks, _, _) = settle_usage_scope(state, &scope, &meter, &period, immediate)
                .await
                .map_err(|e| e.to_string())?;
            settled += blocks;
        }
    }
    Ok(settled)
}

/// `POST /api/v1/subscription/usage/settle` — bill it now.
///
/// A period closing calls this without `immediate`; a subscription about to end
/// calls it with. The engine settles a scheduled cancellation itself, from the
/// provider's own event — this route is for the period boundary, which nobody
/// announces.
#[utoipa::path(
    post,
    path = "/api/v1/subscription/usage/settle",
    request_body = SettleUsageRequest,
    responses(
        (status = 200, description = "What was settled", body = SettleUsageResponse),
        (status = 400, description = "Unknown provider, or an empty field"),
        (status = 503, description = "Provider not configured, or it refused"),
    ),
    tag = "checkout",
)]
pub async fn settle_subscription_usage(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    body: web::Json<SettleUsageRequest>,
) -> Result<HttpResponse> {
    let Some(provider) = resolve_provider(&body.provider) else {
        return Ok(refusal(
            StatusCode::BAD_REQUEST,
            Some("unknown_provider"),
            format!("Unknown payment provider: {}", body.provider),
        ));
    };
    let tenant = match authorized_tenant(&http_req, &body.tenant) {
        Ok(tenant) => tenant,
        Err(refusal) => return Ok(*refusal),
    };
    let scope = match crate::services::metered_usage::resolve(
        &http_req,
        &state,
        &tenant,
        &format!("{provider:?}"),
        body.subscription_ref.as_deref(),
        body.product.as_deref(),
    )
    .await
    {
        Ok(scope) => scope,
        Err(error) => return Ok(actix_web::error::ResponseError::error_response(&error)),
    };
    match settle_usage_scope(&state, &scope, &body.meter, &body.period, body.immediate).await {
        Ok((settled, already, pending)) => {
            let mut response = if pending {
                HttpResponse::Accepted()
            } else {
                HttpResponse::Ok()
            };
            Ok(response.json(json!({"settled_blocks":settled,"already_settled":already,"immediate":body.immediate,"operation_pending":pending})))
        }
        Err(error) => Ok(refusal(
            StatusCode::SERVICE_UNAVAILABLE,
            Some("usage_settlement_pending"),
            error.to_string(),
        )),
    }
}
async fn settle_usage_scope(
    state: &web::Data<AppState>,
    scope: &crate::services::metered_usage::Scope,
    meter: &str,
    period: &str,
    immediate: bool,
) -> Result<(u64, u64, bool)> {
    let provider = sawabona_core::services::payments::PaymentProvider::ALL
        .iter()
        .find(|p| format!("{p:?}") == scope.provider)
        .copied()
        .ok_or_else(|| sawabona_core::Error::ValidationError("Unknown provider".into()))?;
    let factory = PaymentProviderFactory::new(state.db().clone());
    let provider = factory
        .get_provider_for_recorded_account(provider, &scope.provider_account)
        .await?;
    if provider
        .is_test_mode()
        .is_some_and(|test| test != (scope.environment == "test"))
    {
        return Err(sawabona_core::Error::ValidationError(
            "Provider mode differs from the subscription environment".into(),
        ));
    }
    let key = scope.key(meter, period);
    let before = crate::services::metered_usage::summary(state.db(), &key).await?;
    let created = crate::services::metered_usage::reserve(
        state.db(),
        scope,
        meter,
        period,
        None,
        None,
        immediate,
    )
    .await?;
    let after = crate::services::metered_usage::drain(state.db(), &key, provider.as_ref()).await?;
    let before_blocks = before.settled_total.div_ceil(before.block_size);
    let after_blocks = after.settled_total.div_ceil(after.block_size);
    Ok((
        if created.is_some() {
            after_blocks.saturating_sub(before_blocks)
        } else {
            0
        },
        before_blocks,
        after.pending,
    ))
}

// ── What the configured provider can do ─────────────────────────────────────

/// Why a provider could not be used, as a code and a sentence.
///
/// Three call sites answered every one of these with "Payment provider is not
/// configured on this engine". It is the message that cost most: pawaPay was
/// configured all along, with a token, and switched OFF — and the engine said
/// the opposite of that, so the next step looked like "install credentials"
/// when it was "enable the account". A refusal has to say the state.
fn why_the_provider_is_unavailable(e: &sawabona_core::error::Error) -> (&'static str, String) {
    use sawabona_core::error::Error;
    match e {
        // Configured, with a credential, and switched off. The sentence is the
        // engine's own: it already explains what is still settled.
        Error::ProviderDisabled(message) => ("provider_disabled", message.clone()),
        Error::ProviderNotConfigured(message) => ("provider_not_configured", message.clone()),
        other => ("provider_unavailable", other.to_string()),
    }
}

/// `GET /api/v1/payment-capabilities` — what a gateway may offer.
///
/// **So a catalogue never advertises what cannot be bought.** Providers are not
/// interchangeable: one takes cards only, another is the only route to a
/// mobile-money wallet, which cannot be tokenised and therefore cannot carry a
/// subscription at all. Without asking, a page offers a prepaid tier and the
/// buyer discovers the gap at a checkout that will not open.
///
/// Answered for the account that would actually collect — an ISV on their own
/// credentials gets their provider's answer, not the engine owner's.
#[utoipa::path(
    get,
    path = "/api/v1/payment-capabilities",
    responses((status = 200, description = "Capabilities", body = sawabona_core::services::ProviderCapabilities)),
    tag = "checkout",
)]
pub async fn payment_capabilities(
    http_req: HttpRequest,
    state: web::Data<AppState>,
    query: web::Query<std::collections::HashMap<String, String>>,
) -> Result<HttpResponse> {
    let provider = query
        .get("provider")
        .and_then(|p| resolve_provider(p))
        .unwrap_or(sawabona_core::services::PaymentProvider::Stripe);
    // **Whose account, from the request's scope before the query string.**
    //
    // An ISV console reaches this through a proxy that narrows the request with
    // `X-Act-As-Tenant`, and passes no `tenant` parameter — deliberately, since
    // a parameter would be a way for the caller to read somebody else's
    // configuration. This handler only read the parameter, so it answered for
    // the engine OWNER and told an ISV who had just connected their own Paddle
    // account that "Payment provider is not configured on this engine".
    let scoped = http_req
        .extensions()
        .get::<crate::middleware::tenant::RequestTenantScope>()
        .and_then(|s| s.0.clone());
    let tenant = scoped
        .as_deref()
        .or_else(|| query.get("tenant").map(|s| s.as_str()));

    initialize_payments();
    let factory = PaymentProviderFactory::new(state.db.as_ref().clone());
    match factory.get_provider_for(provider, tenant).await {
        Ok(p) => Ok(HttpResponse::Ok().json(p.capabilities())),
        Err(e) => {
            // Not configured is not "supports nothing": a gateway must be able
            // to tell "this provider cannot sell a one-off" from "no provider is
            // set up at all", because the fixes are different. And a provider
            // that is configured and switched off is a THIRD state, which this
            // used to report as the second.
            let (reason, message) = why_the_provider_is_unavailable(&e);
            error!(
                "Capabilities: provider {:?} unavailable ({}): {}",
                provider, reason, e
            );
            Ok(refusal(
                StatusCode::SERVICE_UNAVAILABLE,
                Some(reason),
                message,
            ))
        }
    }
}

// ── What a product is actually on sale as ───────────────────────────────────

/// One sellable thing, with the amount the provider will really charge.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ProductOfferOut {
    pub plan_slug: Option<String>,
    pub plan_name: String,
    pub price_id: String,
    pub billing_interval: Option<String>,
    pub one_off: bool,
    pub duration_days: Option<i32>,
    /// Smallest currency unit (cents), as the provider states it. `None` when
    /// the provider could not be asked — the offer is still listed, because a
    /// gateway that knows the price from its own plan registry can still sell
    /// it; only a prepaid period, which has no registry figure, cannot.
    pub unit_amount: Option<i64>,
    pub currency: Option<String>,
}

#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ProductOffersResponse {
    pub product: String,
    pub offers: Vec<ProductOfferOut>,
    /// True when the amounts could not be read from the provider. A catalogue
    /// can then hide its prepaid tiers rather than print a blank price.
    pub amounts_unavailable: bool,
}

/// `GET /api/v1/products/{product}/offers` — the catalogue, from its one source.
///
/// **Why a gateway asks instead of declaring.** Everything here was already
/// stated once, when the price was mapped: which plan, what cadence, whether it
/// renews, and — for a prepaid period — how many days it lasts. The amount was
/// stated once too, at the provider, and cannot be edited afterwards.
///
/// A gateway that re-declared any of it in its own environment would hold a
/// second copy, and a second copy of a price is how a page advertises a figure
/// the checkout does not charge. Prepaid makes this acute: its duration and its
/// amount exist NOWHERE in a product's plan registry, so the only alternative
/// to asking is inventing a config format for them.
#[utoipa::path(
    get,
    path = "/api/v1/products/{product}/offers",
    responses(
        (status = 200, description = "What this product is on sale as", body = ProductOffersResponse),
        (status = 404, description = "Unknown product"),
    ),
    tag = "checkout",
)]
pub async fn product_offers(
    state: web::Data<AppState>,
    path: web::Path<String>,
    query: web::Query<std::collections::HashMap<String, String>>,
) -> Result<HttpResponse> {
    let slug = path.into_inner();
    let Some(product) = ProductRepository::get_by_slug(state.db(), &slug).await? else {
        return Ok(refusal(
            StatusCode::NOT_FOUND,
            None,
            format!("Unknown product: {slug}"),
        ));
    };

    // **A named provider that cannot be resolved is refused, not replaced.**
    // Defaulting to Stripe is right when nobody asked; doing it when somebody
    // DID ask hands back another provider's prices under the name they used,
    // and the caller has no way to tell.
    let provider = match query.get("provider") {
        None => PaymentProvider::Stripe,
        Some(name) => match resolve_provider(name) {
            Some(p) => p,
            None => {
                return Ok(refusal(
                    StatusCode::BAD_REQUEST,
                    None,
                    format!("Unknown payment provider: {name}"),
                ));
            }
        },
    };
    let provider_slug = provider.to_string();
    let rows = current_offers_for_product_via(state.db(), &provider_slug, product.id).await?;
    if rows.is_empty() {
        // Said out loud. An empty catalogue looks identical to a product that
        // sells nothing, and the cause is almost always a mapping that was
        // never created — which nobody discovers until a page renders blank.
        error!(
            "Offers: product {} has no current price mapping — its catalogue is empty",
            slug
        );
    }

    // Ask the provider what each price costs — but only for the prices it
    // OWNS. A row that states its own amount needs no lookup, and asking about
    // an identifier the provider never issued returns nothing anyway.
    initialize_payments();
    let collecting = collecting_tenant(&state, product.id).await;
    let factory = PaymentProviderFactory::new(state.db.as_ref().clone());
    let price_ids: Vec<String> = rows
        .iter()
        .filter(|r| r.amount_minor.is_none())
        .map(|r| r.price_id.clone())
        .collect();
    // Nothing to ask about is not a failure. Every row of an amount-based
    // provider's catalogue states its own price, so the lookup below has an
    // empty list — and calling anyway logged "this provider cannot describe
    // its prices" on every single page view.
    let described: BTreeMap<String, (i64, String)> = if price_ids.is_empty() {
        BTreeMap::new()
    } else {
        match factory
            .get_provider_for(provider, collecting.as_deref())
            .await
        {
            Ok(p) => match p.describe_prices(&price_ids).await {
                Ok(list) => list
                    .into_iter()
                    .map(|d| (d.price_id, (d.unit_amount, d.currency)))
                    .collect(),
                Err(e) => {
                    error!("Offers: cannot read prices for {}: {}", slug, e);
                    BTreeMap::new()
                }
            },
            Err(e) => {
                error!("Offers: provider {:?} not configured: {}", provider, e);
                BTreeMap::new()
            }
        }
    };

    // Only about the prices we had to ask for. A catalogue whose amounts all
    // come from its own mappings is complete, and flagging it as unavailable
    // would hide every prepaid tier for no reason.
    let amounts_unavailable = !price_ids.is_empty() && described.is_empty();
    let offers = rows
        .into_iter()
        .map(|r| {
            // The mapping's own amount wins where it has one: that IS the
            // price for a provider with no price object, and there is nothing
            // at the provider to disagree with it.
            let described_amount = described.get(&r.price_id);
            let (unit_amount, currency) = match r.amount_minor {
                Some(a) => (Some(a), r.currency.clone()),
                None => (
                    described_amount.map(|(a, _)| *a),
                    described_amount.map(|(_, c)| c.clone()),
                ),
            };
            ProductOfferOut {
                plan_slug: r.plan_slug,
                plan_name: r.plan_name,
                billing_interval: r.billing_interval,
                one_off: r.one_off,
                duration_days: r.duration_days,
                unit_amount,
                currency,
                price_id: r.price_id,
            }
        })
        .collect();

    Ok(HttpResponse::Ok().json(ProductOffersResponse {
        product: slug,
        offers,
        amounts_unavailable,
    }))
}
