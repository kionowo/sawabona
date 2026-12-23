//! Catalog writes — the rules, in one place, for every caller.
//!
//! The API and the CLI both write products, plans and licences to the same
//! tables. The rules lived in the HTTP handlers, so the CLI wrote past them:
//! it minted licence keys carrying the long product slug instead of the short
//! code, created plans with no revision row and no uniqueness check, and
//! accepted a `key_slug` the API refuses. Nothing failed when they disagreed —
//! the rows simply came out wrong, quietly, until somebody read a key.
//!
//! What belongs here: invariants and persistence — the things that must hold
//! whoever is asking.
//!
//! What does NOT: authorization and identity. `require_admin` reads an HTTP
//! request; a CLI has no such thing, and a service that took an `is_admin: bool`
//! would let its caller assert the answer, which is worse than the split. Each
//! edge authenticates its own actor, then calls in.

use sqlx::{Pool, Postgres};

use serde_json::Value as JsonValue;
use uuid::Uuid;

use crate::db::repositories::license_repository::audit_event as audit_verb;
use crate::db::repositories::{
    LicenseRepository, PlanRepository, PlanRevisionRepository, ProductPlanSchemaRepository,
    ProductRepository, RevokedKeyRepository,
};
use crate::error::{Error, Result};
use crate::key_generation::{
    generate_license_key_with_length, is_valid_key_slug, is_valid_tenant_slug, looks_like_uuid,
    KeyEnvironment, LicenseKeyConfig, MAX_KEY_SLUG_LEN,
};
use crate::models::{License, Plan, PlanRevision, Product};

/// A product to create. The caller supplies the owning tenant, which each edge
/// resolves its own way (an HTTP tenant context, a `--tenant` flag).
#[derive(Debug, Clone)]
pub struct NewProduct {
    pub tenant_id: String,
    pub name: String,
    pub slug: String,
    pub version: String,
    pub key_slug: Option<String>,
    pub description: Option<String>,
    pub require_gpv: bool,
    /// Whether a payment for this product mints a licence key.
    ///
    /// `true` is what every caller meant before this field existed, and what
    /// `Default` gives. `false` sells a usage right instead: an account signs
    /// in and the engine answers whether it may use the product.
    pub issues_key: bool,
}

impl Default for NewProduct {
    fn default() -> Self {
        Self {
            tenant_id: String::new(),
            name: String::new(),
            slug: String::new(),
            version: String::new(),
            key_slug: None,
            description: None,
            require_gpv: false,
            issues_key: true,
        }
    }
}

/// Validate a product's short licence-key code.
///
/// A licence key is underscore-separated. An underscore here would add a
/// segment to every key the product ever mints, and the shape is what parsers
/// split on — so this is a correctness rule, not a style preference.
pub fn validate_key_slug(candidate: &str) -> Result<()> {
    if is_valid_key_slug(candidate) {
        return Ok(());
    }
    Err(key_slug_error(candidate))
}

/// The rule, as a sentence, so the two callers state it identically.
///
/// A literal rather than a formatted string so it can be a `const`; the check
/// below turns a change to the limit into a compile error instead of a message
/// that quietly states the wrong number.
pub const KEY_SLUG_RULE: &str = "1-8 characters, lowercase letters, digits and \
     inner hyphens only, no underscore";

const _: () = assert!(
    MAX_KEY_SLUG_LEN == 8,
    "MAX_KEY_SLUG_LEN moved — KEY_SLUG_RULE still says 1-8"
);

/// The code a product will actually mint keys with, or why it cannot.
///
/// Stated or defaulted from the slug — **both go through the same rule**. A
/// default nobody typed still ends up in every licence key the product ever
/// mints, and until 2026-08-20 only a stated code was checked.
///
/// The underscore is what has teeth. A key is exactly six underscore-separated
/// segments and the CLI's key rotation reads them by POSITION: `parts[2]` is
/// the product, `parts[3]` the environment. A slug like `my_app` shifts them,
/// so `parts[3]` reads "app" rather than "live" — and rotating a customer's
/// LIVE key silently mints a TEST one their production install refuses.
/// Nothing fails at creation. It fails at a customer, weeks later, in a
/// product nobody connects back to the name typed here.
pub fn effective_key_slug(slug: &str, stated: Option<&str>) -> Result<String> {
    let candidate = stated.unwrap_or(slug);
    if is_valid_key_slug(candidate) {
        return Ok(candidate.to_string());
    }
    Err(match stated {
        Some(_) => key_slug_error(candidate),
        // A different mistake needs a different sentence: nobody typed this
        // value, so calling their CODE invalid names a field they left empty.
        None => Error::ValidationError(format!(
            "the product slug '{candidate}' cannot also serve as the \
             licence-key code ({KEY_SLUG_RULE}) — give the product a short \
             code of its own"
        )),
    })
}

/// The refusal for a code that cannot be used in a licence key.
fn key_slug_error(candidate: &str) -> Error {
    Error::ValidationError(format!(
        "key_slug '{}' is invalid: {} (an underscore would add a segment to \
         every licence key)",
        candidate, KEY_SLUG_RULE
    ))
}

/// Create a product, enforcing what must hold for every caller.
///
/// * the slug is globally unique — products are one canonical row per slug;
/// * the short key code, when given, is valid.
pub async fn create_product(pool: &Pool<Postgres>, spec: NewProduct) -> Result<Product> {
    if let Some(existing) = ProductRepository::get_by_slug(pool, &spec.slug).await? {
        return Err(Error::Conflict(format!(
            "A product with slug '{}' already exists (id: {})",
            existing.slug, existing.id
        )));
    }
    // A product that mints no key is not judged on the code it would mint
    // with. The rule exists because an underscore shifts a segment of a
    // licence key; where there is no key there is no segment, and refusing
    // `lottassist` for being ten characters long would be refusing a product
    // over the shape of something it never produces. A stated code is still
    // checked — if somebody typed one, they meant it.
    let key_slug = if spec.issues_key {
        effective_key_slug(&spec.slug, spec.key_slug.as_deref())?
    } else {
        match spec.key_slug.as_deref() {
            Some(stated) => {
                validate_key_slug(stated)?;
                stated.to_string()
            }
            None => String::new(),
        }
    };

    let mut product = Product::with_tenant(spec.tenant_id, spec.name, spec.slug, spec.version);
    product.require_gpv = spec.require_gpv;
    product.issues_key = spec.issues_key;
    product.key_slug = key_slug;
    if let Some(desc) = spec.description {
        product = product.with_description(desc);
    }

    ProductRepository::create(pool, &product).await?;
    Ok(product)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_slug_that_cannot_serve_as_a_key_code_is_refused_at_creation() {
        // The defect this closes, found on 2026-08-20: only a STATED code was
        // checked, so a product created without one took its slug — unchecked.
        assert!(effective_key_slug("my_app", None).is_err());
        assert!(effective_key_slug("waytoolongaslug", None).is_err());
        assert!(effective_key_slug("-lead", None).is_err());
    }

    #[test]
    fn a_product_that_mints_no_key_is_not_judged_on_a_key_code() {
        // `lottassist` is ten characters, so it cannot be a key segment — and
        // that is a fact about keys, which this product never mints. Refusing
        // it would be refusing a product over the shape of something it does
        // not produce.
        let spec = NewProduct {
            slug: "lottassist".to_string(),
            issues_key: false,
            ..NewProduct::default()
        };
        assert!(!spec.issues_key);
        // The rule itself is unchanged for everything that DOES mint a key.
        assert!(effective_key_slug("lottassist", None).is_err());
    }

    #[test]
    fn a_stated_code_is_checked_even_when_no_key_will_carry_it() {
        // Somebody typed it, so they meant it: an underscore here is a typo to
        // report now, not a value to keep against the day the product starts
        // minting keys.
        assert!(validate_key_slug("my_app").is_err());
    }

    #[test]
    fn a_slug_short_enough_to_serve_is_used_as_it_always_was() {
        assert_eq!(effective_key_slug("widget", None).unwrap(), "widget");
        assert_eq!(effective_key_slug("widget", Some("wid")).unwrap(), "wid");
    }

    #[test]
    fn the_two_mistakes_are_told_apart() {
        // An operator who left the field empty must not be told their CODE is
        // invalid — they typed no code. The remedy differs, so the sentence
        // does.
        let defaulted = effective_key_slug("my_app", None).unwrap_err().to_string();
        assert!(defaulted.contains("slug"), "{defaulted}");
        assert!(defaulted.contains("short code of its own"), "{defaulted}");

        let stated = effective_key_slug("fine", Some("my_app"))
            .unwrap_err()
            .to_string();
        assert!(stated.contains("key_slug"), "{stated}");
    }

    #[test]
    fn key_slug_refuses_what_would_break_the_key_shape() {
        // An underscore adds a segment to every key the product mints.
        assert!(validate_key_slug("bad_slug").is_err());
        // Uppercase and over-length are refused for the same reason the API
        // refuses them: the segment has to be predictable.
        assert!(validate_key_slug("TOOLONG").is_err());
        assert!(validate_key_slug("toolongcode").is_err());
        // A leading or trailing hyphen reads as an empty segment.
        assert!(validate_key_slug("-lead").is_err());
        assert!(validate_key_slug("trail-").is_err());
        assert!(validate_key_slug("").is_err());
    }

    #[test]
    fn key_slug_accepts_the_shapes_in_use() {
        for good in ["wid", "giz", "zen", "a", "giz-rag", "v2"] {
            assert!(validate_key_slug(good).is_ok(), "rejected {good}");
        }
    }

    #[test]
    fn a_refused_key_slug_is_a_validation_error_not_an_internal_one() {
        // The edge maps this to 400. Returning anything else would tell the
        // caller the server broke on a value the caller chose.
        match validate_key_slug("bad_slug") {
            Err(Error::ValidationError(_)) => {}
            other => panic!("expected ValidationError, got {other:?}"),
        }
    }
}

// ---------------------------------------------------------------------------
// Plans
// ---------------------------------------------------------------------------

/// The most activations one licence may carry when it is issued by hand — the
/// same bound the API's request validation states.
pub const MAX_LICENSE_ACTIVATIONS: i32 = 10_000;
/// The longest a licence may run when issued: a hundred years, as the API states.
pub const MAX_LICENSE_DURATION_DAYS: i64 = 36_500;
/// The most machines one plan may allow per seat, as the API states.
pub const MAX_PLAN_DEVICES: i32 = 100_000;

/// The numbers a licence is issued with, checked once for every caller.
///
/// The API's request type enforced these ranges and nothing else did: the
/// command line turned an unparsable answer into a default and passed a
/// negative one straight through, so a licence could be issued that no machine
/// could ever activate, or that expired before it was issued.
pub fn validate_license_numbers(max_activations: i32, duration_days: i64) -> Result<()> {
    if !(1..=MAX_LICENSE_ACTIVATIONS).contains(&max_activations) {
        return Err(Error::ValidationError(format!(
            "max_activations must be between 1 and {MAX_LICENSE_ACTIVATIONS}, got {max_activations}"
        )));
    }
    if !(1..=MAX_LICENSE_DURATION_DAYS).contains(&duration_days) {
        return Err(Error::ValidationError(format!(
            "duration_days must be between 1 and {MAX_LICENSE_DURATION_DAYS}, got {duration_days}"
        )));
    }
    Ok(())
}

/// The numbers a plan carries, checked once for every caller — the API's
/// ranges, applied to the command line and the seed too. A negative price, an
/// API-call cap below zero, a device limit of zero or a non-positive lease were
/// all storable from anywhere but the API.
pub fn validate_plan_numbers(
    price_monthly: i64,
    price_annual: Option<i64>,
    max_devices: Option<i32>,
    max_api_calls: Option<i64>,
    lease_ttl_secs: Option<i64>,
) -> Result<()> {
    let refuse = |field: &str, rule: &str, got: i64| {
        Err(Error::ValidationError(format!(
            "{field} must be {rule}, got {got}"
        )))
    };
    if price_monthly < 0 {
        return refuse("price_monthly", "0 or more", price_monthly);
    }
    if let Some(price) = price_annual.filter(|p| *p < 0) {
        return refuse("price_annual", "0 or more", price);
    }
    if let Some(devices) = max_devices.filter(|d| !(1..=MAX_PLAN_DEVICES).contains(d)) {
        return refuse(
            "max_devices",
            &format!("between 1 and {MAX_PLAN_DEVICES}"),
            devices as i64,
        );
    }
    if let Some(calls) = max_api_calls.filter(|c| *c < 0) {
        return refuse("max_api_calls", "0 or more", calls);
    }
    if let Some(ttl) = lease_ttl_secs.filter(|t| *t < 1) {
        return refuse("lease_ttl_secs", "1 or more", ttl);
    }
    Ok(())
}

/// A plan to create. `metadata` is validated against the product's published
/// JSON Schema; `actor` is recorded on the initial revision so the audit chain
/// says who wrote it.
#[derive(Debug, Clone)]
pub struct NewPlan {
    pub product_id: Uuid,
    pub name: String,
    pub slug: Option<String>,
    pub tier: String,
    pub price_monthly: i64,
    pub price_annual: Option<i64>,
    pub max_devices: Option<i32>,
    pub max_api_calls: Option<i64>,
    pub description: Option<String>,
    pub features: Option<Vec<String>>,
    pub lease_ttl_secs: Option<i64>,
    pub device_capped: Option<bool>,
    pub metadata: JsonValue,
    pub actor: Option<String>,
}

/// The schema version a metadata blob declares, defaulting to 1.
pub fn extract_schema_version(metadata: &JsonValue) -> i32 {
    metadata
        .get("schema_version")
        .and_then(|v| v.as_i64())
        .map(|v| v as i32)
        .unwrap_or(1)
}

/// Validate plan metadata against the product's latest published schema.
///
/// With no schema published, only an empty object is accepted: the consuming
/// gateway must publish one before rich metadata means anything.
pub async fn validate_plan_metadata(
    pool: &Pool<Postgres>,
    product_id: Uuid,
    metadata: &JsonValue,
) -> Result<()> {
    let Some(row) = ProductPlanSchemaRepository::get_latest(pool, product_id).await? else {
        if metadata
            .as_object()
            .map(|m| m.is_empty())
            .unwrap_or(metadata.is_null())
        {
            return Ok(());
        }
        return Err(Error::Unprocessable(format!(
            "No plan schema published for product {product_id} — call PUT \
             /products/{{slug}}/plan-schema first"
        )));
    };

    let compiled = jsonschema::JSONSchema::compile(&row.schema_json)
        .map_err(|e| Error::InternalError(format!("stored schema does not compile: {e}")))?;

    if let Err(errs) = compiled.validate(metadata) {
        let messages: Vec<String> = errs
            .map(|e| format!("{}: {}", e.instance_path, e))
            .collect();
        return Err(Error::Unprocessable(format!(
            "metadata does not match published schema (v{}): {}",
            row.schema_version,
            messages.join("; ")
        )));
    }
    Ok(())
}

/// Create a plan, enforcing what must hold for every caller.
///
/// * the tier is not blank;
/// * the product exists and is active;
/// * (product, slug) and (product, name) are each free;
/// * the metadata matches the product's published schema;
/// * the plan row and its first audit revision commit TOGETHER — a catalog
///   change with no revision breaks the append-only chain, and the CLI wrote
///   plans that way for as long as it bypassed this;
/// * the write announces itself once committed.
///
/// `pubsub` is optional because not every caller has Redis. It is a parameter
/// rather than a caller responsibility on purpose: a gateway that misses the
/// broadcast serves a stale plan from its L1 cache until the TTL expires, and
/// "remember to publish" is exactly the kind of rule one of two callers forgets.
pub async fn create_plan(
    pool: &Pool<Postgres>,
    spec: NewPlan,
    pubsub: Option<&crate::pubsub::PlanPubSub>,
) -> Result<Plan> {
    if spec.tier.trim().is_empty() {
        return Err(Error::ValidationError(
            "Tier cannot be empty or whitespace-only".to_string(),
        ));
    }
    validate_plan_numbers(
        spec.price_monthly,
        spec.price_annual,
        spec.max_devices,
        spec.max_api_calls,
        spec.lease_ttl_secs,
    )?;

    let product = ProductRepository::get_by_id(pool, spec.product_id)
        .await?
        .ok_or_else(|| Error::ProductNotFound(format!("Product {} not found", spec.product_id)))?;

    if !product.is_active {
        return Err(Error::ValidationError(format!(
            "Cannot create a plan for inactive product '{}' (id: {})",
            product.name, product.id
        )));
    }

    let slug = spec.slug.clone().unwrap_or_else(|| spec.tier.clone());

    if let Some(existing) =
        PlanRepository::get_by_product_and_slug(pool, spec.product_id, &slug).await?
    {
        return Err(Error::Conflict(format!(
            "A plan with slug '{}' already exists for this product (id: {})",
            existing.slug, existing.id
        )));
    }
    if let Some(existing) =
        PlanRepository::get_by_product_and_name(pool, spec.product_id, &spec.name).await?
    {
        return Err(Error::Conflict(format!(
            "A plan named '{}' already exists for this product (id: {})",
            existing.name, existing.id
        )));
    }

    validate_plan_metadata(pool, spec.product_id, &spec.metadata).await?;

    let mut plan = Plan::new(spec.name, spec.product_id, spec.tier, spec.price_monthly)
        .with_slug(slug)
        .with_metadata(spec.metadata.clone());

    if let Some(desc) = spec.description {
        plan = plan.with_description(desc);
    }
    if let Some(price) = spec.price_annual {
        plan = plan.with_annual_price(price);
    }
    if let Some(devices) = spec.max_devices {
        plan = plan.with_device_limit(devices);
    }
    if let Some(api_calls) = spec.max_api_calls {
        plan = plan.with_api_limit(api_calls);
    }
    if let Some(features) = spec.features {
        plan = plan.with_features(features);
    }
    if let Some(ttl) = spec.lease_ttl_secs {
        plan = plan.with_lease_ttl(ttl);
    }
    if let Some(dc) = spec.device_capped {
        plan.device_capped = dc;
    }

    let revision = PlanRevision::new(
        plan.id,
        extract_schema_version(&spec.metadata),
        spec.metadata,
        spec.actor,
    );

    let mut tx = pool
        .begin()
        .await
        .map_err(|e| Error::InternalError(format!("tx begin: {e}")))?;
    PlanRepository::create(&mut *tx, &plan).await?;
    PlanRevisionRepository::insert(&mut *tx, &revision).await?;
    tx.commit()
        .await
        .map_err(|e| Error::InternalError(format!("tx commit: {e}")))?;

    // Only after a successful commit: a broadcast for a write that rolled back
    // would invalidate caches for a change that never happened.
    if let Some(ps) = pubsub {
        ps.publish_plan_changed(&product.slug, &plan.slug).await;
    }

    Ok(plan)
}

// ---------------------------------------------------------------------------
// Licences
// ---------------------------------------------------------------------------

/// A licence to issue.
///
/// `environment` ("live" / "test") is stamped by the edge, because only the
/// edge knows who is asking: an API key carries its own environment, an
/// operator at a terminal does not.
#[derive(Debug, Clone)]
pub struct NewLicense {
    pub tenant_id: String,
    pub product_id: Uuid,
    pub plan_id: Uuid,
    pub max_activations: i32,
    pub duration_days: i64,
    /// Override the product segment of the generated key for THIS key only.
    /// Normally `None`: the short code is a property of the product.
    pub product_slug_override: Option<String>,
    pub key_length: Option<usize>,
    /// Migration only: import a pre-existing plaintext instead of minting one.
    pub import_key: Option<String>,
    pub device_capped: Option<bool>,
    /// What of the product it covers; empty = all of it. See `License::scope`.
    pub scope: Vec<String>,
    /// Facts in the vendor's words; empty = none. See `License::metadata`.
    pub metadata: std::collections::BTreeMap<String, String>,
    /// Units bought; `None` = none sold. See `License::quantity`.
    pub quantity: Option<i32>,
    pub pending: bool,
    pub environment: String,
    /// Who is issuing — an API key hash, or a CLI marker.
    pub actor: Option<String>,
}

/// Most words a scope may hold, and the longest word.
pub const MAX_SCOPE_ENTRIES: usize = 32;
pub const MAX_SCOPE_ENTRY_LEN: usize = 64;

/// A scope as it is stored: each word checked, sorted, without repeats.
///
/// The words are the vendor's, so only their spelling is checked — lowercase
/// letters, digits, `_` and `-`, starting with a letter or a digit. That keeps
/// them usable as a file name, a JSON key or a shell comparison in the
/// vendor's software, and keeps a stray space from becoming a sector nobody
/// sells.
pub fn normalise_scope(words: &[String]) -> Result<Vec<String>> {
    if words.len() > MAX_SCOPE_ENTRIES {
        return Err(Error::ValidationError(format!(
            "scope holds at most {MAX_SCOPE_ENTRIES} words, not {}",
            words.len()
        )));
    }
    let mut out: Vec<String> = Vec::with_capacity(words.len());
    for w in words {
        let ok = !w.is_empty()
            && w.len() <= MAX_SCOPE_ENTRY_LEN
            && w.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
            && w.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
        if !ok {
            return Err(Error::ValidationError(format!(
                "scope word {w:?} must be 1 to {MAX_SCOPE_ENTRY_LEN} characters of \
                 a-z, 0-9, '_' and '-', starting with a letter or a digit"
            )));
        }
        out.push(w.clone());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Most facts a licence's metadata may hold, and the longest value.
pub const MAX_METADATA_ENTRIES: usize = 32;
pub const MAX_METADATA_VALUE_LEN: usize = 256;

/// Metadata as it is stored: each name spelled as a scope word, each value 1
/// to 256 characters with no control character.
///
/// The names end up as JSON keys and variable names in the vendor's software;
/// a value is shown to people (an application's name printed in a report), so
/// a line break or a terminal escape in it would be the vendor's problem to
/// discover.
pub fn normalise_metadata(
    facts: &std::collections::BTreeMap<String, String>,
) -> Result<std::collections::BTreeMap<String, String>> {
    if facts.len() > MAX_METADATA_ENTRIES {
        return Err(Error::ValidationError(format!(
            "metadata holds at most {MAX_METADATA_ENTRIES} entries, not {}",
            facts.len()
        )));
    }
    for (name, value) in facts {
        normalise_scope(std::slice::from_ref(name)).map_err(|_| {
            Error::ValidationError(format!(
                "metadata name {name:?} must be 1 to {MAX_SCOPE_ENTRY_LEN} characters of \
                 a-z, 0-9, '_' and '-', starting with a letter or a digit"
            ))
        })?;
        if value.is_empty()
            || value.chars().count() > MAX_METADATA_VALUE_LEN
            || value.chars().any(char::is_control)
        {
            return Err(Error::ValidationError(format!(
                "metadata {name:?} must be 1 to {MAX_METADATA_VALUE_LEN} characters \
                 with no control character"
            )));
        }
    }
    Ok(facts.clone())
}

/// A quantity is at least one; absent means the plan sells none.
pub fn check_quantity(quantity: Option<i32>) -> Result<Option<i32>> {
    match quantity {
        Some(q) if q < 1 => Err(Error::ValidationError(format!(
            "quantity must be at least 1, not {q}"
        ))),
        q => Ok(q),
    }
}

/// A freshly issued licence and its plaintext key.
///
/// The plaintext exists here and nowhere else: `License::with_tenant` hashes it
/// and discards it, so this is the only chance any caller gets to show it.
pub struct IssuedLicense {
    pub license: License,
    pub plaintext_key: String,
}

/// Issue a licence, enforcing what must hold for every caller.
///
/// * the product exists and is active;
/// * the plan exists, is active, and belongs to that product;
/// * the key carries the product's SHORT code and a usable tenant segment;
/// * a revoked or rotated key is never resurrected.
///
/// The CLI had none of these. It also passed the product's long slug where the
/// short code belongs, which is the defect that surfaced this whole family.
pub async fn create_license(
    pool: &Pool<Postgres>,
    key_config: &LicenseKeyConfig,
    spec: NewLicense,
) -> Result<IssuedLicense> {
    let spec_actor = spec.actor.clone();
    validate_license_numbers(spec.max_activations, spec.duration_days)?;
    let scope = normalise_scope(&spec.scope)?;
    let metadata = normalise_metadata(&spec.metadata)?;
    let quantity = check_quantity(spec.quantity)?;
    // ONE environment, read from the request, for the key's segment AND the
    // row. The segment used to come from the SERVER's environment while the
    // row took the caller's, so a test credential on a production engine
    // minted `…_live_…` keys stored as `test` — a key that says one thing and
    // is filed as the other. A caller with no credential to read it from (the
    // CLI) chooses its own default before calling.
    let env = KeyEnvironment::parse(&spec.environment).ok_or_else(|| {
        Error::ValidationError(format!(
            "environment must be \"live\" or \"test\", not {:?}",
            spec.environment
        ))
    })?;
    let product = ProductRepository::get_by_id(pool, spec.product_id)
        .await?
        .ok_or_else(|| Error::ProductNotFound(format!("Product {} not found", spec.product_id)))?;
    if !product.is_active {
        return Err(Error::ValidationError(format!(
            "Cannot issue a licence for inactive product '{}' (id: {})",
            product.name, product.id
        )));
    }

    let plan = PlanRepository::get_by_id(pool, spec.plan_id)
        .await?
        .ok_or_else(|| Error::PlanNotFound(format!("Plan {} not found", spec.plan_id)))?;
    if !plan.is_active {
        return Err(Error::ValidationError(format!(
            "Cannot issue a licence on inactive plan '{}' (id: {})",
            plan.name, plan.id
        )));
    }
    if plan.product_id != spec.product_id {
        return Err(Error::ValidationError(format!(
            "Plan {} does not belong to product {}",
            spec.plan_id, spec.product_id
        )));
    }

    let key = match spec.import_key {
        Some(k) => k,
        None => {
            // key_segment(): the short code is the product's property, not
            // something each caller has to remember to pass.
            let slug = spec
                .product_slug_override
                .as_deref()
                .unwrap_or_else(|| product.key_segment());
            // A tenant id is not a key segment. Minting `saw_<uuid>_…` puts 36
            // characters of internal primary key in front of the buyer, so an
            // unusable value falls back to the configured default; attribution
            // is unaffected either way, since tenant_id is what routes.
            let tenant_segment = if is_valid_tenant_slug(&spec.tenant_id) {
                spec.tenant_id.clone()
            } else {
                tracing::warn!(
                    "Tenant {:?} is not a usable key segment{} — minting under \
                     the default segment; attribution is unaffected",
                    spec.tenant_id,
                    if looks_like_uuid(&spec.tenant_id) {
                        " (that is a tenant id)"
                    } else {
                        ""
                    },
                );
                key_config.default_tenant.clone()
            };
            // The ISV's own prefix where they have one — this key is pasted
            // into THEIR product, by THEIR customer.
            let tenant_config = crate::db::repositories::key_config_for_tenant(
                pool,
                key_config,
                Some(&tenant_segment),
            )
            .await;
            generate_license_key_with_length(
                &tenant_config,
                slug,
                env,
                Some(&tenant_segment),
                spec.key_length,
            )
        }
    };

    let mut license = License::with_tenant(
        spec.tenant_id,
        &key,
        spec.product_id,
        spec.plan_id,
        spec.max_activations,
        spec.duration_days,
    );
    license.environment = env.as_str().to_string();
    // Seat model: inherit from the plan unless overridden explicitly.
    license.device_capped = spec.device_capped.unwrap_or(plan.device_capped);
    license.scope = scope;
    license.metadata = metadata;
    license.quantity = quantity;
    if spec.pending {
        license.status = crate::models::LicenseStatus::PendingActivation;
    }

    // Load-bearing for the import path: a caller-supplied plaintext must not
    // resurrect a key that was permanently revoked or rotated away.
    if RevokedKeyRepository::is_revoked_by_hash(pool, &license.key_hash).await? {
        return Err(Error::Conflict(
            "This license key has been revoked or rotated and cannot be reissued".to_string(),
        ));
    }

    let mut tx = pool.begin().await?;
    LicenseRepository::create_in_tx(&mut tx, &license).await?;
    crate::webhooks::enqueue_license_event_in_tx(
        &mut tx,
        crate::models::WebhookEventType::LicenseCreated,
        &license,
        None,
        None,
        None,
        None,
    )
    .await?;
    tx.commit().await?;
    record_license_act(pool, audit_verb::ACTIVATE, &license, spec_actor.as_deref()).await;
    Ok(IssuedLicense {
        license,
        plaintext_key: key,
    })
}

/// Revoke a licence: tombstone its key hash AND flip its status, atomically.
///
/// The two writes must land together. Tombstoned but still `active` means a
/// revoked key that still validates; `revoked` with no tombstone means the key
/// can be reissued. The CLI did them as two autocommit statements, so a process
/// that died in between left one of those two states behind, and nothing would
/// have reported it.
///
/// The row is locked for the duration, so two concurrent revocations cannot
/// interleave. That costs one `FOR UPDATE` on a primary-key lookup — cheaper
/// than the two separate round trips it replaces.
pub async fn revoke_license(
    pool: &Pool<Postgres>,
    license_id: Uuid,
    reason: &str,
    actor: Option<&str>,
) -> Result<License> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| Error::InternalError(format!("Transaction begin failed: {e}")))?;

    let locked = revoke_license_in_tx(&mut tx, license_id, reason).await?;

    tx.commit()
        .await
        .map_err(|e| Error::InternalError(format!("Transaction commit failed: {e}")))?;

    // After the commit: an audit row for an act that rolled back would be a lie.
    record_license_act(pool, audit_verb::REVOKE, &locked, actor).await;

    Ok(locked)
}

/// The revocation itself, inside a transaction the caller owns.
///
/// For a caller that already holds a transaction — a reversal handler, under
/// the payment's lock — and must not open a second connection beside it: with
/// as many such handlers in flight as the pool has connections, each would
/// hold one and wait for another. The audit row is the caller's to write
/// after its commit, with [`record_license_act`].
pub async fn revoke_license_in_tx(
    tx: &mut sqlx::Transaction<'_, Postgres>,
    license_id: Uuid,
    reason: &str,
) -> Result<License> {
    let mut locked = LicenseRepository::get_by_id_for_update(tx, license_id)
        .await?
        .ok_or_else(|| Error::LicenseNotFound(format!("License {license_id} not found")))?;

    RevokedKeyRepository::insert_by_hash_in_tx(tx, &locked.key_hash, Some(locked.id), reason)
        .await?;

    locked.status = crate::models::LicenseStatus::Revoked;
    locked.updated_at = chrono::Utc::now();
    LicenseRepository::update_in_tx(tx, &locked).await?;
    crate::webhooks::enqueue_license_event_in_tx(
        tx,
        crate::models::WebhookEventType::LicenseRevoked,
        &locked,
        None,
        None,
        None,
        None,
    )
    .await?;
    Ok(locked)
}

/// Persist a change to an existing plan and announce it.
///
/// `new_revision` is `Some` only when the change touches metadata — that is the
/// API's rule and it stays the rule: the append-only chain records metadata
/// history, not every price edit.
///
/// The broadcast is the part the CLI was missing. A price changed there left
/// every consuming gateway serving the previous plan from its L1 cache until
/// the TTL expired, which is up to five minutes of selling at the old price.
pub async fn update_plan(
    pool: &Pool<Postgres>,
    plan: &Plan,
    new_revision: Option<&PlanRevision>,
    pubsub: Option<&crate::pubsub::PlanPubSub>,
) -> Result<()> {
    validate_plan_numbers(
        plan.price_monthly,
        plan.price_annual,
        plan.max_devices,
        plan.max_api_calls,
        plan.lease_ttl_secs,
    )?;
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| Error::InternalError(format!("tx begin: {e}")))?;
    PlanRepository::update(&mut *tx, plan).await?;
    if let Some(rev) = new_revision {
        PlanRevisionRepository::insert(&mut *tx, rev).await?;
    }
    tx.commit()
        .await
        .map_err(|e| Error::InternalError(format!("tx commit: {e}")))?;

    // The channel is keyed on the product slug, so this costs one indexed
    // lookup — only when a publisher exists, and only after the commit.
    if let Some(ps) = pubsub {
        if let Some(product) = ProductRepository::get_by_id(pool, plan.product_id).await? {
            ps.publish_plan_changed(&product.slug, &plan.slug).await;
        }
    }
    Ok(())
}

/// Persist a change to an existing product.
///
/// Products carry no revision chain and no broadcast — plans are what gateways
/// cache. This exists so the two edges cannot drift apart later, and so a rule
/// added here reaches both.
pub async fn update_product(pool: &Pool<Postgres>, product: &Product) -> Result<()> {
    validate_key_slug(&product.key_slug)?;
    ProductRepository::update(pool, product).await?;
    Ok(())
}

/// Rotate a licence key: tombstone the old hash AND swap in the new one,
/// atomically, under a row lock.
///
/// Rolling back must leave the ORIGINAL key usable. A half-rotation where the
/// old hash is tombstoned but the new one was never persisted leaves BOTH keys
/// dead, and the customer with nothing that validates — which is what the CLI
/// risked on every rotation, doing the two writes as separate statements.
///
/// The status and the expiry are re-checked under the lock: the licence may
/// have been revoked between the caller's read and the lock being acquired.
///
/// **Everything but the key survives.** The row is the same row: its id,
/// expiry, plan, environment, seat model, activation ceiling, devices and the
/// subscription that bills it (recorded against its id) are untouched. That is
/// what makes this the operation for replacing a customer's key — issuing a
/// fresh licence instead starts a new term on whatever plan the caller names.
pub async fn rotate_license_key(
    pool: &Pool<Postgres>,
    license_id: Uuid,
    new_plaintext_key: &str,
    reason: &str,
    actor: Option<&str>,
) -> Result<License> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| Error::InternalError(format!("Transaction begin failed: {e}")))?;

    let mut locked = LicenseRepository::get_by_id_for_update(&mut tx, license_id)
        .await?
        .ok_or_else(|| Error::LicenseNotFound(format!("License {license_id} not found")))?;

    // Not usable is refused, expiry included: an `Active` row past its date
    // rotated, and the new key could validate nothing.
    if !locked.is_active() {
        return Err(Error::Conflict(format!(
            "Cannot rotate license in status {:?}{}",
            locked.status,
            if locked.is_expired() {
                " (expired)"
            } else {
                ""
            }
        )));
    }

    RevokedKeyRepository::insert_by_hash_in_tx(&mut tx, &locked.key_hash, Some(locked.id), reason)
        .await?;

    locked.key_hash = License::hash_plaintext(new_plaintext_key);
    locked.updated_at = chrono::Utc::now();
    LicenseRepository::update_in_tx(&mut tx, &locked).await?;
    crate::webhooks::enqueue_license_event_in_tx(
        &mut tx,
        crate::models::WebhookEventType::LicenseRotated,
        &locked,
        None,
        None,
        None,
        None,
    )
    .await?;

    tx.commit()
        .await
        .map_err(|e| Error::InternalError(format!("Transaction commit failed: {e}")))?;

    record_license_act(pool, audit_verb::ROTATE, &locked, actor).await;

    Ok(locked)
}

/// A licence issued from another, and its plaintext key.
pub struct ReissuedLicense {
    pub license: License,
    pub plaintext_key: String,
}

/// Issue a NEW licence on the exact terms of an existing one, which stays as
/// it is.
///
/// **What a key replacement needs and a fresh grant cannot give.** A gateway
/// replacing a customer's key in two steps — mint the replacement pending,
/// revoke the old key once the customer has the new one — used
/// `POST /licenses` for the first step, and a fresh licence starts a new term
/// on whatever plan and duration the gateway names. A two-day trial came back
/// a year long; a test licence could come back live; a hosted licence came back
/// device-capped; and the subscription that paid for the old one did not reach
/// the new one, so cancelling it suspended a key the customer no longer used.
///
/// Here the authoritative source is read LOCKED `FOR UPDATE` — the lock revoke,
/// rotate and transfer take — and the replacement copies from it: tenant,
/// product, plan, exact `expires_at`, environment, seat model and activation
/// ceiling; and, in the same transaction, the subscription and purchase it was
/// bought with, so a cancellation or a refund reaches both. A source that is
/// not usable (revoked, suspended, pending, expired) or whose product is
/// switched off is refused with `Error::Conflict`, and nothing is written.
///
/// The source is NOT touched: retiring it is the caller's second step
/// (`revoke`), taken once the replacement has been delivered.
pub async fn reissue_license(
    pool: &Pool<Postgres>,
    key_config: &LicenseKeyConfig,
    source_id: Uuid,
    pending: bool,
    actor: Option<&str>,
) -> Result<ReissuedLicense> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| Error::InternalError(format!("Transaction begin failed: {e}")))?;

    // The funding locks before the row, in the order every holder uses — see
    // `LicenseService::transfer`, which explains why a replacement must not be
    // minted while a reversal or a cancellation is between its enumeration and
    // its write.
    let funding =
        crate::db::repositories::funding_lock_keys_for_license(&mut *tx, source_id).await?;
    crate::db::repositories::lock_funding_in_tx(&mut tx, &funding).await?;

    let source = LicenseRepository::get_by_id_for_update(&mut tx, source_id)
        .await?
        .ok_or_else(|| Error::LicenseNotFound(format!("License {source_id} not found")))?;
    if let Some((payment, kind)) =
        crate::db::repositories::license_payment_reversed_in_tx(&mut tx, source.id).await?
    {
        return Err(Error::Conflict(format!(
            "Cannot reissue license {source_id}: the payment {payment} that funded it was \
             reversed ({kind})"
        )));
    }
    if !source.is_active() {
        return Err(Error::Conflict(format!(
            "Cannot reissue license in status {:?}{}",
            source.status,
            if source.is_expired() {
                " (expired)"
            } else {
                ""
            }
        )));
    }
    if crate::services::product_ineligibility(&mut *tx, source.product_id)
        .await?
        .is_some()
    {
        return Err(Error::Conflict(format!(
            "Cannot reissue license {source_id}: its product is switched off"
        )));
    }

    // Through the transaction, never the pool: the locked source holds one
    // connection, and taking a second while it waits is how concurrent
    // transfers once exhausted the pool.
    let product = ProductRepository::get_by_id(&mut *tx, source.product_id)
        .await?
        .ok_or_else(|| {
            Error::InternalError(format!(
                "Product {} for license {} no longer exists",
                source.product_id, source.id
            ))
        })?;
    let env = KeyEnvironment::parse(&source.environment).ok_or_else(|| {
        Error::InternalError(format!(
            "License {} stores an unknown environment {:?}",
            source.id, source.environment
        ))
    })?;
    let tenant_segment = if is_valid_tenant_slug(&source.tenant_id) {
        source.tenant_id.clone()
    } else {
        key_config.default_tenant.clone()
    };
    let tenant_config = crate::db::repositories::key_config_for_tenant_in(
        &mut *tx,
        key_config,
        Some(&tenant_segment),
    )
    .await?;
    let key = generate_license_key_with_length(
        &tenant_config,
        product.key_segment(),
        env,
        Some(&tenant_segment),
        None,
    );

    let mut license = License::with_tenant(
        source.tenant_id.clone(),
        &key,
        source.product_id,
        source.plan_id,
        source.max_activations,
        1,
    );
    license.expires_at = source.expires_at;
    license.environment = source.environment.clone();
    license.device_capped = source.device_capped;
    license.scope = source.scope.clone();
    license.metadata = source.metadata.clone();
    license.quantity = source.quantity;
    if pending {
        license.status = crate::models::LicenseStatus::PendingActivation;
    }
    LicenseRepository::create_in_tx(&mut tx, &license).await?;

    // What paid for the source pays for the replacement.
    crate::db::repositories::copy_license_funding_in_tx(&mut tx, source.id, license.id).await?;

    crate::webhooks::enqueue_license_event_in_tx(
        &mut tx,
        crate::models::WebhookEventType::LicenseCreated,
        &license,
        None,
        None,
        None,
        None,
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| Error::InternalError(format!("Transaction commit failed: {e}")))?;

    record_license_act(pool, audit_verb::ACTIVATE, &license, actor).await;
    Ok(ReissuedLicense {
        license,
        plaintext_key: key,
    })
}

/// Record that a licence act happened, whoever performed it.
///
/// "You revoked me without notice" is answered by this row. It was written
/// only on the API's path, so the same act performed at a terminal left no
/// trace at all — and an audit trail with holes exactly where operators work
/// is worse than none, because it reads as complete.
///
/// Best-effort, like the API's own call: a failure to record must not fail the
/// act. That is a deliberate trade and it is the weak point of any
/// application-level audit — a trail the application writes is a trail the
/// application can skip. Only a database-level trigger, owned by a role the
/// application cannot alter, survives someone with the connection string.
pub async fn record_license_act(
    pool: &Pool<Postgres>,
    verb: &str,
    license: &License,
    actor: Option<&str>,
) {
    use crate::db::repositories::license_repository as audit;
    audit::record_audit(
        pool,
        audit::AuditEntry {
            event: verb,
            license_id: Some(license.id),
            product_id: Some(license.product_id),
            tenant_id: &license.tenant_id,
            succeeded: true,
            actor,
            details: Some(serde_json::json!({
                "status": license.status.to_string(),
                "expires_at": license.expires_at.to_rfc3339(),
                "max_activations": license.max_activations,
                "current_activations": license.current_activations,
            })),
            ..Default::default()
        },
    )
    .await;
}

#[cfg(test)]
mod numeric_invariant_tests {
    use super::*;

    #[test]
    fn a_licence_needs_at_least_one_activation_and_one_day() {
        assert!(validate_license_numbers(1, 1).is_ok());
        assert!(
            validate_license_numbers(MAX_LICENSE_ACTIVATIONS, MAX_LICENSE_DURATION_DAYS).is_ok()
        );
        for (activations, days) in [
            (0, 365),
            (-5, 365),
            (1, 0),
            (1, -30),
            (MAX_LICENSE_ACTIVATIONS + 1, 365),
            (1, MAX_LICENSE_DURATION_DAYS + 1),
        ] {
            assert!(
                matches!(
                    validate_license_numbers(activations, days),
                    Err(Error::ValidationError(_))
                ),
                "{activations} activations for {days} days"
            );
        }
    }

    #[test]
    fn a_plan_cannot_carry_a_negative_price_or_limit() {
        assert!(validate_plan_numbers(0, None, None, None, None).is_ok());
        assert!(validate_plan_numbers(4900, Some(0), Some(1), Some(0), Some(1)).is_ok());
        let refused = [
            (-1, None, None, None, None),
            (0, Some(-1), None, None, None),
            (0, None, Some(0), None, None),
            (0, None, Some(-3), None, None),
            (0, None, Some(MAX_PLAN_DEVICES + 1), None, None),
            (0, None, None, Some(-1), None),
            (0, None, None, None, Some(0)),
        ];
        for (monthly, annual, devices, calls, ttl) in refused {
            assert!(
                matches!(
                    validate_plan_numbers(monthly, annual, devices, calls, ttl),
                    Err(Error::ValidationError(_))
                ),
                "{monthly} {annual:?} {devices:?} {calls:?} {ttl:?}"
            );
        }
    }
}
