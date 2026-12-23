//! Plan domain model

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use utoipa::ToSchema;
use uuid::Uuid;

/// Plan entity representing a pricing/feature plan.
///
/// Two orthogonal identifier fields — neither is derivable from the other:
/// - `slug`: the plan's PRODUCT-SPECIFIC identity (e.g. "acme_harmony",
///   "globex_harmony"). Unique per product. This is what a consumer keyed by
///   plan — every SaaS gateway's plan table — looks up.
/// - `tier`: the COMMERCIAL LEVEL ("tier0".."tier3"), shared across products
///   at the same rank: `acme_harmony`, `globex_harmony` and `initech_harmony`
///   are all `tier2`. This is what a consumer gating on capability reads.
///
/// The level therefore cannot identify a plan, and the slug cannot be ranked
/// by spelling. Both travel on the wire, as `plan` and `tier`.
///
/// The `metadata` JSONB blob is opaque to Sawabona — each consuming
/// gateway publishes its JSON Schema (via `PUT /products/{slug}/plan-schema`)
/// and Sawabona validates inbound metadata at create / update time.  See
/// `_INFRA/adr/001-rich-plan-metadata.md`.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct Plan {
    /// Unique plan identifier
    pub id: Uuid,
    /// Plan name
    pub name: String,
    /// Plan description
    pub description: Option<String>,
    /// Product ID this plan belongs to
    pub product_id: Uuid,
    /// Canonical machine identifier referenced by license features
    /// (e.g. "acme_harmony"). Unique per product. Max 50 chars.
    pub slug: String,
    /// Commercial level ("tier0".."tier3"), shared by every product's plan at
    /// the same rank. Consumers map this to their capability ladder; they use
    /// `slug` to identify WHICH plan. See the type-level docs.
    pub tier: String,
    /// Monthly price in cents
    pub price_monthly: i64,
    /// Annual price in cents
    pub price_annual: Option<i64>,
    /// Maximum number of devices allowed
    pub max_devices: Option<i32>,
    /// Maximum API calls per month
    pub max_api_calls: Option<i64>,
    /// Whether the plan is active
    pub is_active: bool,
    /// Opaque per-product enforcement config (validated at create/update
    /// time against the JSON Schema published by the consuming gateway).
    pub metadata: JsonValue,
    /// Canonical feature flags this plan grants (e.g. `["export", "sso"]`).
    /// Unlike `metadata` (opaque, per-product), this is a first-class list
    /// Sawabona understands and surfaces verbatim in the validation response
    /// and signed JWT claims, so a product can gate features without a
    /// side-channel plan lookup. Empty by default.
    #[serde(default)]
    pub features: Vec<String>,
    /// Floating-license lease TTL, in seconds. When set, this is a *floating*
    /// plan: a device that stops sending heartbeats for longer than this
    /// window has its seat auto-released by the reaper, so it can recycle.
    /// `None` = named-device plan: seats are released only by explicit
    /// deactivate/delete, never by inactivity.
    #[serde(default)]
    pub lease_ttl_secs: Option<i64>,
    /// Seat model inherited by licenses issued for this plan. `true` (default)
    /// = device-capped (CLI/on-prem): each device consumes an activation slot.
    /// `false` = SaaS/hosted: server-side validations never register a device
    /// nor consume an activation (usage metered by the consuming gateway's
    /// quotas). A license's own `device_capped` is set from this at creation
    /// unless the create request overrides it.
    #[serde(default = "crate::models::plan::default_device_capped")]
    pub device_capped: bool,
    /// Created timestamp
    pub created_at: DateTime<Utc>,
    /// Last updated timestamp
    pub updated_at: DateTime<Utc>,
}

/// Canonical, product-agnostic entitlements surfaced at license validation.
///
/// `features` is the plan's stored feature list; `limits` is a typed *view*
/// over the plan's existing limit columns — Sawabona keeps `max_devices` /
/// `max_api_calls` as the single source of truth and projects them here, so
/// there is never a second place a limit can disagree.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct Entitlements {
    /// Feature flags granted by the plan.
    pub features: Vec<String>,
    /// Numeric limits, projected from the plan's limit columns.
    pub limits: EntitlementLimits,
}

/// Numeric entitlement limits. `None` means "unlimited" (the column is unset).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, ToSchema)]
pub struct EntitlementLimits {
    /// Max activated devices/seats. Mirrors `Plan::max_devices`.
    pub devices: Option<i64>,
    /// Max API calls per month. Mirrors `Plan::max_api_calls`.
    pub api_calls_month: Option<i64>,
}

/// Serde default for [`Plan::device_capped`]: plans are device-capped
/// (CLI/on-prem) unless explicitly marked as a SaaS/hosted plan.
pub fn default_device_capped() -> bool {
    true
}

/// Months charged for a yearly subscription — the rest are free.
///
/// Ten of twelve is the most common SaaS convention ("2 months free", ~16.7%
/// off) and it is already what this catalogue uses. It lives here as a named
/// constant so the discount is a decision recorded once, not a multiplication
/// re-derived in every seed script and price sheet.
pub const ANNUAL_MONTHS_CHARGED: i64 = 10;

impl Plan {
    /// Create a new plan.
    ///
    /// The `slug` defaults to the same string as `tier` when constructed
    /// via this convenience helper.  Production callers (the API
    /// handlers) must take both arguments explicitly via
    /// :meth:`with_slug` to keep the two concepts distinct.
    pub fn new(
        name: String,
        product_id: Uuid,
        tier: impl Into<String>,
        price_monthly: i64,
    ) -> Self {
        let tier_string: String = tier.into();
        let now = Utc::now();
        Plan {
            id: Uuid::new_v4(),
            name,
            description: None,
            product_id,
            slug: tier_string.clone(),
            tier: tier_string,
            price_monthly,
            // Two months free — the house convention, already applied to the
            // first catalogue (39/390, 119/1190) and set down in c6f5702
            // "annual = 10x monthly". Defaulting it here means an operator who
            // only enters a monthly price still gets a coherent annual one,
            // instead of a NULL that silently makes annual billing
            // unavailable. A free or contract-priced plan (0) keeps None:
            // ten times nothing is not an offer.
            price_annual: (price_monthly > 0).then_some(price_monthly * ANNUAL_MONTHS_CHARGED),
            max_devices: None,
            max_api_calls: None,
            is_active: true,
            metadata: JsonValue::Object(serde_json::Map::new()),
            features: Vec::new(),
            lease_ttl_secs: None,
            device_capped: true,
            created_at: now,
            updated_at: now,
        }
    }

    /// Project the plan's stored features + limit columns into the canonical
    /// [`Entitlements`] shape returned at validation time.
    pub fn entitlements(&self) -> Entitlements {
        Entitlements {
            features: self.features.clone(),
            limits: EntitlementLimits {
                devices: self.max_devices.map(i64::from),
                api_calls_month: self.max_api_calls,
            },
        }
    }

    /// Set the canonical slug (machine identifier referenced by licenses).
    ///
    /// Distinct from :meth:`tier` (display category).  Slug must be
    /// unique within the product (enforced at the DB level by
    /// `idx_plans_product_slug`).
    pub fn with_slug(mut self, slug: impl Into<String>) -> Self {
        self.slug = slug.into();
        self
    }

    /// Set the opaque metadata blob (validated against the product's
    /// published JSON Schema at the API layer, not here).
    pub fn with_metadata(mut self, metadata: JsonValue) -> Self {
        self.metadata = metadata;
        self
    }

    /// Set the plan description
    pub fn with_description(mut self, description: String) -> Self {
        self.description = Some(description);
        self
    }

    /// Set annual pricing
    pub fn with_annual_price(mut self, price: i64) -> Self {
        self.price_annual = Some(price);
        self
    }

    /// Set device limit
    pub fn with_device_limit(mut self, limit: i32) -> Self {
        self.max_devices = Some(limit);
        self
    }

    /// Set API call limit
    pub fn with_api_limit(mut self, limit: i64) -> Self {
        self.max_api_calls = Some(limit);
        self
    }

    /// Set the canonical feature-flag list.
    pub fn with_features(mut self, features: Vec<String>) -> Self {
        self.features = features;
        self
    }

    /// Make this a floating plan with the given lease TTL (seconds). Devices
    /// that stop heartbeating for longer than this are auto-released.
    pub fn with_lease_ttl(mut self, secs: i64) -> Self {
        self.lease_ttl_secs = Some(secs);
        self
    }

    /// Deactivate the plan
    pub fn deactivate(&mut self) {
        self.is_active = false;
        self.updated_at = Utc::now();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_plan_creation() {
        let product_id = Uuid::new_v4();
        let plan = Plan::new("Pro".to_string(), product_id, "pro", 9999);

        assert_eq!(plan.name, "Pro");
        assert_eq!(plan.product_id, product_id);
        assert_eq!(plan.tier, "pro");
        assert_eq!(plan.price_monthly, 9999);
        assert!(plan.is_active);
    }

    #[test]
    fn test_plan_with_limits() {
        let product_id = Uuid::new_v4();
        let plan = Plan::new("Enterprise".to_string(), product_id, "enterprise", 29999)
            .with_device_limit(10)
            .with_api_limit(100000);

        assert_eq!(plan.max_devices, Some(10));
        assert_eq!(plan.max_api_calls, Some(100000));
    }

    #[test]
    fn test_plan_accepts_any_tier_string() {
        let product_id = Uuid::new_v4();
        let plan = Plan::new("Custom".to_string(), product_id, "gold", 4999);
        assert_eq!(plan.tier, "gold");
    }

    #[test]
    fn test_plan_defaults_to_no_features() {
        let plan = Plan::new("Free".to_string(), Uuid::new_v4(), "free", 0);
        assert!(plan.features.is_empty());
    }

    #[test]
    fn test_plan_defaults_to_named_device_no_lease() {
        // No lease TTL by default → named-device plan, never auto-reaped.
        let plan = Plan::new("Free".to_string(), Uuid::new_v4(), "free", 0);
        assert_eq!(plan.lease_ttl_secs, None);
        // Opting into a lease TTL makes it a floating plan.
        let floating = plan.with_lease_ttl(3600);
        assert_eq!(floating.lease_ttl_secs, Some(3600));
    }

    #[test]
    fn test_entitlements_projects_features_and_limit_columns() {
        let plan = Plan::new("Pro".to_string(), Uuid::new_v4(), "pro", 9999)
            .with_features(vec!["export".to_string(), "sso".to_string()])
            .with_device_limit(25)
            .with_api_limit(100_000);

        let ent = plan.entitlements();
        assert_eq!(ent.features, vec!["export".to_string(), "sso".to_string()]);
        // limits are projected from the existing columns (single source of truth)
        assert_eq!(ent.limits.devices, Some(25));
        assert_eq!(ent.limits.api_calls_month, Some(100_000));
    }

    #[test]
    fn test_entitlements_unset_limits_are_none() {
        // No limit columns set → unlimited (None), features empty.
        let plan = Plan::new("Free".to_string(), Uuid::new_v4(), "free", 0);
        let ent = plan.entitlements();
        assert!(ent.features.is_empty());
        assert_eq!(ent.limits.devices, None);
        assert_eq!(ent.limits.api_calls_month, None);
    }
    // ── annual pricing ────────────────────────────────────────────────────

    #[test]
    fn a_paid_plan_gets_an_annual_price_without_being_asked() {
        // An operator who enters only a monthly price used to end up with a
        // NULL annual one, silently making yearly billing unavailable.
        let plan = Plan::new("Harmony".into(), Uuid::new_v4(), "tier2", 11_900);
        assert_eq!(plan.price_annual, Some(119_000));
    }

    #[test]
    fn the_default_is_two_months_free() {
        let monthly = 2_900;
        let plan = Plan::new("Alchemy".into(), Uuid::new_v4(), "tier1", monthly);
        let annual = plan.price_annual.expect("priced plan");
        assert_eq!(annual, monthly * ANNUAL_MONTHS_CHARGED);
        assert_eq!(annual, 29_000, "matches the catalogue: 29/mo -> 290/yr");
    }

    #[test]
    fn a_free_or_contract_plan_gets_no_annual_price() {
        // Ten times nothing is not an offer, and a contract-priced tier is
        // negotiated rather than listed.
        let plan = Plan::new("Prism".into(), Uuid::new_v4(), "tier0", 0);
        assert_eq!(plan.price_annual, None);
    }

    #[test]
    fn an_explicit_annual_price_still_wins() {
        let plan =
            Plan::new("Harmony".into(), Uuid::new_v4(), "tier2", 11_900).with_annual_price(100_000);
        assert_eq!(plan.price_annual, Some(100_000));
    }
}
