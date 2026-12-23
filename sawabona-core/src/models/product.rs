//! Product domain model

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

/// Product entity representing a software product.
///
/// Products are global — there is one canonical row per slug
/// (e.g. ``"acme-pro"``, ``"globex"``).  Tenant-scoped data
/// lives on ``licenses``, which reference products by id.
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, ToSchema)]
pub struct Product {
    /// Unique product identifier
    pub id: Uuid,
    /// Tenant that owns the product (the `DEFAULT_TENANT_ID` placeholder when
    /// unattributed).
    ///
    /// Ownership is what makes the billing kill-switch mean anything: when an
    /// ISV's platform subscription lapses, the engine deactivates the products
    /// of THAT tenant. Until this was recorded every product silently landed on
    /// the column default, so there was no such thing as "this ISV's products"
    /// to switch off. Reads and the catalog stay global — this is provenance
    /// for the switch, not an access-control boundary.
    #[serde(default = "default_tenant")]
    pub tenant_id: String,
    /// Product name
    pub name: String,
    /// Product description
    pub description: Option<String>,
    /// Product slug for URLs (globally unique)
    pub slug: String,
    /// Short code used in licence keys, e.g. `acme` for `acme-pro`.
    ///
    /// Separate from `slug` because the two are read by different things: the
    /// slug is a URL segment, this is a segment of a string a person retypes
    /// from an email. Shortening the slug to help the key would rename every
    /// API path.
    ///
    /// MANDATORY. It was optional, and NULL meant "use the slug" — a rule
    /// nobody could see, which is how one catalogue came to mint `…_wid_…`,
    /// `…_lit_…`, `…_pim_…`, `…_giz_…` and `…_sawabona_…` side by side.
    /// `Product::new` defaults it to the slug, so a caller that states nothing
    /// gets exactly the keys it always got — the difference is that the value
    /// is now a row an operator can read and change.
    ///
    /// Keys already issued are stored, not recomputed, so changing this never
    /// invalidates one.
    pub key_slug: String,
    /// The provider portal configuration built for this product's prices.
    ///
    /// Cached because a configuration is a stable object the provider expects
    /// to be reused; None means it has not been built yet and the next portal
    /// open will build it.
    pub portal_configuration_id: Option<String>,
    /// Whether the product is active
    pub is_active: bool,
    /// Product version
    pub version: String,
    /// Whether this product requires GPV (Geometric Proof Vector) as a
    /// second proof factor in addition to HMAC proof.
    #[serde(default)]
    pub require_gpv: bool,
    /// Whether a payment for this product mints a licence KEY.
    ///
    /// `true` for everything sold to a business that installs software: the
    /// key is the deliverable, and `key_slug` is its segment. `false` for a
    /// product bought by a person who signs in — an app subscription — where
    /// there is no key to type and the payment grants a
    /// [`crate::models::UsageRight`] instead.
    ///
    /// Defaults to `true`, so a product that says nothing keeps minting
    /// exactly what it minted before this field existed.
    #[serde(default = "default_issues_key")]
    pub issues_key: bool,
    /// The Python distributions a licence for this product may install from
    /// the private package index, PEP 503-normalised (`acme-reports-pro`).
    ///
    /// The index reads this list on each request, so a package is put on sale
    /// by writing it here, with no deployment. Two products may list the same
    /// package: a bundle sells it too, and a licence for either opens it.
    /// Written only by an unrestricted admin key (`PATCH /api/v1/products/{id}`),
    /// because a name listed here opens our index to the product's licences.
    #[serde(default)]
    pub packages: Vec<String>,
    /// Created timestamp
    pub created_at: DateTime<Utc>,
    /// Last updated timestamp
    pub updated_at: DateTime<Utc>,
}

fn default_issues_key() -> bool {
    true
}

fn default_tenant() -> String {
    crate::config::default_tenant_id()
}

impl Product {
    /// Create a new product owned by `tenant_id`.
    pub fn with_tenant(tenant_id: String, name: String, slug: String, version: String) -> Self {
        let mut product = Self::new(name, slug, version);
        product.tenant_id = tenant_id;
        product
    }

    /// Create a new product.
    pub fn new(name: String, slug: String, version: String) -> Self {
        let now = Utc::now();
        Product {
            id: Uuid::new_v4(),
            tenant_id: default_tenant(),
            name,
            description: None,
            // Derived by the SHARED rule, not by taking 16 characters of the
            // slug. That is where 680 of 741 rows came from: a value the API
            // refuses to create, written by the constructor the API itself
            // uses. A caller that wants a different code says so with
            // `with_key_slug`.
            key_slug: crate::key_generation::derive_key_slug(&slug),
            slug,
            portal_configuration_id: None,
            is_active: true,
            version,
            require_gpv: false,
            issues_key: true,
            packages: Vec::new(),
            created_at: now,
            updated_at: now,
        }
    }

    /// The segment this product contributes to a licence key.
    ///
    /// A stored value, always. It was optional, and NULL meant "use the slug" —
    /// a rule nobody could see: four products minted `…_wid_…`, `…_lit_…`,
    /// `…_pim_…`, `…_giz_…` and one minted `…_sawabona_…`, and a customer
    /// retyping a key had no way to know which rule applied to theirs. The
    /// column is now mandatory and defaults to the slug at creation, so the
    /// value is a row an operator can read and change rather than a branch.
    pub fn key_segment(&self) -> &str {
        &self.key_slug
    }

    /// What a payment for this product delivers: a licence key, or a right.
    ///
    /// The one question `fulfill_purchase` asks before it mints anything.
    pub fn delivers_a_key(&self) -> bool {
        self.issues_key
    }

    /// Sell this product as a right held by an account, with no key.
    pub fn without_key(mut self) -> Self {
        self.issues_key = false;
        self
    }

    /// Set the short code used in licence keys.
    pub fn with_key_slug(mut self, key_slug: String) -> Self {
        self.key_slug = key_slug;
        self
    }

    /// Set the product description
    pub fn with_description(mut self, description: String) -> Self {
        self.description = Some(description);
        self
    }

    /// Deactivate the product
    pub fn deactivate(&mut self) {
        self.is_active = false;
        self.updated_at = Utc::now();
    }

    /// Activate the product
    pub fn activate(&mut self) {
        self.is_active = true;
        self.updated_at = Utc::now();
    }

    /// Update product version
    pub fn update_version(&mut self, version: String) {
        self.version = version;
        self.updated_at = Utc::now();
    }
}

/// Most packages one product may list. A bundle lists a few dozen; a list far
/// longer than that is a mistake, not a catalogue.
pub const MAX_PACKAGES: usize = 200;

/// A Python distribution name, PEP 503-normalised: runs of `-`, `_` and `.`
/// become one `-`, letters are lowered. `None` when it is not a name pip
/// would accept (PEP 508: letters, digits and inner separators).
pub fn canonical_package_name(candidate: &str) -> Option<String> {
    let name = candidate.trim();
    let bytes = name.as_bytes();
    if name.is_empty()
        || name.len() > 100
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return None;
    }
    let mut canonical = String::with_capacity(name.len());
    for c in name.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !canonical.ends_with('-') {
                canonical.push('-');
            }
        } else {
            canonical.push(c.to_ascii_lowercase());
        }
    }
    Some(canonical)
}

/// [`Product::packages`] as stored: every name canonical, each once, sorted.
/// The one rule the API and the CLI both write through; the error names the
/// entry that broke it.
pub fn canonical_packages(candidates: &[String]) -> Result<Vec<String>, String> {
    if candidates.len() > MAX_PACKAGES {
        return Err(format!(
            "packages lists {} names; at most {MAX_PACKAGES}",
            candidates.len()
        ));
    }
    let mut packages = Vec::with_capacity(candidates.len());
    for candidate in candidates {
        packages.push(canonical_package_name(candidate).ok_or_else(|| {
            format!(
                "package '{candidate}' is not a Python distribution name: letters, \
                 digits, and '-', '_' or '.' between them"
            )
        })?);
    }
    packages.sort();
    packages.dedup();
    Ok(packages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_package_name_is_stored_as_pip_compares_it() {
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            canonical_packages(&names(&["Widget_Std..X", "widget-std-x", "a"])).unwrap(),
            names(&["a", "widget-std-x"])
        );
        for bad in ["", "-x", "x-", "x y", "x/../y", "ünï"] {
            assert!(
                canonical_packages(&names(&[bad])).is_err(),
                "{bad:?} was accepted"
            );
        }
        assert!(canonical_packages(&vec!["x".to_string(); MAX_PACKAGES + 1]).is_err());
    }

    #[test]
    fn test_product_creation() {
        let product = Product::new(
            "Test Product".to_string(),
            "test-product".to_string(),
            "1.0.0".to_string(),
        );

        assert_eq!(product.name, "Test Product");
        assert_eq!(product.slug, "test-product");
        assert!(product.is_active);
        assert_eq!(product.version, "1.0.0");
    }

    #[test]
    fn test_product_deactivate() {
        let mut product = Product::new(
            "Test Product".to_string(),
            "test-product".to_string(),
            "1.0.0".to_string(),
        );

        product.deactivate();
        assert!(!product.is_active);
    }
}
