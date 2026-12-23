//! The catalogue a `db seed` writes: products, their plans, and optional
//! starter licences.
//!
//! This is DATA, deliberately not code. The seed command used to carry four
//! products hardcoded — the operator's own. Every self-hosted install that ran
//! `db seed` therefore inherited somebody else's catalogue, under its own tenant
//! (2026-08-06). A catalogue belongs to whoever runs the engine, so it arrives
//! as a file.
//!
//! Any format the `config` crate reads works — TOML, JSON, YAML — because the
//! extension picks the parser. See `examples/catalog.example.toml`.

use config::{Config as ConfigBuilder, File as ConfigFile};
use miette::{IntoDiagnostic, Result};
use serde::Deserialize;
use std::path::Path;

/// Where `db seed` looks when `--catalog` is not given.
pub const DEFAULT_CATALOG_PATH: &str = "config/catalog.toml";

/// A whole catalogue: the products to ensure, each with its plans.
#[derive(Debug, Deserialize, Default)]
pub struct Catalog {
    #[serde(default)]
    pub products: Vec<CatalogProduct>,
}

/// One product, and the plans sold against it.
#[derive(Debug, Deserialize)]
pub struct CatalogProduct {
    pub name: String,
    /// The product's own slug. It becomes the key's product segment, so the
    /// short-code rules in `key_generation` apply — do not invent an
    /// abbreviation here.
    pub slug: String,
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub description: String,
    /// Short code carried by licence keys instead of the full slug. Omit to use
    /// the slug itself. A catalogue that could not express this would repair
    /// ownership and silently drop the key format (2026-08-06).
    #[serde(default)]
    pub key_slug: Option<String>,
    #[serde(default)]
    pub plans: Vec<CatalogPlan>,
}

/// One plan, and optionally a starter licence to mint for it.
#[derive(Debug, Deserialize)]
pub struct CatalogPlan {
    pub name: String,
    pub tier: String,
    /// Price in the smallest currency unit (cents), as stored.
    pub price_monthly: i64,
    /// Machines a seat may activate.
    ///
    /// Omitting it does NOT mean unlimited: the column is nullable, and a plan
    /// that leaves it unset makes the engine grant ONE machine per seat and log
    /// an error on every purchase (`UNSPECIFIED_MACHINES_PER_SEAT`). Sawabona
    /// does not choose an activation policy on a product's behalf. Optional
    /// here only so an existing plan that genuinely has no value round-trips.
    #[serde(default)]
    pub max_devices: Option<i32>,
    /// Monthly API-call allowance. Omit for a plan that declares none —
    /// nothing in the engine enforces it today, it is carried as plan metadata.
    #[serde(default)]
    pub max_api_calls: Option<i64>,
    /// Omit to create the plan without any licence.
    #[serde(default)]
    pub seed_license: Option<SeedLicense>,
}

/// A starter licence minted against a plan on first seed.
#[derive(Debug, Deserialize)]
pub struct SeedLicense {
    pub max_activations: i32,
    pub duration_days: i64,
}

fn default_version() -> String {
    "1.0.0".to_string()
}

impl Catalog {
    /// Read a catalogue from `path`.
    ///
    /// The file is REQUIRED here: a missing-file fallback would silently seed
    /// nothing while reporting success, which is the failure this whole change
    /// exists to remove.
    pub fn load(path: &Path) -> Result<Self> {
        let settings = ConfigBuilder::builder()
            .add_source(ConfigFile::from(path).required(true))
            .build()
            .into_diagnostic()?;
        let catalog: Catalog = settings.try_deserialize().into_diagnostic()?;
        catalog.validate()?;
        Ok(catalog)
    }

    /// Reject a catalogue that would produce broken rows, before touching the
    /// database — a half-seeded catalogue is worse than a refused one.
    fn validate(&self) -> Result<()> {
        if self.products.is_empty() {
            miette::bail!("catalogue declares no products");
        }
        let mut seen = std::collections::HashSet::new();
        for p in &self.products {
            if p.name.trim().is_empty() || p.slug.trim().is_empty() {
                miette::bail!("every product needs a non-empty name and slug");
            }
            if !seen.insert(p.slug.as_str()) {
                miette::bail!("duplicate product slug {:?}", p.slug);
            }
            let mut plan_names = std::collections::HashSet::new();
            for plan in &p.plans {
                if plan.name.trim().is_empty() {
                    miette::bail!("product {:?} has a plan with no name", p.slug);
                }
                // Plans are matched by name within a product when re-seeding, so
                // two same-named plans would make the second unreachable.
                if !plan_names.insert(plan.name.as_str()) {
                    miette::bail!("product {:?} declares plan {:?} twice", p.slug, plan.name);
                }
            }
        }
        // Not fatal: a plan may legitimately have no value, and refusing would
        // make an existing catalogue unreplayable. But it is never what someone
        // MEANT, so it is said out loud rather than discovered in the purchase
        // logs one error at a time.
        let silent: Vec<String> = self
            .products
            .iter()
            .flat_map(|p| {
                p.plans
                    .iter()
                    .filter(|pl| pl.max_devices.is_none())
                    .map(move |pl| format!("{}/{}", p.slug, pl.name))
            })
            .collect();
        if !silent.is_empty() {
            eprintln!(
                "  warning: {} plan(s) declare no max_devices, so each licence \
                 grants one machine per seat and the engine logs an error on \
                 every purchase: {}",
                silent.len(),
                silent.join(", "),
            );
        }

        Ok(())
    }
}

/// The environment variable naming the operator's catalogue file.
pub const CATALOG_PATH_VAR: &str = "SAWABONA_CATALOG_PATH";

/// The catalogue file this deployment keeps, if any.
///
/// `SAWABONA_CATALOG_PATH`, else [`DEFAULT_CATALOG_PATH`]. Returns `None` when
/// no file is there — an operator who keeps no catalogue is not nagged, and
/// nothing is ever created in whatever directory the command ran from.
pub fn configured_path() -> Option<std::path::PathBuf> {
    let p = std::env::var(CATALOG_PATH_VAR)
        .ok()
        .filter(|v| !v.trim().is_empty())
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(DEFAULT_CATALOG_PATH));
    p.exists().then_some(p)
}

/// Render the catalogue currently in the database as TOML.
///
/// Products and plans only. Licences are deliberately absent: a catalogue that
/// carried `seed_license` entries would mint licences the next time it was
/// replayed, which is never what re-exporting an existing deployment means.
pub async fn export_toml(db: &sqlx::Pool<sqlx::Postgres>) -> Result<String> {
    use sawabona_core::db::repositories::{PlanRepository, ProductRepository};

    let mut products = ProductRepository::get_all(db).await.into_diagnostic()?;
    products.sort_by(|a, b| a.slug.cmp(&b.slug));
    let mut plans = PlanRepository::get_all(db).await.into_diagnostic()?;
    plans.sort_by(|a, b| a.name.cmp(&b.name));

    let mut out = String::new();
    out.push_str("# Catalogue exported from the database by `sawabona db export-catalog`.\n");
    out.push_str("#\n");
    out.push_str("# Regenerate it rather than editing by hand — it is derived, and hand\n");
    out.push_str("# edits are lost on the next export. Replay with:\n");
    out.push_str("#\n");
    out.push_str("#   sawabona db seed --catalog <this file>\n");
    out.push_str("#\n");
    out.push_str("# Products and plans only: it declares no seed_license, so replaying it\n");
    out.push_str("# can never mint a licence.\n");

    for product in &products {
        out.push('\n');
        out.push_str("[[products]]\n");
        out.push_str(&format!("name = {}\n", toml_string(&product.name)));
        out.push_str(&format!("slug = {}\n", toml_string(&product.slug)));
        out.push_str(&format!("version = {}\n", toml_string(&product.version)));
        // Always written: it is what the product's keys carry, and a
        // catalogue that omitted it would replay a product whose segment then
        // came from somewhere else.
        out.push_str(&format!("key_slug = {}\n", toml_string(&product.key_slug)));
        if let Some(desc) = &product.description {
            if !desc.is_empty() {
                out.push_str(&format!("description = {}\n", toml_string(desc)));
            }
        }
        for plan in plans.iter().filter(|p| p.product_id == product.id) {
            out.push('\n');
            out.push_str("  [[products.plans]]\n");
            out.push_str(&format!("  name = {}\n", toml_string(&plan.name)));
            out.push_str(&format!("  tier = {}\n", toml_string(&plan.tier)));
            out.push_str(&format!("  price_monthly = {}\n", plan.price_monthly));
            if let Some(cap) = plan.max_devices {
                out.push_str(&format!("  max_devices = {}\n", cap));
            }
            // Absent means unmetered. Writing 0 would invent a cap.
            if let Some(cap) = plan.max_api_calls {
                out.push_str(&format!("  max_api_calls = {}\n", cap));
            }
        }
    }
    Ok(out)
}

/// Rewrite `path` from the database, and say whether the contents changed.
///
/// Called after every CLI command that can change a product or a plan, so the
/// file cannot silently fall behind the source it is derived from.
pub async fn refresh(db: &sqlx::Pool<sqlx::Postgres>, path: &Path) -> Result<bool> {
    let fresh = export_toml(db).await?;
    let current = std::fs::read_to_string(path).unwrap_or_default();
    if current == fresh {
        return Ok(false);
    }
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir).into_diagnostic()?;
        }
    }
    std::fs::write(path, &fresh).into_diagnostic()?;
    Ok(true)
}

/// Escape a string for a TOML basic string.
fn toml_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write(dir: &std::path::Path, body: &str) -> std::path::PathBuf {
        let p = dir.join("catalog.toml");
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(body.as_bytes()).unwrap();
        p
    }

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("sawabona-catalog-{tag}"));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn reads_products_plans_and_optional_licences() {
        let d = tmpdir("ok");
        let p = write(
            &d,
            r#"
[[products]]
name = "Example Orchestrator"
slug = "example-orchestrator"
description = "does things"

[[products.plans]]
name = "Professional"
tier = "pro"
price_monthly = 9999
max_devices = 10
max_api_calls = 100000
seed_license = { max_activations = 5, duration_days = 365 }

[[products.plans]]
name = "Enterprise"
tier = "enterprise"
price_monthly = 29999
max_devices = 50
max_api_calls = 500000
"#,
        );
        let c = Catalog::load(&p).unwrap();
        assert_eq!(c.products.len(), 1);
        let prod = &c.products[0];
        assert_eq!(prod.version, "1.0.0", "version defaults");
        assert_eq!(prod.plans.len(), 2);
        assert!(prod.plans[0].seed_license.is_some());
        assert!(prod.plans[1].seed_license.is_none(), "licence is optional");
    }

    #[test]
    fn an_empty_catalogue_is_refused_not_silently_accepted() {
        let d = tmpdir("empty");
        let p = write(&d, "products = []\n");
        assert!(Catalog::load(&p).is_err());
    }

    #[test]
    fn duplicate_slugs_are_refused_before_the_database_is_touched() {
        let d = tmpdir("dup");
        let p = write(
            &d,
            r#"
[[products]]
name = "A"
slug = "same"
[[products]]
name = "B"
slug = "same"
"#,
        );
        let err = Catalog::load(&p).unwrap_err().to_string();
        assert!(err.contains("duplicate product slug"), "{err}");
    }

    #[test]
    fn two_plans_of_the_same_name_are_refused() {
        // Re-seeding matches a plan by name within its product, so the second
        // would be unreachable — and silently never created.
        let d = tmpdir("dupplan");
        let p = write(
            &d,
            r#"
[[products]]
name = "A"
slug = "a"
[[products.plans]]
name = "Pro"
tier = "pro"
price_monthly = 1
max_devices = 1
max_api_calls = 1
[[products.plans]]
name = "Pro"
tier = "pro"
price_monthly = 2
max_devices = 2
max_api_calls = 2
"#,
        );
        let err = Catalog::load(&p).unwrap_err().to_string();
        assert!(err.contains("twice"), "{err}");
    }

    #[test]
    fn a_missing_file_is_an_error_not_an_empty_catalogue() {
        let d = tmpdir("missing");
        assert!(Catalog::load(&d.join("nope.toml")).is_err());
    }

    #[test]
    fn key_slug_and_an_unmetered_plan_are_both_expressible() {
        // A catalogue that could not carry these two would repair ownership and
        // silently change the key format / invent a zero quota.
        let d = tmpdir("optional");
        let p = write(
            &d,
            r#"
[[products]]
name = "Example Orchestrator"
slug = "example-orchestrator"
key_slug = "orc"
[[products.plans]]
name = "Unmetered"
tier = "tier3"
price_monthly = 0
max_devices = 3
"#,
        );
        let c = Catalog::load(&p).unwrap();
        assert_eq!(c.products[0].key_slug.as_deref(), Some("orc"));
        assert!(
            c.products[0].plans[0].max_api_calls.is_none(),
            "absent means no cap"
        );
    }

    #[test]
    fn the_shipped_example_parses() {
        // It is what the docs tell an operator to copy, and what the CLI E2E
        // script seeds from.
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../examples/catalog.example.toml");
        let c = Catalog::load(&p).expect("examples/catalog.example.toml must parse");
        assert_eq!(c.products.len(), 2);
    }

    #[test]
    fn exported_toml_is_readable_by_the_loader() {
        // The export is only useful if `db seed` can replay it. Rendering and
        // parsing are separate code paths, so a quoting slip would only show up
        // at the moment someone needs the file.
        let d = tmpdir("roundtrip");
        let rendered = format!(
            "[[products]]\nname = {}\nslug = {}\nversion = \"1.0.0\"\nkey_slug = {}\n\
             description = {}\n\n  [[products.plans]]\n  name = \"Basic\"\n  \
             tier = \"basic\"\n  price_monthly = 1900\n  max_devices = 1\n",
            toml_string("Quote \" and backslash \\ inside"),
            toml_string("example-ledger"),
            toml_string("led"),
            toml_string("Tab\there, newline\nthere"),
        );
        let p = write(&d, &rendered);
        let c = Catalog::load(&p).expect("exported TOML must parse");
        assert_eq!(c.products[0].slug, "example-ledger");
        assert_eq!(c.products[0].name, "Quote \" and backslash \\ inside");
        assert_eq!(c.products[0].description, "Tab\there, newline\nthere");
        assert_eq!(c.products[0].plans[0].max_devices, Some(1));
        assert!(c.products[0].plans[0].max_api_calls.is_none());
    }

    #[test]
    fn configured_path_is_none_when_no_file_is_kept() {
        // An operator who keeps no catalogue must never have one created in
        // whatever directory the command happened to run from.
        let d = tmpdir("nopath");
        std::env::set_var(CATALOG_PATH_VAR, d.join("absent.toml"));
        assert!(configured_path().is_none());
        std::env::remove_var(CATALOG_PATH_VAR);
    }

    #[test]
    fn a_plan_without_max_devices_loads_but_is_flagged() {
        // Not fatal — an existing plan may genuinely have none — but omitting it
        // means one machine per seat and an engine error on every purchase, not
        // "unlimited".
        let d = tmpdir("nodevices");
        let p = write(
            &d,
            r#"
[[products]]
name = "A"
slug = "a"
[[products.plans]]
name = "Silent"
tier = "tier0"
price_monthly = 0
"#,
        );
        let c = Catalog::load(&p).expect("must still load");
        assert!(c.products[0].plans[0].max_devices.is_none());
    }
}
