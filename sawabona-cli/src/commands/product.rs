//! Product management commands

use crate::utils;
use clap::Subcommand;
use miette::{IntoDiagnostic, Result};
use owo_colors::OwoColorize;
use sawabona_core::config::Config;
use sawabona_core::db::repositories::ProductRepository;
use sawabona_core::services::catalog;
use uuid::Uuid;

#[derive(Subcommand)]
pub enum ProductCommand {
    /// Create a new product
    Create {
        /// Product name
        #[arg(long)]
        name: Option<String>,
        /// Product slug (e.g., my-product)
        #[arg(long)]
        slug: Option<String>,
        /// Short code used in licence KEYS (e.g. orc, kb, pay). Without it the
        /// key carries the full slug — `saw_tnt_orchestrator_…` where the
        /// product meant `saw_tnt_orc_…`. There was no way to set it from here,
        /// so every product minted through the CLI was stuck with the long form.
        #[arg(long)]
        key_slug: Option<String>,
        /// Version (default 1.0.0)
        #[arg(long)]
        version: Option<String>,
        /// Description (optional)
        #[arg(long)]
        description: Option<String>,
        /// Owning tenant. Defaults to `tenancy.owner_tenant`, else the default
        /// tenant. Ownership is what the billing kill-switch acts on.
        #[arg(long)]
        tenant: Option<String>,
        /// Sell this product as a usage RIGHT held by an account, with no
        /// licence key. For an app somebody signs into: nothing is typed, and
        /// a payment grants the right instead of minting a key.
        #[arg(long)]
        no_key: bool,
    },
    /// List products
    List {
        /// Show only active products
        #[arg(long)]
        active_only: bool,
    },
    /// Reassign product ownership.
    ///
    /// Ownership decides whose products the billing kill-switch deactivates
    /// when a platform subscription lapses, so it is worth getting right — and
    /// worth being able to inspect and repair without hand-written SQL.
    Reassign {
        /// Tenant the products move TO.
        #[arg(long)]
        to: String,
        /// Only move products currently owned by this tenant. Defaults to the
        /// configured default tenant, which is where unattributed products
        /// land. Ignored with --all or --slug.
        #[arg(long)]
        from: Option<String>,
        /// Move a single product by slug, whatever its current owner.
        #[arg(long)]
        slug: Option<String>,
        /// Move EVERY product, whatever its current owner. For the
        /// single-tenant deployment where the operator owns the whole
        /// catalogue; it WILL take products away from other tenants.
        #[arg(long)]
        all: bool,
        /// Skip the confirmation prompt.
        #[arg(long)]
        yes: bool,
    },
    /// Show, or replace, the Python distributions a product's licences may
    /// install from the private package index.
    ///
    /// The index's gateway reads this list within a minute, so a package goes
    /// on sale with no deployment. Two products may list the same package; a
    /// licence for either opens it.
    Packages {
        /// The product, by slug.
        #[arg(long)]
        slug: String,
        /// Replace the list with these names, comma-separated
        /// (`--set acme-reports-pro,acme-export-pro`).
        /// `--set ""` takes every package off sale. Without it, prints the list.
        #[arg(long)]
        set: Option<String>,
    },
    /// Update a product
    Update {
        /// Product ID
        #[arg(long)]
        id: String,
    },
    /// Delete a product
    Delete {
        /// Product ID
        #[arg(long)]
        id: String,
    },
}

pub async fn handle(cmd: ProductCommand) -> Result<()> {
    let config = Config::from_env().into_diagnostic()?;
    let db = sawabona_core::db::create_pool(&config.database)
        .await
        .into_diagnostic()?;

    match cmd {
        ProductCommand::Create {
            name,
            slug,
            key_slug,
            version,
            description,
            tenant,
            no_key,
        } => {
            let owner = tenant.unwrap_or_else(|| config.tenancy.seed_owner().to_string());
            create_product(
                &db,
                &owner,
                name,
                slug,
                key_slug,
                version,
                description,
                !no_key,
            )
            .await?;
            crate::commands::db::refresh_catalog_if_kept(&db).await
        }
        ProductCommand::List { active_only } => list_products(&db, active_only).await?,
        ProductCommand::Reassign {
            to,
            from,
            slug,
            all,
            yes,
        } => reassign_products(&db, &config, &to, from, slug, all, yes).await?,
        ProductCommand::Packages { slug, set } => product_packages(&db, &slug, set).await?,
        ProductCommand::Update { id } => update_product(&db, &id).await?,
        ProductCommand::Delete { id } => delete_product(&db, &id).await?,
    }

    Ok(())
}

async fn product_packages(
    db: &sqlx::Pool<sqlx::Postgres>,
    slug: &str,
    set: Option<String>,
) -> Result<()> {
    let Some(product) = ProductRepository::get_by_slug(db, slug)
        .await
        .into_diagnostic()?
    else {
        return Err(miette::miette!("No product with slug {slug:?}"));
    };
    let packages = match set {
        None => product.packages,
        Some(list) => {
            let names: Vec<String> = list
                .split(',')
                .map(str::trim)
                .filter(|n| !n.is_empty())
                .map(String::from)
                .collect();
            let packages = sawabona_core::models::product::canonical_packages(&names)
                .map_err(|e| miette::miette!("{e}"))?;
            ProductRepository::set_packages(db, product.id, &packages)
                .await
                .into_diagnostic()?;
            utils::print_success(&format!("{slug} now sells {} package(s)", packages.len()));
            packages
        }
    };
    if packages.is_empty() {
        utils::print_info(&format!("{slug} sells no package"));
    }
    for package in packages {
        println!("  {package}");
    }
    Ok(())
}

async fn reassign_products(
    db: &sqlx::Pool<sqlx::Postgres>,
    config: &Config,
    to: &str,
    from: Option<String>,
    slug: Option<String>,
    all: bool,
    yes: bool,
) -> Result<()> {
    if all && slug.is_some() {
        return Err(miette::miette!("--all and --slug are mutually exclusive"));
    }
    if all && from.is_some() {
        return Err(miette::miette!(
            "--all moves products regardless of their current owner; drop --from"
        ));
    }
    if to.trim().is_empty() {
        return Err(miette::miette!("--to must not be empty"));
    }

    // Single named product: the operator said which one, so no `from` guard.
    if let Some(slug) = slug {
        let Some(product) = ProductRepository::get_by_slug(db, &slug)
            .await
            .into_diagnostic()?
        else {
            return Err(miette::miette!("No product with slug {slug:?}"));
        };
        if product.tenant_id == to {
            utils::print_info(&format!("{slug} already belongs to {to}"));
            return Ok(());
        }
        println!(
            "  {} ({}) — owner {} -> {}",
            product.name, slug, product.tenant_id, to
        );
        if !yes && !utils::confirm_action("Reassign this product?").into_diagnostic()? {
            utils::print_info("Cancelled");
            return Ok(());
        }
        ProductRepository::set_tenant(db, product.id, to)
            .await
            .into_diagnostic()?;
        utils::print_success(&format!("{slug} now belongs to {to}"));
        return Ok(());
    }

    // Bulk. Show exactly which rows would move BEFORE asking — an operator
    // cannot consent to "some products" without seeing whose they are, and
    // --all can take a product away from a real ISV.
    let products = ProductRepository::get_all(db).await.into_diagnostic()?;
    let from_tenant = from.unwrap_or_else(|| config.tenancy.default_tenant.clone());
    let affected: Vec<_> = products
        .iter()
        .filter(|p| p.tenant_id != to && (all || p.tenant_id == from_tenant))
        .collect();

    if affected.is_empty() {
        utils::print_info(&format!(
            "Nothing to move: no product is owned by {} (target {})",
            if all {
                "another tenant".to_string()
            } else {
                format!("{from_tenant:?}")
            },
            to,
        ));
        return Ok(());
    }

    println!("{}", "Products to reassign:".bold());
    for p in &affected {
        println!(
            "  {} ({}) — owner {} -> {}",
            p.name, p.slug, p.tenant_id, to
        );
    }
    println!();

    if !yes {
        let prompt = if all {
            format!(
                "Move ALL {} product(s) to {to}, including any owned by other tenants?",
                affected.len()
            )
        } else {
            format!(
                "Move {} product(s) from {from_tenant} to {to}?",
                affected.len()
            )
        };
        if !utils::confirm_action(&prompt).into_diagnostic()? {
            utils::print_info("Cancelled");
            return Ok(());
        }
    }

    let moved = if all {
        ProductRepository::reassign_all(db, to)
            .await
            .into_diagnostic()?
    } else {
        ProductRepository::reassign_all_from(db, &from_tenant, to)
            .await
            .into_diagnostic()?
    };

    utils::print_success(&format!("{moved} product(s) now belong to {to}"));
    // Ownership changed, so the derived catalogue did too.
    if moved > 0 {
        crate::commands::db::refresh_catalog_if_kept(db).await;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn create_product(
    db: &sqlx::Pool<sqlx::Postgres>,
    owner: &str,
    name_arg: Option<String>,
    slug_arg: Option<String>,
    key_slug_arg: Option<String>,
    version_arg: Option<String>,
    description_arg: Option<String>,
    issues_key: bool,
) -> Result<()> {
    println!("{}", "Creating new product...".cyan());

    // Every missing value used to open a prompt, including the ones that have a
    // default. In a script that failed with "The input device is not a TTY" —
    // which reads as a broken command, not as a missing flag — so the whole
    // command was unusable non-interactively even with --name and --slug given.
    let interactive = utils::is_interactive();

    let name = match name_arg {
        Some(n) => n,
        None if interactive => utils::get_input("Product name:").into_diagnostic()?,
        None => {
            return Err(miette::miette!(
                "--name is required when stdin is not a terminal"
            ))
        }
    };
    let slug = match slug_arg {
        Some(s) => s,
        None if interactive => {
            utils::get_input("Product slug (e.g., my-product):").into_diagnostic()?
        }
        None => {
            return Err(miette::miette!(
                "--slug is required when stdin is not a terminal"
            ))
        }
    };
    // The rest have documented defaults, so a script simply gets them.
    let key_slug = match key_slug_arg {
        Some(k) if !k.is_empty() => Some(k),
        Some(_) => None,
        None if interactive => utils::get_optional_input(
            "Short code for licence keys (e.g. orc) [optional, defaults to the slug]:",
        )
        .into_diagnostic()?,
        None => None,
    };
    let version = match version_arg {
        Some(v) if !v.is_empty() => v,
        Some(_) => "1.0.0".to_string(),
        None if interactive => {
            let v = utils::get_input("Version (default 1.0.0):").into_diagnostic()?;
            if v.is_empty() {
                "1.0.0".to_string()
            } else {
                v
            }
        }
        None => "1.0.0".to_string(),
    };
    let description = match description_arg {
        Some(d) => Some(d),
        None if interactive => {
            utils::get_optional_input("Description (optional):").into_diagnostic()?
        }
        None => None,
    };

    // One call, and the rules come with it. This command used to build the row
    // itself: no uniqueness check, and until a moment ago no key_slug
    // validation either — both of which the API had. Two writers to the same
    // table, one of them wrong, and nothing failing to say so.
    let product = catalog::create_product(
        db,
        catalog::NewProduct {
            tenant_id: owner.to_string(),
            name,
            slug,
            version,
            key_slug,
            description,
            require_gpv: false,
            issues_key,
        },
    )
    .await
    .map_err(|e| miette::miette!("{e}"))?;
    utils::print_success(&format!(
        "Product created: {} (owner {})",
        product.name, product.tenant_id
    ));

    Ok(())
}

async fn list_products(db: &sqlx::Pool<sqlx::Postgres>, active_only: bool) -> Result<()> {
    let products = ProductRepository::get_all(db).await.into_diagnostic()?;

    if products.is_empty() {
        utils::print_info("No products found.");
        return Ok(());
    }

    // Owner is shown because it drives the billing kill-switch — an operator
    // who cannot see it cannot notice it drifting to the default tenant.
    let mut table = utils::create_table(vec![
        "ID", "Name", "Slug", "Owner", "Version", "Active", "Created",
    ]);

    for product in products {
        if active_only && !product.is_active {
            continue;
        }

        let active_display = if product.is_active {
            "✓".green().to_string()
        } else {
            "✗".red().to_string()
        };
        let created = product.created_at.format("%Y-%m-%d").to_string();

        table.add_row(vec![
            product.id.to_string()[..8].to_string(),
            product.name.clone(),
            product.slug.clone(),
            product.tenant_id.clone(),
            product.version.clone(),
            active_display.to_string(),
            created,
        ]);
    }

    println!("{}", table);
    Ok(())
}

async fn update_product(db: &sqlx::Pool<sqlx::Postgres>, id: &str) -> Result<()> {
    let product_id = Uuid::parse_str(id).into_diagnostic()?;
    let mut product = match ProductRepository::get_by_id(db, product_id)
        .await
        .into_diagnostic()?
    {
        Some(p) => p,
        None => {
            utils::print_error("Product not found");
            return Ok(());
        }
    };

    println!("{}", "Updating product...".cyan());

    if let Ok(Some(name)) = utils::get_optional_input("New name (leave empty to skip):") {
        product.name = name;
    }

    if let Ok(Some(version)) = utils::get_optional_input("New version (leave empty to skip):") {
        product.update_version(version);
    }

    if let Ok(Some(description)) =
        utils::get_optional_input("New description (leave empty to skip):")
    {
        product.description = Some(description);
    }

    product.updated_at = chrono::Utc::now();
    catalog::update_product(db, &product)
        .await
        .map_err(|e| miette::miette!("{e}"))?;
    utils::print_success("Product updated successfully");

    Ok(())
}

async fn delete_product(db: &sqlx::Pool<sqlx::Postgres>, id: &str) -> Result<()> {
    let product_id = Uuid::parse_str(id).into_diagnostic()?;

    let confirmed =
        utils::confirm_action("Are you sure you want to delete this product?").into_diagnostic()?;

    if !confirmed {
        utils::print_info("Deletion cancelled");
        return Ok(());
    }

    ProductRepository::delete(db, product_id)
        .await
        .into_diagnostic()?;
    utils::print_success("Product deleted successfully");

    Ok(())
}
