//! Database commands

use crate::utils;
use clap::Subcommand;
use miette::{IntoDiagnostic, Result};
use owo_colors::OwoColorize;
use sawabona_core::config::Config;
use sawabona_core::db::repositories::{LicenseRepository, PlanRepository, ProductRepository};
use sawabona_core::key_generation::{generate_license_key, is_valid_tenant_slug, KeyEnvironment};
use sawabona_core::models::{License, Plan, Product};

#[derive(Subcommand)]
pub enum DbCommand {
    /// Initialize the database
    Init,
    /// Run migrations
    Migrate,
    /// Print this database's objects in the schema-contract format.
    ///
    /// What `sawabona-core/src/db/schema_contract.txt` is generated from: run
    /// the migrations on an empty database, print this, and the file IS the
    /// output. Never edited by hand — a contract somebody typed describes what
    /// they believed, and the boot probe then refuses the database that
    /// disagrees with the belief.
    SchemaContract,
    /// Reset the database (WARNING: destructive)
    Reset {
        /// Skip confirmation prompt
        #[arg(long)]
        yes: bool,
        /// Reset a database this engine considers production. Refused
        /// otherwise: the point of the environment setting is that a
        /// destructive command should not be one keystroke away on it.
        #[arg(long)]
        force_production: bool,
    },
    /// Seed the database from a catalogue file
    Seed {
        /// Catalogue to seed: products, plans, optional starter licences.
        ///
        /// TOML, JSON or YAML. Defaults to `config/catalog.toml`. See
        /// `examples/catalog.example.toml` for the shape.
        #[arg(long)]
        catalog: Option<std::path::PathBuf>,

        /// Seed under the anonymous default tenant anyway, without being asked.
        ///
        /// Only needed when `SAWABONA_TENANCY__OWNER_TENANT` is unset. Use in
        /// scripts / CI / non-TTY contexts.
        #[arg(long)]
        yes: bool,
    },
    /// Show database status
    Status,
    /// Write the catalogue currently in the database to a file
    ExportCatalog {
        /// Where to write. Defaults to SAWABONA_CATALOG_PATH, else
        /// `config/catalog.toml`.
        #[arg(long)]
        output: Option<std::path::PathBuf>,
    },
    /// Backup the database
    Backup {
        /// Output file path
        #[arg(long)]
        output: Option<String>,
    },
    /// Restore the database from backup
    Restore {
        /// Input file path
        #[arg(long)]
        input: String,
    },
}

pub async fn handle(cmd: DbCommand) -> Result<()> {
    let config = Config::from_env().into_diagnostic()?;

    match cmd {
        DbCommand::Init => {
            println!("{}", "Initializing database...".cyan());
            let db = sawabona_core::db::create_pool(&config.database)
                .await
                .into_diagnostic()?;
            sawabona_core::db::run_migrations(&db)
                .await
                .into_diagnostic()?;
            utils::print_success("Database initialized successfully");
        }
        DbCommand::SchemaContract => {
            let db = sawabona_core::db::create_pool(&config.database)
                .await
                .into_diagnostic()?;
            let lines = sawabona_core::db::migrations::schema_inventory(&db)
                .await
                .into_diagnostic()?;
            for line in lines {
                println!("{line}");
            }
        }
        DbCommand::Migrate => {
            println!("{}", "Running migrations...".cyan());
            let db = sawabona_core::db::create_pool(&config.database)
                .await
                .into_diagnostic()?;
            sawabona_core::db::run_migrations(&db)
                .await
                .into_diagnostic()?;
            utils::print_success("Migrations completed successfully");
        }
        DbCommand::Reset {
            yes,
            force_production,
        } => {
            // **Every table, emptied — not four, dropped.**
            //
            // It used to DROP devices/licenses/plans/products CASCADE and
            // re-run the migrations. Everything else stayed: the audit log,
            // the webhook events, the price mappings, the subscriptions. Those
            // rows then referenced licences and products that no longer
            // existed, and the migration's own foreign key refused them —
            // "violates RESTRICT setting of constraint
            // validation_logs_license_id_fkey". The command stopped halfway,
            // having deleted the data and not rebuilt the schema, and said so
            // in a Rust error. Met on 2026-08-27 against the production
            // database, which then had to be finished by hand.
            //
            // TRUNCATE rather than DROP, for three reasons: it empties the
            // tables the drop left behind, it does not fire the row triggers
            // that caused the failure (the audit trigger on `licenses` writes
            // a row per delete), and it keeps the schema — with it the grants
            // that make `sawabona_app` a role without DDL rights, which a drop
            // and re-migrate would silently discard.
            let environment = config.server.environment.to_lowercase();
            let is_production = matches!(environment.as_str(), "production" | "prod");
            if is_production && !force_production {
                utils::print_error(&format!(
                    "this engine's environment is {environment:?}. Reset refuses \
                     there unless you pass --force-production."
                ));
                return Ok(());
            }

            if !yes {
                println!("{}", "WARNING: This will delete all data!".red().bold());
                if is_production {
                    println!("{}", "This database is PRODUCTION.".red().bold());
                }
                if !utils::confirm_action("Are you sure you want to reset the database?")
                    .into_diagnostic()?
                {
                    utils::print_info("Reset cancelled");
                    return Ok(());
                }
            }

            println!("{}", "Resetting database...".cyan());
            let db = sawabona_core::db::create_pool(&config.database)
                .await
                .into_diagnostic()?;

            // The schema is the answer to what belongs to this engine —
            // enumerating table names in code is a list that goes stale the
            // next time a migration adds one, and the ones it forgets are
            // exactly what broke this.
            let tables: Vec<String> = sqlx::query_scalar(
                "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()",
            )
            .fetch_all(&db)
            .await
            .into_diagnostic()?;

            if tables.is_empty() {
                utils::print_info("Nothing to empty — the schema has no tables yet");
            } else {
                // One statement, so it is one transaction: a reset that fails
                // halfway is what this is replacing.
                let quoted: Vec<String> = tables.iter().map(|t| format!("\"{t}\"")).collect();
                let statement = format!(
                    "TRUNCATE TABLE {} RESTART IDENTITY CASCADE",
                    quoted.join(", ")
                );
                sqlx::query(&statement)
                    .execute(&db)
                    .await
                    .into_diagnostic()?;
                println!("  {} table(s) emptied", tables.len());
            }

            // Idempotent, and what brings a database created before the
            // current model up to it.
            sawabona_core::db::run_migrations(&db)
                .await
                .into_diagnostic()?;
            utils::print_success("Database reset successfully");
        }
        DbCommand::Seed { catalog, yes } => seed_database(&config, catalog, yes).await?,
        DbCommand::Status => show_status(&config).await?,
        DbCommand::ExportCatalog { output } => export_catalog(&config, output).await?,
        DbCommand::Backup { output } => backup_database(&config, output).await?,
        DbCommand::Restore { input } => restore_database(&config, &input).await?,
    }

    Ok(())
}

/// Write the database's catalogue to a file.
async fn export_catalog(config: &Config, output: Option<std::path::PathBuf>) -> Result<()> {
    let path = output
        .or_else(|| {
            std::env::var(crate::catalog::CATALOG_PATH_VAR)
                .ok()
                .filter(|v| !v.trim().is_empty())
                .map(std::path::PathBuf::from)
        })
        .unwrap_or_else(|| std::path::PathBuf::from(crate::catalog::DEFAULT_CATALOG_PATH));

    let db = sawabona_core::db::create_pool(&config.database)
        .await
        .into_diagnostic()?;
    let changed = crate::catalog::refresh(&db, &path).await?;
    if changed {
        utils::print_success(&format!("Catalogue written to {}", path.display()));
    } else {
        utils::print_info(&format!("Catalogue already current at {}", path.display()));
    }
    Ok(())
}

/// Rewrite the operator's catalogue after a command that changed the catalogue.
///
/// The file is derived from the database, so anything that adds or moves a
/// product leaves it stale. Silent staleness is the whole failure mode: a seed
/// replayed from a stale file recreates an old catalogue. Only refreshes a file
/// that already exists — see `catalog::configured_path`.
pub async fn refresh_catalog_if_kept(db: &sqlx::Pool<sqlx::Postgres>) {
    let Some(path) = crate::catalog::configured_path() else {
        return;
    };
    match crate::catalog::refresh(db, &path).await {
        Ok(true) => println!(
            "  {} catalogue refreshed: {}",
            "updated:".green(),
            path.display()
        ),
        Ok(false) => {}
        // Never fail the command that succeeded: the database is the source of
        // truth and it is already written. Say so and move on.
        Err(e) => utils::print_warning(&format!(
            "could not refresh {}: {e} — run `db export-catalog`",
            path.display()
        )),
    }
}

/// Ensure a product exists by slug; create it if missing and return its ID.
// A seed helper: every column the row needs, and grouping them behind a
// struct would name the same values twice.
#[allow(clippy::too_many_arguments)]
async fn ensure_product(
    db: &sqlx::Pool<sqlx::Postgres>,
    owner: &str,
    default_tenant: &str,
    name: &str,
    slug: &str,
    version: &str,
    description: &str,
    key_slug: Option<&str>,
) -> Result<uuid::Uuid> {
    if let Some(existing) = ProductRepository::get_by_slug(db, slug)
        .await
        .into_diagnostic()?
    {
        // Re-seeding also REPAIRS ownership. Everything seeded before
        // `owner_tenant` existed landed on the default tenant, and no ordinary
        // update path touches `tenant_id`, so those rows would otherwise stay
        // anonymous forever — and be collateral damage the day the kill-switch
        // fires on the default tenant. The move is guarded on the default, so a
        // product deliberately owned by an ISV is never claimed.
        if owner != default_tenant {
            let moved = ProductRepository::reassign_tenant(db, existing.id, default_tenant, owner)
                .await
                .into_diagnostic()?;
            if moved {
                println!(
                    "  {} {} ({}) — owner {} -> {}",
                    "reassigned:".yellow(),
                    name,
                    slug,
                    default_tenant,
                    owner,
                );
                return Ok(existing.id);
            }
        }
        println!("  {} {} ({})", "exists:".dimmed(), name, slug);
        return Ok(existing.id);
    }
    // Same rule the API enforces, on the same value: the code actually used,
    // stated or defaulted from the slug. A seed that skipped it would be the
    // one way to create a product whose keys break at a customer.
    sawabona_core::services::validate_key_slug(key_slug.unwrap_or(slug)).into_diagnostic()?;
    let mut product = Product::with_tenant(
        owner.to_string(),
        name.to_string(),
        slug.to_string(),
        version.to_string(),
    )
    .with_description(description.to_string());
    // The key's product segment. Dropping it would mint long-form keys that
    // disagree with every key already issued for this product.
    if let Some(code) = key_slug {
        product = product.with_key_slug(code.to_string());
    }
    ProductRepository::create(db, &product)
        .await
        .into_diagnostic()?;
    println!(
        "  {} {} ({}) — owner {}",
        "created:".green(),
        name,
        slug,
        owner
    );
    Ok(product.id)
}

/// Ensure a plan exists by name+product; create if missing and return its ID.
// A seed helper: every column the row needs, and grouping them behind a
// struct would name the same values twice.
#[allow(clippy::too_many_arguments)]
async fn ensure_plan(
    db: &sqlx::Pool<sqlx::Postgres>,
    name: &str,
    product_id: uuid::Uuid,
    tier: &str,
    price_monthly: i64,
    max_devices: Option<i32>,
    max_api_calls: Option<i64>,
) -> Result<uuid::Uuid> {
    // Check if plan already exists for this product
    let existing = PlanRepository::get_by_product(db, product_id)
        .await
        .into_diagnostic()?;
    if let Some(plan) = existing.iter().find(|p| p.name == name) {
        println!("  {} {} plan", "exists:".dimmed(), name);
        return Ok(plan.id);
    }
    // The seed writes rows directly; the rule every other writer meets still applies.
    sawabona_core::services::catalog::validate_plan_numbers(
        price_monthly,
        None,
        max_devices,
        max_api_calls,
        None,
    )
    .into_diagnostic()?;
    let mut plan = Plan::new(name.to_string(), product_id, tier, price_monthly);
    if let Some(cap) = max_devices {
        plan = plan.with_device_limit(cap);
    }
    // Absent means unmetered, not zero.
    if let Some(cap) = max_api_calls {
        plan = plan.with_api_limit(cap);
    }
    PlanRepository::create(db, &plan).await.into_diagnostic()?;
    println!("  {} {} plan", "created:".green(), name);
    Ok(plan.id)
}

/// Ensure at least one active license exists for a product+plan; create if missing.
// A seed helper: every column the row needs, and grouping them behind a
// struct would name the same values twice.
#[allow(clippy::too_many_arguments)]
async fn ensure_license(
    db: &sqlx::Pool<sqlx::Postgres>,
    config: &Config,
    product_id: uuid::Uuid,
    plan_id: uuid::Uuid,
    // The product's own slug — see key_generation's module doc. Hand-written
    // abbreviations here made seeded keys disagree with purchased ones.
    product_slug: &str,
    label: &str,
    max_activations: i32,
    duration_days: i64,
) -> Result<()> {
    // Check existing licenses for this product
    let all = LicenseRepository::get_all(db).await.into_diagnostic()?;
    if all
        .iter()
        .any(|l| l.product_id == product_id && l.plan_id == plan_id)
    {
        println!("  {} {} license", "exists:".dimmed(), label);
        return Ok(());
    }
    let env = if config.server.environment == "production" {
        KeyEnvironment::Live
    } else {
        KeyEnvironment::Test
    };
    // Seeded licenses belong to the operator too, so their key carries the
    // owner's segment rather than the anonymous default. Guarded on the slug
    // rule: `owner_tenant` is an identity and may legitimately be something a
    // key segment cannot hold (uppercase, an underscore), in which case the
    // engine's default segment is the honest fallback.
    let owner = config.tenancy.seed_owner();
    let key_tenant = if is_valid_tenant_slug(owner) {
        Some(owner)
    } else {
        None
    };
    sawabona_core::services::catalog::validate_license_numbers(max_activations, duration_days)
        .into_diagnostic()?;
    let key = generate_license_key(&config.license, product_slug, env, key_tenant);
    let license = License::new(&key, product_id, plan_id, max_activations, duration_days);
    LicenseRepository::create(db, &license)
        .await
        .into_diagnostic()?;
    println!("  {} {} license ({})", "created:".green(), label, key);
    Ok(())
}

async fn seed_database(
    config: &Config,
    catalog_path: Option<std::path::PathBuf>,
    yes: bool,
) -> Result<()> {
    println!("{}", "Seeding database (idempotent)...".cyan());
    println!();

    let db = sawabona_core::db::create_pool(&config.database)
        .await
        .into_diagnostic()?;

    // Ensure migrations are up to date
    sawabona_core::db::run_migrations(&db)
        .await
        .into_diagnostic()?;

    // ── Catalogue ─────────────────────────────────────────────
    // Resolved BEFORE anything is written: a catalogue that does not parse must
    // not leave the database half-seeded.
    let path = catalog_path
        .unwrap_or_else(|| std::path::PathBuf::from(crate::catalog::DEFAULT_CATALOG_PATH));
    if !path.exists() {
        utils::print_warning(&format!(
            "No catalogue at {} — nothing was written.",
            path.display()
        ));
        utils::print_info(
            "A catalogue belongs to whoever runs the engine, so it is not shipped. \
             Copy examples/catalog.example.toml, describe your own products, and \
             pass --catalog <path>.",
        );
        return Ok(());
    }
    let catalog = crate::catalog::Catalog::load(&path)?;
    println!(
        "Catalogue: {} ({} product(s))",
        path.display().to_string().cyan(),
        catalog.products.len()
    );
    println!();

    // ── Products ──────────────────────────────────────────────
    // Ownership is not cosmetic: the billing kill-switch deactivates the
    // products of a tenant wholesale.
    let owner = config.tenancy.seed_owner().to_string();
    let default_tenant = config.tenancy.default_tenant.clone();
    println!("{}", "Products:".bold());
    // Blocking, not a note. `SAWABONA_TENANCY__OWNER_TENANT` is optional, so a
    // self-hosted operator who never sets it seeds their whole catalogue into
    // the same anonymous bucket every unattributed purchase lands in — and
    // ownership is what the billing kill-switch acts on. A yellow line was easy
    // to scroll past; the consequence is not (2026-08-06).
    if owner == default_tenant {
        println!(
            "  {} about to seed the catalogue under the DEFAULT tenant {:?}.",
            "warning:".yellow(),
            default_tenant,
        );
        println!(
            "  That is the anonymous bucket every unattributed purchase lands \
             in, and product ownership is what the billing kill-switch acts on."
        );
        println!(
            "  Set SAWABONA_TENANCY__OWNER_TENANT to your own tenant slug, or \
             pass --yes to seed anyway."
        );
        if !yes {
            // Non-TTY (CI, a script) must not die on "input device is not a
            // TTY" — the operator cannot tell a refusal from a crash. Treat it
            // as a refusal and name the flag that proceeds.
            let proceed = utils::confirm_action("Seed under the default tenant?").unwrap_or(false);
            if !proceed {
                utils::print_warning("Seed cancelled — nothing was written.");
                utils::print_info("Re-run with --yes to seed under the default tenant anyway.");
                return Ok(());
            }
        }
    }
    for product in &catalog.products {
        let product_id = ensure_product(
            &db,
            &owner,
            &default_tenant,
            &product.name,
            &product.slug,
            &product.version,
            &product.description,
            product.key_slug.as_deref(),
        )
        .await?;

        for plan in &product.plans {
            let plan_id = ensure_plan(
                &db,
                &plan.name,
                product_id,
                &plan.tier,
                plan.price_monthly,
                plan.max_devices,
                plan.max_api_calls,
            )
            .await?;

            if let Some(seed) = &plan.seed_license {
                ensure_license(
                    &db,
                    config,
                    product_id,
                    plan_id,
                    &product.slug,
                    &product.name,
                    seed.max_activations,
                    seed.duration_days,
                )
                .await?;
            }
        }
    }

    println!();
    refresh_catalog_if_kept(&db).await;
    utils::print_success("Seed complete — safe to run again.");

    Ok(())
}

async fn show_status(config: &Config) -> Result<()> {
    println!("{}", "Database Status:".bold());
    println!();

    let db = sawabona_core::db::create_pool(&config.database)
        .await
        .into_diagnostic()?;

    // Get table counts
    let product_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM products")
        .fetch_one(&db)
        .await
        .into_diagnostic()?;

    let plan_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM plans")
        .fetch_one(&db)
        .await
        .into_diagnostic()?;

    let license_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM licenses")
        .fetch_one(&db)
        .await
        .into_diagnostic()?;

    let device_count: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM devices")
        .fetch_one(&db)
        .await
        .into_diagnostic()?;

    println!("Products: {}", product_count.0.to_string().cyan());
    println!("Plans:    {}", plan_count.0.to_string().cyan());
    println!("Licenses: {}", license_count.0.to_string().cyan());
    println!("Devices:  {}", device_count.0.to_string().cyan());

    // Who owns the catalogue. Counting rows says the seed ran; it does not say
    // WHICH tenant it ran under, and that is the one fact an operator needs —
    // ownership is what the billing kill-switch acts on (2026-08-06).
    let owner = config.tenancy.seed_owner().to_string();
    let default_tenant = config.tenancy.default_tenant.clone();
    println!();
    println!("{}", "Catalogue ownership:".bold());
    println!("  Seed owner:     {}", owner.cyan());
    println!("  Default tenant: {}", default_tenant.dimmed());
    if owner == default_tenant {
        println!(
            "  {} the catalogue sits in the anonymous default bucket. Set \
             SAWABONA_TENANCY__OWNER_TENANT and re-run `db seed` to move it.",
            "warning:".yellow(),
        );
    }

    // Products actually owned by the default tenant, whatever the config says:
    // rows seeded before `owner_tenant` existed stay put until a re-seed.
    let anonymous: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM products WHERE tenant_id = $1")
        .bind(&default_tenant)
        .fetch_one(&db)
        .await
        .into_diagnostic()?;
    if anonymous.0 > 0 {
        println!(
            "  {} {} product(s) still owned by {:?} — re-run `db seed` to repair.",
            "warning:".yellow(),
            anonymous.0,
            default_tenant,
        );
    }

    // Drift. Products and plans can also be created through the API, which no
    // CLI hook can see, so the kept catalogue is compared against the database
    // rather than trusted. A stale catalogue replayed by `db seed` recreates an
    // old catalogue, and nothing would have said so (2026-08-06).
    if let Some(path) = crate::catalog::configured_path() {
        println!();
        println!("{}", "Catalogue file:".bold());
        println!("  Path: {}", path.display().to_string().cyan());
        match crate::catalog::export_toml(&db).await {
            Ok(fresh) => {
                let kept = std::fs::read_to_string(&path).unwrap_or_default();
                if kept == fresh {
                    println!("  {} matches the database.", "up to date:".green());
                } else {
                    println!(
                        "  {} the database has moved on — run `db export-catalog`.",
                        "stale:".yellow(),
                    );
                }
            }
            Err(e) => println!("  {} could not compare: {e}", "warning:".yellow()),
        }
    }

    Ok(())
}

async fn backup_database(config: &Config, output: Option<String>) -> Result<()> {
    println!("{}", "Database Backup".bold());
    println!();

    let output_file = output.unwrap_or_else(|| {
        format!(
            "sawabona_backup_{}.sql",
            chrono::Local::now().format("%Y%m%d_%H%M%S")
        )
    });

    println!("Backing up database to: {}", output_file.cyan());
    println!();

    // Extract connection details from config
    let db_url = &config.database.url;

    // Use pg_dump to create backup
    let output_status = std::process::Command::new("pg_dump")
        .arg(db_url)
        .arg("-f")
        .arg(&output_file)
        .output()
        .into_diagnostic()?;

    if output_status.status.success() {
        utils::print_success(&format!("Database backed up to {}", output_file));
        println!(
            "To restore: {}",
            format!("sawabona db restore --input {}", output_file).cyan()
        );
    } else {
        let error = String::from_utf8_lossy(&output_status.stderr);
        utils::print_error(&format!("Backup failed: {}", error));
    }

    Ok(())
}

async fn restore_database(config: &Config, input: &str) -> Result<()> {
    println!("{}", "Database Restore".bold());
    println!();

    if !std::path::Path::new(input).exists() {
        return Err(miette::miette!("Backup file not found: {}", input));
    }

    println!("Restoring database from: {}", input.cyan());
    println!(
        "{}",
        "WARNING: This will overwrite existing data!".red().bold()
    );

    let confirm = utils::confirm_action("Continue with restore?")?;
    if !confirm {
        utils::print_info("Restore cancelled");
        return Ok(());
    }

    println!();

    // Extract connection details from config
    let db_url = &config.database.url;

    // Use psql to restore backup
    let output_status = std::process::Command::new("psql")
        .arg(db_url)
        .arg("-f")
        .arg(input)
        .output()
        .into_diagnostic()?;

    if output_status.status.success() {
        utils::print_success(&format!("Database restored from {}", input));
    } else {
        let error = String::from_utf8_lossy(&output_status.stderr);
        utils::print_error(&format!("Restore failed: {}", error));
    }

    Ok(())
}
