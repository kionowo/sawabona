//! License management commands

use crate::utils;
use clap::Subcommand;
use miette::{miette, IntoDiagnostic, Result};
use owo_colors::OwoColorize;
use sawabona_core::config::Config;
use sawabona_core::db::repositories::{LicenseRepository, PlanRepository, ProductRepository};
use sawabona_core::key_generation::{generate_license_key, KeyEnvironment};
use sawabona_core::services::catalog;
use sawabona_core::services::LicenseService;
use uuid::Uuid;

#[derive(Subcommand)]
pub enum LicenseCommand {
    /// Create a new license
    Create {
        /// Owning tenant. Defaults to `tenancy.default_tenant`. This is BOTH
        /// the row's tenant and the key's `{tenant}` segment, from ONE source:
        /// setting them from two different config keys would let a key advertise
        /// one tenant while the row routes to another.
        #[arg(long)]
        tenant: Option<String>,
        /// What of the product the licence covers, in the vendor's words
        /// (`--scope healthcare`, repeatable). Omitted = the whole product.
        #[arg(long)]
        scope: Vec<String>,
        /// A fact about the licence in the vendor's words, as NAME=VALUE
        /// (`--metadata application=payroll`, repeatable). Signed into the
        /// offline token.
        #[arg(long, value_parser = parse_fact)]
        metadata: Vec<(String, String)>,
        /// How many of the vendor's unit were bought (`--quantity 50`).
        /// Signed into the offline token.
        #[arg(long)]
        quantity: Option<i32>,
        /// `live` or `test`. Defaults to the CLI's own configuration, which is
        /// `test` everywhere but a production config — so an operator issuing a
        /// sale from a workstation must say `live`, or the licence lands in the
        /// test sandbox where a live key neither lists it nor signs its
        /// offline token.
        #[arg(long, value_parser = ["live", "test"])]
        environment: Option<String>,
    },
    /// List licenses
    List {
        /// Filter by status (active, expired, suspended, revoked)
        #[arg(long)]
        status: Option<String>,
    },
    /// Validate a license key
    Validate {
        /// License key to validate
        #[arg(long)]
        key: String,
    },
    /// Revoke a license
    Revoke {
        /// License key to revoke
        #[arg(long)]
        key: String,
    },
    /// Rotate a license key
    RotateKey {
        /// Current license key
        #[arg(long)]
        key: String,
        /// Skip the interactive confirmation prompt. Use in scripts /
        /// CI / non-TTY contexts.
        #[arg(long)]
        yes: bool,
    },
    /// Transfer a license to a different tenant.
    ///
    /// Atomically: revokes the source license (tombstoning its key
    /// hash) and issues a fresh license under the destination tenant
    /// preserving product, plan, max_activations and remaining
    /// duration. The new plaintext is printed once and never
    /// recoverable from the DB afterwards.
    Transfer {
        /// Source license plaintext key (operator pasted from
        /// customer). Mutually exclusive with `--from-id`.
        #[arg(long, conflicts_with = "from_id")]
        from_key: Option<String>,
        /// Source license UUID (safer for scripting). Mutually
        /// exclusive with `--from-key`.
        #[arg(long, conflicts_with = "from_key")]
        from_id: Option<Uuid>,
        /// Destination tenant slug.
        #[arg(long)]
        to_tenant: String,
        /// Audit reason recorded on the source key tombstone.
        #[arg(long, default_value = "transferred via CLI")]
        reason: String,
        /// Skip the interactive confirmation prompt. Use in scripts /
        /// CI / non-TTY contexts.
        #[arg(long)]
        yes: bool,
    },
}

pub async fn handle(cmd: LicenseCommand) -> Result<()> {
    let config = Config::from_env().into_diagnostic()?;
    let db = sawabona_core::db::create_pool(&config.database)
        .await
        .into_diagnostic()?;

    match cmd {
        LicenseCommand::Create {
            tenant,
            scope,
            metadata,
            quantity,
            environment,
        } => create_license(&db, &config, tenant, scope, metadata, quantity, environment).await?,
        LicenseCommand::List { status } => list_licenses(&db, status).await?,
        LicenseCommand::Validate { key } => validate_license(&db, &key).await?,
        LicenseCommand::Revoke { key } => revoke_license(&db, &key).await?,
        LicenseCommand::RotateKey { key, yes } => {
            rotate_key_license(&db, &config, &key, yes).await?
        }
        LicenseCommand::Transfer {
            from_key,
            from_id,
            to_tenant,
            reason,
            yes,
        } => {
            transfer_license(
                &db,
                &config,
                from_key.as_deref(),
                from_id,
                &to_tenant,
                &reason,
                yes,
            )
            .await?
        }
    }

    Ok(())
}

async fn create_license(
    db: &sqlx::Pool<sqlx::Postgres>,
    config: &Config,
    tenant_arg: Option<String>,
    scope: Vec<String>,
    metadata: Vec<(String, String)>,
    quantity: Option<i32>,
    environment_arg: Option<String>,
) -> Result<()> {
    println!("{}", "Creating new license...".cyan());

    // Get all products
    let products = ProductRepository::get_all(db).await.into_diagnostic()?;
    if products.is_empty() {
        utils::print_error("No products found. Create a product first.");
        return Ok(());
    }

    let product_names: Vec<&str> = products.iter().map(|p| &p.name[..]).collect();
    let product_idx =
        utils::select_from_list("Select product:", &product_names).into_diagnostic()?;
    let product = &products[product_idx];

    // Get plans for product
    let plans = PlanRepository::get_by_product(db, product.id)
        .await
        .into_diagnostic()?;
    if plans.is_empty() {
        utils::print_error("No plans found for this product.");
        return Ok(());
    }

    let plan_names: Vec<String> = plans
        .iter()
        .map(|p| format!("{} ({})", p.name, p.tier))
        .collect();
    let plan_names_str: Vec<&str> = plan_names.iter().map(|s| s.as_str()).collect();
    let plan_idx = utils::select_from_list("Select plan:", &plan_names_str).into_diagnostic()?;
    let plan_id = plans[plan_idx].id;

    // Get license details
    // `key_segment()`, not `slug`: the short code is a property of the PRODUCT
    // (`products.key_slug`), so an operator should not have to remember it at
    // every mint. This path took `slug` directly and never consulted it, so a
    // product carrying `orc` still minted `saw_tnt_orchestrator_…` — the long form
    // the field exists to replace. The API handler already resolves it this
    // way; only this one did not.
    let default_short = product.key_segment().to_string();
    let product_slug_short = utils::get_input(&format!(
        "Product slug abbreviation (e.g. orc, kb, pay) [default: {}]:",
        default_short
    ))
    .into_diagnostic()?;
    let product_slug_short = if product_slug_short.is_empty() {
        default_short
    } else {
        product_slug_short
    };

    let max_activations_str = utils::get_input("Max activations (default 1):").into_diagnostic()?;
    let max_activations: i32 =
        utils::parse_number_or(&max_activations_str, 1, "max_activations").into_diagnostic()?;

    let duration_days_str =
        utils::get_input("Duration in days (default 365):").into_diagnostic()?;
    let duration_days: i64 =
        utils::parse_number_or(&duration_days_str, 365, "duration_days").into_diagnostic()?;
    // Said before anything else is asked: the service refuses the same values.
    catalog::validate_license_numbers(max_activations, duration_days).into_diagnostic()?;

    // One call, and the rules come with it. This command checked neither the
    // product nor the plan for being active, never checked that the plan
    // belonged to the product, and could resurrect a revoked key through an
    // import. It also built the row with `License::new`, which leaves no
    // tenant — so the key's {tenant} segment came from one config key while
    // the row came from another, and the two could disagree.
    let tenant_id = tenant_arg.unwrap_or_else(|| config.tenancy.default_tenant.clone());
    let issued = catalog::create_license(
        db,
        &config.license,
        catalog::NewLicense {
            tenant_id,
            product_id: product.id,
            plan_id,
            max_activations,
            duration_days,
            product_slug_override: Some(product_slug_short),
            key_length: None,
            import_key: None,
            device_capped: None,
            scope,
            metadata: metadata.into_iter().collect(),
            quantity,
            pending: false,
            actor: Some("cli".to_string()),
            // An operator at a terminal is not an API key, and only an API key
            // carries live/test. The server's own environment is the honest
            // answer here.
            environment: environment_arg.unwrap_or_else(|| {
                if config.server.environment == "production" {
                    "live".to_string()
                } else {
                    "test".to_string()
                }
            }),
        },
    )
    .await
    .map_err(|e| miette::miette!("{e}"))?;
    let license = issued.license;
    let license_key = issued.plaintext_key;

    utils::print_success("License created successfully!");
    println!("License ID: {}", license.id.to_string().cyan());
    println!("Environment: {}", license.environment.cyan());
    // ONE-TIME plaintext display. After this, the issuer keeps only
    // the SHA-256 hash; lost keys can't be recovered, only re-issued.
    println!("License Key: {}", license_key.green());
    println!("(Save this key now — the issuer no longer keeps the plaintext.)");
    println!("Expires: {}", license.expires_at.to_rfc3339().cyan());

    Ok(())
}

async fn list_licenses(db: &sqlx::Pool<sqlx::Postgres>, status: Option<String>) -> Result<()> {
    let licenses = LicenseRepository::get_all(db).await.into_diagnostic()?;

    if licenses.is_empty() {
        utils::print_info("No licenses found.");
        return Ok(());
    }

    // Pre-fetch products so we can show product name per license
    let products = ProductRepository::get_all(db).await.into_diagnostic()?;

    // Hash-only storage: the plaintext key is unrecoverable. Show the
    // first 12 hex chars of the hash as a stable reference for support.
    let mut table = utils::create_table(vec![
        "Product",
        "Key Hash",
        "Status",
        "Expires",
        "Activations",
    ]);

    for license in licenses {
        if let Some(ref s) = status {
            if license.status.to_string() != *s {
                continue;
            }
        }

        let product_name = products
            .iter()
            .find(|p| p.id == license.product_id)
            .map(|p| p.name.as_str())
            .unwrap_or("?");
        let status_display = utils::colorize_status(&license.status.to_string());
        let expires = license.expires_at.format("%Y-%m-%d").to_string();
        let activations = format!(
            "{}/{}",
            license.current_activations, license.max_activations
        );
        let hash_prefix: String = license.key_hash.chars().take(12).collect();

        table.add_row(vec![
            product_name.to_string(),
            format!("{}…", hash_prefix),
            status_display,
            expires,
            activations,
        ]);
    }

    println!("{}", table);
    Ok(())
}

async fn validate_license(db: &sqlx::Pool<sqlx::Postgres>, key: &str) -> Result<()> {
    let license_opt = LicenseRepository::get_by_plaintext_key(db, key)
        .await
        .into_diagnostic()?;

    match license_opt {
        Some(license) => {
            if license.is_active() {
                utils::print_success("License is valid");
                println!(
                    "Status: {}",
                    utils::colorize_status(&license.status.to_string())
                );
                println!("Expires: {}", license.expires_at.format("%Y-%m-%d"));
            } else {
                utils::print_error("License is invalid or expired");
            }
        }
        None => utils::print_error("License not found"),
    }

    Ok(())
}

async fn revoke_license(db: &sqlx::Pool<sqlx::Postgres>, key: &str) -> Result<()> {
    let license_opt = LicenseRepository::get_by_plaintext_key(db, key)
        .await
        .into_diagnostic()?;

    match license_opt {
        Some(license) => {
            // Was two autocommit statements with a comment explaining the order
            // — "tombstone first so the hash is recorded even if a later step
            // fails". That ordering is the best you can do WITHOUT a
            // transaction, and it still leaves a tombstoned key that keeps
            // validating if the process dies in between. The service does both
            // under one row lock, so neither half can land alone.
            catalog::revoke_license(db, license.id, "revoked via CLI", Some("cli"))
                .await
                .map_err(|e| miette::miette!("{e}"))?;
            utils::print_success("License revoked successfully (tombstone recorded)");
        }
        None => utils::print_error("License not found"),
    }

    Ok(())
}

async fn rotate_key_license(
    db: &sqlx::Pool<sqlx::Postgres>,
    config: &Config,
    key: &str,
    yes: bool,
) -> Result<()> {
    let license_opt = LicenseRepository::get_by_plaintext_key(db, key)
        .await
        .into_diagnostic()?;

    match license_opt {
        Some(license) => {
            println!("{}", "License Key Rotation".bold());
            println!("Current Key: {}", key.cyan());

            // Confirm rotation (or skip when --yes was passed).
            if !yes {
                let confirm = utils::confirm_action("Rotate this license key?")?;
                if !confirm {
                    utils::print_info("Key rotation cancelled");
                    return Ok(());
                }
            }

            // Extract product slug from the existing key to preserve it.
            // Key format: {prefix}_{tenant}_{product}_{env}_{random}_{checksum}  (always 6 parts)
            let parts: Vec<&str> = key.split('_').collect();
            let (product_slug_short, key_env) = if parts.len() >= 6 {
                let env = if parts[3] == "live" {
                    KeyEnvironment::Live
                } else {
                    KeyEnvironment::Test
                };
                (parts[2].to_string(), env)
            } else {
                // Legacy format — look up product slug from DB
                let product = ProductRepository::get_by_id(db, license.product_id)
                    .await
                    .into_diagnostic()?;
                // key_segment(), not slug — rotating a legacy key is exactly
                // when the short code should start being used, not the one
                // moment it is skipped.
                let slug = product
                    .map(|p| p.key_segment().to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                // The row's own environment, which is what the new key must
                // agree with. The server's environment is a guess about it.
                let env = KeyEnvironment::parse(&license.environment).unwrap_or(
                    if config.server.environment == "production" {
                        KeyEnvironment::Live
                    } else {
                        KeyEnvironment::Test
                    },
                );
                (slug, env)
            };
            // Preserve the source license's tenant in the new key. The DB
            // row's tenant_id is authoritative; passing None here would
            // silently coerce the new key's {tenant} segment to
            // config.license.default_tenant, divorcing it from the row.
            let new_key = generate_license_key(
                &config.license,
                &product_slug_short,
                key_env,
                Some(&license.tenant_id),
            );

            // Both writes under one row lock. As two separate statements a
            // process that died in between tombstoned the old key without
            // persisting the new one — BOTH keys dead, and the customer with
            // nothing that validates. The status is re-checked under the lock
            // too, which this path never did.
            catalog::rotate_license_key(db, license.id, &new_key, "rotated via CLI", Some("cli"))
                .await
                .map_err(|e| miette::miette!("{e}"))?;

            println!();
            utils::print_success("License key rotated successfully (old key tombstoned)");
            println!("New Key: {}", new_key.green());
            println!(
                "{}",
                "Please update your application configuration with the new key".yellow()
            );
        }
        None => utils::print_error("License not found"),
    }

    Ok(())
}

async fn transfer_license(
    db: &sqlx::Pool<sqlx::Postgres>,
    config: &Config,
    from_key: Option<&str>,
    from_id: Option<Uuid>,
    to_tenant: &str,
    reason: &str,
    yes: bool,
) -> Result<()> {
    // Resolve the source license. Clap already enforces XOR via
    // `conflicts_with`, so we just need to handle "neither given".
    let source = match (from_key, from_id) {
        (Some(k), None) => LicenseRepository::get_by_plaintext_key(db, k)
            .await
            .into_diagnostic()?
            .ok_or_else(|| miette!("License not found for the given key"))?,
        (None, Some(id)) => LicenseRepository::get_by_id(db, id)
            .await
            .into_diagnostic()?
            .ok_or_else(|| miette!("License {} not found", id))?,
        (None, None) => {
            return Err(miette!("Either --from-key or --from-id must be provided"));
        }
        (Some(_), Some(_)) => unreachable!("clap conflicts_with should reject this"),
    };

    println!("{}", "License Tenant Transfer".bold());
    println!("Source license: {}", source.id.to_string().cyan());
    println!("From tenant:    {}", source.tenant_id.cyan());
    println!("To tenant:      {}", to_tenant.green());
    println!();
    println!(
        "{}",
        "This will REVOKE the source license and issue a fresh key under the destination tenant. \
         The old plaintext becomes unusable; the customer must store the new key shown below."
            .yellow()
    );

    if !yes && !utils::confirm_action("Proceed with transfer?").into_diagnostic()? {
        utils::print_info("Transfer cancelled");
        return Ok(());
    }

    // The destination key is generated inside the transfer from the SOURCE
    // licence: its environment, its product's code, the receiving tenant's
    // prefix. This used to take the environment from the server's
    // configuration, so a test licence transferred here got a live key on a
    // test row — and the vendor's prefix was never applied.
    let outcome = LicenseService::new(db.clone())
        .transfer(source.id, to_tenant, reason, &config.license)
        .await
        .map_err(|e| miette!("Transfer failed: {}", e))?;
    let new_key = outcome.new_plaintext_key.clone();

    println!();
    utils::print_success("License transferred successfully");
    println!(
        "New license id: {}",
        outcome.new_license.id.to_string().cyan()
    );
    println!("Tenant:         {}", outcome.new_license.tenant_id.cyan());
    println!("New Key:        {}", new_key.green());
    println!(
        "{}",
        "Store this key now — the issuer cannot recover the plaintext after this command exits."
            .yellow()
    );

    Ok(())
}

/// `NAME=VALUE`, split at the first `=`. The engine checks the spelling.
fn parse_fact(s: &str) -> std::result::Result<(String, String), String> {
    s.split_once('=')
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .ok_or_else(|| format!("{s:?} is not NAME=VALUE"))
}
