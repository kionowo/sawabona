//! Plan management commands

use crate::utils;
use clap::Subcommand;
use miette::{IntoDiagnostic, Result};
use owo_colors::OwoColorize;
use sawabona_core::config::Config;
use sawabona_core::db::repositories::{PlanRepository, ProductRepository};
use sawabona_core::services::catalog;
use uuid::Uuid;

#[derive(Subcommand)]
pub enum PlanCommand {
    /// Create a new plan
    Create {
        /// The product's slug (e.g. pimatika-critical). Without it the product
        /// is picked from a list, where "Acme" and "Acme Critical" sit one
        /// line apart.
        #[arg(long)]
        product: Option<String>,
    },
    /// List plans
    List {
        /// Filter by product ID
        #[arg(long)]
        product_id: Option<String>,
        /// Filter by tier
        #[arg(long)]
        tier: Option<String>,
    },
    /// Update a plan
    Update {
        /// Plan ID
        #[arg(long)]
        id: String,
    },
    /// Delete a plan
    Delete {
        /// Plan ID
        #[arg(long)]
        id: String,
    },
}

pub async fn handle(cmd: PlanCommand) -> Result<()> {
    let config = Config::from_env().into_diagnostic()?;
    let db = sawabona_core::db::create_pool(&config.database)
        .await
        .into_diagnostic()?;

    match cmd {
        PlanCommand::Create { product } => create_plan(&db, &config, product).await?,
        PlanCommand::List { product_id, tier } => list_plans(&db, product_id, tier).await?,
        PlanCommand::Update { id } => update_plan(&db, &config, &id).await?,
        PlanCommand::Delete { id } => delete_plan(&db, &id).await?,
    }

    Ok(())
}

/// Build the plan-change broadcaster from the same Redis the API uses.
///
/// `None` when Redis is not configured or unreachable: the broadcast is
/// best-effort by design — a gateway that misses it falls back to its cache
/// TTL — so failing the write here would trade a stale cache for no plan.
async fn plan_pubsub(config: &Config) -> Option<sawabona_core::pubsub::PlanPubSub> {
    let redis = config.redis.as_ref()?;
    match sawabona_core::pubsub::PlanPubSub::new(redis.url.as_str()).await {
        Ok(p) => Some(p),
        Err(e) => {
            utils::print_warning(&format!(
                "plan-change broadcast unavailable ({e}); gateways will serve the \
                 previous plan until their cache TTL expires"
            ));
            None
        }
    }
}

async fn create_plan(
    db: &sqlx::Pool<sqlx::Postgres>,
    config: &Config,
    product_slug: Option<String>,
) -> Result<()> {
    println!("{}", "Creating new plan...".cyan());

    let product_id = match product_slug {
        Some(slug) => {
            let product = ProductRepository::get_by_slug(db, &slug)
                .await
                .into_diagnostic()?
                .ok_or_else(|| miette::miette!("no product with slug '{slug}'"))?;
            println!("Product: {} ({})", product.name, product.slug);
            product.id
        }
        None => {
            let products = ProductRepository::get_all(db).await.into_diagnostic()?;
            if products.is_empty() {
                utils::print_error("No products found. Create a product first.");
                return Ok(());
            }
            let product_names: Vec<&str> = products.iter().map(|p| &p.name[..]).collect();
            let product_idx =
                utils::select_from_list("Select product:", &product_names).into_diagnostic()?;
            products[product_idx].id
        }
    };

    let name = utils::get_input("Plan name:").into_diagnostic()?;

    let tier = utils::get_input("Tier (product-defined, e.g. free, pro, enterprise):")
        .into_diagnostic()?;

    let price_monthly_str = utils::get_input("Monthly price in cents (e.g., 9999 for $99.99):")?;
    let price_monthly: i64 = price_monthly_str.parse().into_diagnostic()?;

    let price_annual_str =
        utils::get_optional_input("Annual price in cents (optional):").into_diagnostic()?;
    let price_annual =
        utils::parse_optional_number::<i64>(price_annual_str, "price_annual").into_diagnostic()?;

    let max_devices_str = utils::get_optional_input("Max devices (optional):").into_diagnostic()?;
    let max_devices =
        utils::parse_optional_number::<i32>(max_devices_str, "max_devices").into_diagnostic()?;

    let max_api_calls_str =
        utils::get_optional_input("Max API calls per month (optional):").into_diagnostic()?;
    let max_api_calls = utils::parse_optional_number::<i64>(max_api_calls_str, "max_api_calls")
        .into_diagnostic()?;
    catalog::validate_plan_numbers(
        price_monthly,
        price_annual,
        max_devices,
        max_api_calls,
        None,
    )
    .into_diagnostic()?;

    let description = utils::get_optional_input("Description (optional):").into_diagnostic()?;

    // One call, and the rules come with it. This command wrote the plan row on
    // its own: no blank-tier check, no active-product check, neither uniqueness
    // check, no schema validation — and, worst of the list, no revision row.
    // A catalog change with no revision breaks the append-only audit chain, and
    // every plan created here since the chain existed is missing from it.
    //
    // It also never announced the write, so each consuming gateway kept serving
    // the previous plan from its L1 cache until the TTL expired. `actor` is the
    // marker this CLI leaves in the audit chain: the operator is at a terminal,
    // not behind an API key.
    let plan = catalog::create_plan(
        db,
        catalog::NewPlan {
            product_id,
            name,
            slug: None,
            tier,
            price_monthly,
            price_annual,
            max_devices,
            max_api_calls,
            description,
            features: None,
            lease_ttl_secs: None,
            device_capped: None,
            metadata: serde_json::json!({}),
            actor: Some("cli".to_string()),
        },
        plan_pubsub(config).await.as_ref(),
    )
    .await
    .map_err(|e| miette::miette!("{e}"))?;
    utils::print_success(&format!("Plan created: {}", plan.name));
    crate::commands::db::refresh_catalog_if_kept(db).await;

    Ok(())
}

async fn list_plans(
    db: &sqlx::Pool<sqlx::Postgres>,
    product_id: Option<String>,
    tier: Option<String>,
) -> Result<()> {
    let plans = if let Some(pid) = product_id {
        let product_uuid = Uuid::parse_str(&pid).into_diagnostic()?;
        PlanRepository::get_by_product(db, product_uuid)
            .await
            .into_diagnostic()?
    } else {
        PlanRepository::get_all(db).await.into_diagnostic()?
    };

    if plans.is_empty() {
        utils::print_info("No plans found.");
        return Ok(());
    }

    let mut table = utils::create_table(vec![
        "ID", "Name", "Tier", "Price/mo", "Price/yr", "Devices", "Active",
    ]);

    for plan in plans {
        if let Some(ref t) = tier {
            if plan.tier.to_string().as_str() != t.as_str() {
                continue;
            }
        }

        let price_monthly = utils::format_currency(plan.price_monthly);
        let price_annual = plan
            .price_annual
            .map(utils::format_currency)
            .unwrap_or_else(|| "-".to_string());
        let max_devices = plan
            .max_devices
            .map(|d| d.to_string())
            .unwrap_or_else(|| "-".to_string());
        let active_display = if plan.is_active {
            "✓".green().to_string()
        } else {
            "✗".red().to_string()
        };

        table.add_row(vec![
            plan.id.to_string()[..8].to_string(),
            plan.name.clone(),
            plan.tier.to_string(),
            price_monthly,
            price_annual,
            max_devices,
            active_display.to_string(),
        ]);
    }

    println!("{}", table);
    Ok(())
}

async fn update_plan(db: &sqlx::Pool<sqlx::Postgres>, config: &Config, id: &str) -> Result<()> {
    let plan_id = Uuid::parse_str(id).into_diagnostic()?;
    let mut plan = match PlanRepository::get_by_id(db, plan_id)
        .await
        .into_diagnostic()?
    {
        Some(p) => p,
        None => {
            utils::print_error("Plan not found");
            return Ok(());
        }
    };

    println!("{}", "Updating plan...".cyan());
    println!("Current values:");
    println!("  Name: {}", plan.name.cyan());
    println!("  Tier: {}", plan.tier.to_string().cyan());
    println!(
        "  Monthly Price: {}",
        utils::format_currency(plan.price_monthly).cyan()
    );
    if let Some(annual) = plan.price_annual {
        println!("  Annual Price: {}", utils::format_currency(annual).cyan());
    }
    if let Some(devices) = plan.max_devices {
        println!("  Max Devices: {}", devices.to_string().cyan());
    }
    if let Some(api_limit) = plan.max_api_calls {
        println!("  API Calls Limit: {}", api_limit.to_string().cyan());
    }
    if let Some(desc) = &plan.description {
        println!("  Description: {}", desc.cyan());
    }
    println!();

    // Update name
    if let Ok(Some(name)) = utils::get_optional_input("New name (leave empty to skip):") {
        plan.name = name;
    }

    // Update tier
    if let Ok(Some(tier_str)) = utils::get_optional_input("New tier (leave empty to skip):") {
        if !tier_str.trim().is_empty() {
            plan.tier = tier_str;
        }
    }

    // Update monthly pricing
    if let Ok(Some(price_str)) =
        utils::get_optional_input("New monthly price in cents (leave empty to skip):")
    {
        match price_str.parse::<i64>() {
            Ok(price) => plan.price_monthly = price,
            Err(_) => return Err(miette::miette!("Invalid price format")),
        }
    }

    // Update annual pricing
    if let Ok(Some(price_str)) =
        utils::get_optional_input("New annual price in cents (leave empty to skip):")
    {
        match price_str.parse::<i64>() {
            Ok(price) => plan.price_annual = Some(price),
            Err(_) => return Err(miette::miette!("Invalid price format")),
        }
    }

    // Update device limits
    if let Ok(Some(devices_str)) =
        utils::get_optional_input("New max devices (leave empty to skip):")
    {
        match devices_str.parse::<i32>() {
            Ok(devices) => plan.max_devices = Some(devices),
            Err(_) => return Err(miette::miette!("Invalid device count format")),
        }
    }

    // Update API limits
    if let Ok(Some(api_str)) =
        utils::get_optional_input("New API calls limit (leave empty to skip):")
    {
        match api_str.parse::<i64>() {
            Ok(api_limit) => plan.max_api_calls = Some(api_limit),
            Err(_) => return Err(miette::miette!("Invalid API limit format")),
        }
    }

    // Update description
    if let Ok(Some(desc)) = utils::get_optional_input("New description (leave empty to skip):") {
        plan.description = Some(desc);
    }

    plan.updated_at = chrono::Utc::now();
    // The service commits and then ANNOUNCES. This command used to update the
    // row and stop, so every consuming gateway kept serving the previous plan
    // from its L1 cache until the TTL expired — up to five minutes of selling
    // at the old price. `None` for the revision: this command does not touch
    // metadata, and the chain records metadata history, not every price edit.
    catalog::update_plan(db, &plan, None, plan_pubsub(config).await.as_ref())
        .await
        .map_err(|e| miette::miette!("{e}"))?;
    utils::print_success("Plan updated successfully");
    crate::commands::db::refresh_catalog_if_kept(db).await;

    Ok(())
}

async fn delete_plan(db: &sqlx::Pool<sqlx::Postgres>, id: &str) -> Result<()> {
    let plan_id = Uuid::parse_str(id).into_diagnostic()?;

    let confirmed =
        utils::confirm_action("Are you sure you want to delete this plan?").into_diagnostic()?;

    if !confirmed {
        utils::print_info("Deletion cancelled");
        return Ok(());
    }

    PlanRepository::delete(db, plan_id)
        .await
        .into_diagnostic()?;
    utils::print_success("Plan deleted successfully");
    crate::commands::db::refresh_catalog_if_kept(db).await;

    Ok(())
}
