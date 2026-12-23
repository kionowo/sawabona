//! Health check commands

use crate::utils;
use clap::Subcommand;
use miette::{IntoDiagnostic, Result};
use owo_colors::OwoColorize;
use sawabona_core::config::Config;

#[derive(Subcommand)]
pub enum HealthCommand {
    /// Run comprehensive health check
    Check,
}

pub async fn handle(cmd: HealthCommand) -> Result<()> {
    match cmd {
        HealthCommand::Check => check_health().await?,
    }

    Ok(())
}

async fn check_health() -> Result<()> {
    println!("{}", "Running health checks...".cyan());
    println!();

    let config = Config::from_env().into_diagnostic()?;
    let mut all_healthy = true;

    // Database connectivity
    println!("{}", "Database Connectivity:".bold());
    match sawabona_core::db::create_pool(&config.database).await {
        Ok(db) => match sqlx::query("SELECT 1").fetch_one(&db).await {
            Ok(_) => {
                utils::print_success("Database connection OK");
            }
            Err(e) => {
                utils::print_error(&format!("Database query failed: {}", e));
                all_healthy = false;
            }
        },
        Err(e) => {
            utils::print_error(&format!("Database connection failed: {}", e));
            all_healthy = false;
        }
    }

    // Server configuration
    println!("\n{}", "Server Configuration:".bold());
    println!("  Host: {}", config.server.host.green());
    println!("  Port: {}", config.server.port.to_string().green());
    println!("  Environment: {}", config.server.environment.green());
    utils::print_success("Server configuration OK");

    // Logging configuration
    println!("\n{}", "Logging Configuration:".bold());
    println!("  Level: {}", config.logging.level.green());
    println!("  JSON Format: {}", config.logging.json.to_string().green());
    utils::print_success("Logging configuration OK");

    // Summary
    println!();
    if all_healthy {
        println!("{}", "✓ All health checks passed".green().bold());
    } else {
        println!("{}", "✗ Some health checks failed".red().bold());
    }

    Ok(())
}
