//! Configuration management commands

use crate::utils;
use clap::Subcommand;
use miette::{IntoDiagnostic, Result};
use owo_colors::OwoColorize;
use sawabona_core::config::Config;

#[derive(Subcommand)]
pub enum ConfigCommand {
    /// Validate configuration
    Validate,
    /// Show current configuration
    Show,
}

pub async fn handle(cmd: ConfigCommand) -> Result<()> {
    match cmd {
        ConfigCommand::Validate => validate_config().await?,
        ConfigCommand::Show => show_config().await?,
    }

    Ok(())
}

async fn validate_config() -> Result<()> {
    println!("{}", "Validating configuration...".cyan());

    let config = Config::from_env().into_diagnostic()?;

    // Check database configuration
    println!("\n{}", "Database Configuration:".bold());
    match sawabona_core::db::create_pool(&config.database).await {
        Ok(_) => {
            utils::print_success("Database connection successful");
        }
        Err(e) => {
            utils::print_error(&format!("Database connection failed: {}", e));
        }
    }

    // Check server configuration
    println!("\n{}", "Server Configuration:".bold());
    utils::print_success(&format!("Host: {}", config.server.host));
    utils::print_success(&format!("Port: {}", config.server.port));
    utils::print_success(&format!("Environment: {}", config.server.environment));

    // Check logging configuration
    println!("\n{}", "Logging Configuration:".bold());
    utils::print_success(&format!("Level: {}", config.logging.level));
    utils::print_success(&format!("JSON Format: {}", config.logging.json));

    println!("\n{}", "✓ Configuration validation complete".green().bold());

    Ok(())
}

async fn show_config() -> Result<()> {
    let config = Config::from_env().into_diagnostic()?;

    println!("{}", "Current Configuration:".bold());
    println!();

    println!("{}", "Server:".bold());
    println!("  Host: {}", config.server.host.cyan());
    println!("  Port: {}", config.server.port.to_string().cyan());
    println!("  Environment: {}", config.server.environment.cyan());

    println!("\n{}", "Database:".bold());
    // Mask the password in the connection string
    let masked_url = mask_connection_string(&config.database.url);
    println!("  URL: {}", masked_url.cyan());
    println!(
        "  Max Connections: {}",
        config.database.max_connections.to_string().cyan()
    );

    println!("\n{}", "Logging:".bold());
    println!("  Level: {}", config.logging.level.cyan());
    println!("  JSON Format: {}", config.logging.json.to_string().cyan());

    Ok(())
}

fn mask_connection_string(url: &str) -> String {
    // Replace password with masked value
    if let Some(at_pos) = url.rfind('@') {
        if let Some(colon_pos) = url[..at_pos].rfind(':') {
            let before_password = &url[..colon_pos + 1];
            let after_password = &url[at_pos..];
            return format!("{}***{}", before_password, after_password);
        }
    }
    url.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mask_standard_url() {
        let masked = mask_connection_string("postgres://user:password@host/db");
        assert_eq!(masked, "postgres://user:***@host/db");
    }

    #[test]
    fn test_mask_no_password() {
        let masked = mask_connection_string("postgres://host/db");
        assert_eq!(masked, "postgres://host/db");
    }

    #[test]
    fn test_mask_empty() {
        let masked = mask_connection_string("");
        assert_eq!(masked, "");
    }

    #[test]
    fn test_mask_with_port() {
        let masked = mask_connection_string("postgres://user:pass@host:5432/db");
        assert_eq!(masked, "postgres://user:***@host:5432/db");
    }
}
