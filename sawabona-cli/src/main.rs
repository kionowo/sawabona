//! Sawabona CLI
//!
//! Command-line interface for managing Sawabona licenses and configurations.

use clap::{Parser, Subcommand};
use owo_colors::OwoColorize;
use sawabona_core::logging::init_logging;
use sawabona_core::prelude::*;
use std::error::Error;

mod catalog;
mod commands;
mod utils;

use commands::{config, db, health, init, interactive, key, license, plan, product, server};

#[derive(Parser)]
#[command(name = "sawabona")]
#[command(about = "Sawabona License Management CLI", long_about = None)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Database management commands
    #[command(subcommand)]
    Db(db::DbCommand),

    /// License management commands
    #[command(subcommand)]
    License(license::LicenseCommand),

    /// Product management commands
    #[command(subcommand)]
    Product(product::ProductCommand),

    /// Plan management commands
    #[command(subcommand)]
    Plan(plan::PlanCommand),

    /// Server management commands
    #[command(subcommand)]
    Server(server::ServerCommand),

    /// Configuration commands
    #[command(subcommand)]
    Config(config::ConfigCommand),

    /// Health check commands
    #[command(subcommand)]
    Health(health::HealthCommand),

    /// Interactive mode
    #[command(subcommand)]
    Interactive(interactive::InteractiveCommand),

    /// Initialize payment provider templates
    #[command(subcommand)]
    Init(init::InitCommand),

    /// API key tools: `key hash` prints the Argon2id hash to configure
    #[command(subcommand)]
    Key(key::KeyCommand),

    /// Show version information
    Version,
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn Error>> {
    let cli = Cli::parse();

    // Version command doesn't need config
    if matches!(cli.command, Commands::Version) {
        println!("{}", "Sawabona CLI".bold());
        println!("Version: {}", env!("CARGO_PKG_VERSION").green());
        println!("License: {}", env!("CARGO_PKG_LICENSE").cyan());
        return Ok(());
    }

    // Hashing a key needs no configuration, no database and no logging: it
    // reads the key from stdin and prints the hash, nothing else.
    // Its errors are printed with their message (`Display`), not the
    // `Debug` form `main` would print — and none of them carries the key.
    if let Commands::Key(cmd) = cli.command {
        if let Err(e) = key::handle(cmd) {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return Ok(());
    }

    // Initialize logging for all other commands
    let config = Config::from_env()?;
    init_logging(&config.logging);

    match cli.command {
        Commands::Db(cmd) => db::handle(cmd).await?,
        Commands::License(cmd) => license::handle(cmd).await?,
        Commands::Product(cmd) => product::handle(cmd).await?,
        Commands::Plan(cmd) => plan::handle(cmd).await?,
        Commands::Server(cmd) => server::handle(cmd).await?,
        Commands::Config(cmd) => config::handle(cmd).await?,
        Commands::Health(cmd) => health::handle(cmd).await?,
        Commands::Interactive(cmd) => interactive::handle(cmd).await?,
        Commands::Init(cmd) => init::handle(cmd).await?,
        Commands::Version | Commands::Key(_) => unreachable!(),
    }

    Ok(())
}
