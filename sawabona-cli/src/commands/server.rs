//! Server commands

use crate::utils;
use actix_web::web;
use clap::Subcommand;
use miette::{IntoDiagnostic, Result};
use owo_colors::OwoColorize;
use sawabona_api::create_router;
use sawabona_core::config::Config;
use sawabona_core::logging::init_logging;

#[derive(Subcommand)]
pub enum ServerCommand {
    /// Start the API server
    Start,
    /// Stop the API server
    Stop,
    /// Check server status
    Status,
}

pub async fn handle(cmd: ServerCommand) -> Result<()> {
    match cmd {
        ServerCommand::Start => start_server().await?,
        ServerCommand::Stop => stop_server().await?,
        ServerCommand::Status => server_status().await?,
    }

    Ok(())
}

async fn start_server() -> Result<()> {
    let config = Config::from_env().into_diagnostic()?;

    println!("{}", "Starting Sawabona API Server...".cyan());
    println!("Host: {}", config.server.host.green());
    println!("Port: {}", config.server.port.to_string().green());
    println!("Environment: {}", config.server.environment.green());

    // Initialize logging
    init_logging(&config.logging);

    // Initialize API
    let state = sawabona_api::init(config.clone()).await.into_diagnostic()?;
    let app_state = web::Data::new(state);

    println!(
        "{}",
        format!(
            "✓ Server listening on http://{}:{}",
            config.server.host, config.server.port
        )
        .green()
    );

    // Start server
    let app_state_clone = app_state.clone();
    actix_web::HttpServer::new(move || create_router(app_state_clone.clone()))
        .bind(format!("{}:{}", config.server.host, config.server.port))
        .into_diagnostic()?
        .run()
        .await
        .into_diagnostic()?;

    Ok(())
}

async fn stop_server() -> Result<()> {
    println!("{}", "Server Stop Command".bold());
    println!();
    println!("To stop the running server:");
    println!(
        "  1. Press {} in the terminal where the server is running",
        "Ctrl+C".yellow()
    );
    println!("  2. Or use: {}", "pkill -f 'sawabona server start'".cyan());
    println!();
    utils::print_info("Server graceful shutdown will close all connections and save state");

    Ok(())
}

async fn server_status() -> Result<()> {
    let config = Config::from_env().into_diagnostic()?;

    println!("{}", "Server Status".bold());
    println!();

    // Try to connect to the server
    let url = format!(
        "http://{}:{}/health",
        config.server.host, config.server.port
    );
    match reqwest::get(&url).await {
        Ok(response) => {
            if response.status().is_success() {
                let status_msg = format!(
                    "Server is RUNNING at {}:{}",
                    config.server.host, config.server.port
                );
                utils::print_success(&status_msg);
                println!("Status Code: {}", response.status().to_string().green());
            } else {
                utils::print_error(&format!("Server returned status: {}", response.status()));
            }
        }
        Err(_) => {
            let error_msg = format!(
                "Server is NOT RUNNING at {}:{}",
                config.server.host, config.server.port
            );
            utils::print_error(&error_msg);
            println!("Start the server with: {}", "sawabona server start".cyan());
        }
    }

    Ok(())
}
