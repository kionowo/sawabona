//! Interactive CLI mode

use crate::utils;
use clap::Subcommand;
use miette::Result;
use owo_colors::OwoColorize;

#[derive(Subcommand)]
pub enum InteractiveCommand {
    /// Start interactive mode
    #[command(alias = "start")]
    Run,
}

pub async fn handle(cmd: InteractiveCommand) -> Result<()> {
    match cmd {
        InteractiveCommand::Run => run_interactive().await?,
    }

    Ok(())
}

async fn run_interactive() -> Result<()> {
    println!("{}", "Sawabona Interactive CLI".bold().cyan());
    println!();
    println!("Available commands:");
    println!("  {} - License management", "license".green());
    println!("  {} - Product management", "product".green());
    println!("  {} - Plan management", "plan".green());
    println!("  {} - Database operations", "db".green());
    println!("  {} - Server management", "server".green());
    println!("  {} - Configuration", "config".green());
    println!("  {} - Health checks", "health".green());
    println!("  {} - Exit interactive mode", "exit".red());
    println!();

    loop {
        let command = utils::get_input("Enter command (or 'help' for more info)")?;

        match command.trim().to_lowercase().as_str() {
            "exit" | "quit" => {
                println!("{}", "Goodbye!".cyan());
                break;
            }
            "help" => {
                println!();
                println!("Interactive mode allows you to run Sawabona CLI commands interactively.");
                println!("Type a command name to see available subcommands.");
                println!();
            }
            "license" => {
                println!();
                println!("License commands:");
                println!("  {} - Create a new license", "create".green());
                println!("  {} - List licenses", "list".green());
                println!("  {} - Validate a license", "validate".green());
                println!("  {} - Revoke a license", "revoke".green());
                println!("  {} - Rotate a license key", "rotate-key".green());
                println!();
            }
            "product" => {
                println!();
                println!("Product commands:");
                println!("  {} - Create a new product", "create".green());
                println!("  {} - List products", "list".green());
                println!("  {} - Update a product", "update".green());
                println!("  {} - Delete a product", "delete".green());
                println!();
            }
            "plan" => {
                println!();
                println!("Plan commands:");
                println!("  {} - Create a new plan", "create".green());
                println!("  {} - List plans", "list".green());
                println!("  {} - Update a plan", "update".green());
                println!("  {} - Delete a plan", "delete".green());
                println!();
            }
            "db" => {
                println!();
                println!("Database commands:");
                println!("  {} - Initialize database", "init".green());
                println!("  {} - Run migrations", "migrate".green());
                println!("  {} - Reset database", "reset".green());
                println!("  {} - Seed with test data", "seed".green());
                println!("  {} - Show database status", "status".green());
                println!("  {} - Backup database", "backup".green());
                println!("  {} - Restore database", "restore".green());
                println!();
            }
            "server" => {
                println!();
                println!("Server commands:");
                println!("  {} - Start the API server", "start".green());
                println!("  {} - Stop the API server", "stop".green());
                println!("  {} - Check server status", "status".green());
                println!();
            }
            "config" => {
                println!();
                println!("Configuration commands:");
                println!("  {} - Show current configuration", "show".green());
                println!("  {} - Validate configuration", "validate".green());
                println!();
            }
            "health" => {
                println!();
                println!("Health check commands:");
                println!("  {} - Run comprehensive health check", "check".green());
                println!();
            }
            _ => {
                utils::print_error(&format!(
                    "Unknown command: '{}'. Type 'help' for available commands.",
                    command
                ));
                println!();
            }
        }
    }

    Ok(())
}
