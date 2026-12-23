//! Payment provider template initialization commands

use crate::utils;
use clap::Subcommand;
use miette::{IntoDiagnostic, Result};
use owo_colors::OwoColorize;
use std::fs;
use std::path::Path;

#[derive(Subcommand)]
pub enum InitCommand {
    /// Initialize a payment provider template
    Provider {
        /// Payment provider name — one of the slugs the engine answers to
        #[arg(long)]
        provider: String,
        /// Output directory for the template
        #[arg(long, default_value = ".")]
        output: String,
    },
}

pub async fn handle(cmd: InitCommand) -> Result<()> {
    match cmd {
        InitCommand::Provider { provider, output } => init_provider(&provider, &output).await?,
    }

    Ok(())
}

async fn init_provider(provider: &str, output: &str) -> Result<()> {
    let provider_lower = provider.to_lowercase();

    // **Asked of the enum, not listed here.** A fourth hand-written copy of the
    // provider names would go stale the same way the others did today: the
    // engine gained a sixth provider and this command would have refused to
    // scaffold it while every other path accepted it.
    if provider_lower
        .parse::<sawabona_core::services::payments::PaymentProvider>()
        .is_err()
    {
        let valid: Vec<String> = sawabona_core::services::payments::PaymentProvider::ALL
            .iter()
            .map(|p| p.to_string())
            .collect();
        return Err(miette::miette!(
            "Invalid provider: {}. Valid providers are: {}",
            provider,
            valid.join(", ")
        ));
    }

    println!(
        "{}",
        format!("Initializing {} payment provider template", provider_lower).bold()
    );
    println!();

    // Create output directory
    let output_path = Path::new(output);
    if !output_path.exists() {
        fs::create_dir_all(output_path).into_diagnostic()?;
        utils::print_success(&format!("Created directory: {}", output));
    }

    // Copy template files from templates/sawabona-starter-{provider}/
    let template_dir = format!("templates/sawabona-starter-{}", provider_lower);

    if !Path::new(&template_dir).exists() {
        // Two different situations end here, and they have different remedies:
        // the command is being run from somewhere else, or this provider is
        // supported by the engine and has no starter template. Saying which
        // is the difference between "cd" and "there is nothing to scaffold".
        let templates_root = Path::new("templates");
        if !templates_root.exists() {
            return Err(miette::miette!(
                "No `templates/` directory here. Run this from the sawabona/ root \
                 of a checkout: the starter templates are files in the repository, \
                 not something the CLI carries."
            ));
        }
        let mut available: Vec<String> = fs::read_dir(templates_root)
            .into_diagnostic()?
            .filter_map(|entry| {
                let name = entry.ok()?.file_name().to_string_lossy().into_owned();
                name.strip_prefix("sawabona-starter-").map(str::to_string)
            })
            .collect();
        available.sort();
        return Err(miette::miette!(
            "{} is a provider this engine supports, but it has no starter template. \
             Templates exist for: {}. Point the provider at the engine's webhook \
             intake directly (docs/examples/webhooks/README.md), or start from the \
             closest template and change its provider.",
            provider_lower,
            available.join(", ")
        ));
    }

    // Copy template to output directory
    copy_dir_recursive(&template_dir, output).into_diagnostic()?;

    // **Point the dependencies at this engine checkout.**
    //
    // The template sits two levels inside the repository, so it depends on the
    // engine by a relative path — and nothing here is published to a registry,
    // so a path is the only kind of dependency that can work. Copied anywhere
    // else those paths resolve to nothing, and the project a customer was just
    // told to `cargo run` does not build. Rewritten to where the engine
    // actually is, it builds from any directory.
    let engine_root = std::env::current_dir()
        .and_then(|d| d.canonicalize())
        .into_diagnostic()?;
    let manifest = output_path.join("Cargo.toml");
    let text = fs::read_to_string(&manifest).into_diagnostic()?;
    let rewritten = text.replace(
        "path = \"../../",
        &format!("path = \"{}/", engine_root.display()),
    );
    if rewritten != text {
        fs::write(&manifest, rewritten).into_diagnostic()?;
        utils::print_success(&format!(
            "Dependencies point at this engine checkout: {}",
            engine_root.display()
        ));
    }

    println!();
    utils::print_success(&format!("Template initialized successfully in: {}", output));
    println!();
    println!("{}", "Next steps:".bold());
    println!("1. cd {}", output);
    println!("2. cp .env.example .env");
    println!("3. Edit .env with your {} credentials", provider_lower);
    println!("4. cargo run");
    println!();
    println!("{}", "Documentation:".bold());
    println!("- README.md - Quick start guide");
    println!("- .env.example - Environment variables");
    println!("- src/main.rs - Example usage");

    Ok(())
}

/// What a template is, and what is merely sitting next to it.
///
/// The template directories live inside the engine repository, so anyone who
/// has built one leaves a `target/` beside it — 1.2 GB of build artefacts that
/// this copied into the customer's new project along with the four files that
/// are actually the template. `Cargo.lock` goes too: it pins the engine's own
/// resolution, and a fresh project should resolve its own.
fn is_not_part_of_the_template(name: &std::ffi::OsStr) -> bool {
    matches!(
        name.to_str(),
        Some("target") | Some("Cargo.lock") | Some(".git") | Some(".env")
    )
}

fn copy_dir_recursive(src: &str, dst: &str) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;

    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let file_name = entry.file_name();
        if is_not_part_of_the_template(&file_name) {
            continue;
        }
        let dest_path = Path::new(dst).join(&file_name);

        if path.is_dir() {
            let src = path.to_str().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Invalid UTF-8 in path: {:?}", path),
                )
            })?;
            let dst = dest_path.to_str().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Invalid UTF-8 in path: {:?}", dest_path),
                )
            })?;
            copy_dir_recursive(src, dst)?;
        } else {
            fs::copy(&path, &dest_path)?;
        }
    }

    Ok(())
}
