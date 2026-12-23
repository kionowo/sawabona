//! Sawabona REST API Server
//!
//! Main entry point for the Actix-web based REST API server.

use actix_web::{web, HttpServer};
use sawabona_api::{create_router, init};
use sawabona_core::init_logging;
use sawabona_core::prelude::*;
use tracing::{error, info};

#[actix_web::main]
async fn main() -> std::io::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        std::process::exit(healthcheck());
    }

    // Load configuration
    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Failed to load configuration: {}", e);
            std::process::exit(1);
        }
    };

    // Initialize logging
    init_logging(&config.logging);
    for warning in &config.startup_warnings {
        tracing::warn!("{warning}");
    }

    info!("Starting Sawabona API Server");
    // Redact credentials — never log the raw DSN (it embeds user:password).
    info!(
        "Database: {}",
        sawabona_core::config::redact_url(&config.database.url)
    );

    // Initialize API (database, migrations, etc.)
    let app_state = match init(config).await {
        Ok(state) => state,
        Err(e) => {
            error!("Failed to initialize API: {}", e);
            std::process::exit(1);
        }
    };

    let app_state = web::Data::new(app_state);

    info!(
        "Server listening on http://{}:{}",
        app_state.config().server.host,
        app_state.config().server.port
    );

    // Start HTTP server with graceful shutdown (30s timeout for in-flight requests)
    let app_state_clone = app_state.clone();
    let result = HttpServer::new(move || create_router(app_state_clone.clone()))
        .bind(format!(
            "{}:{}",
            app_state.config().server.host,
            app_state.config().server.port
        ))?
        .shutdown_timeout(30)
        .run()
        .await;

    info!("Server stopped");
    result
}

/// `sawabona-api --healthcheck`: exit 0 when this container's server answers
/// `GET /health` with a 2xx, 1 otherwise. The image's HEALTHCHECK runs it, so
/// the runtime stage needs no curl — and no OpenSSL, which curl brought in.
///
/// Plain HTTP on the loopback, on the port the server reads
/// (`SAWABONA_SERVER__PORT`, 8000 by default). Configuration is not loaded:
/// a probe that needed the database URL and the secrets would fail for
/// reasons that say nothing about whether the server is up.
fn healthcheck() -> i32 {
    use std::io::{Read as _, Write as _};
    use std::time::Duration;

    let host = match std::env::var("SAWABONA_SERVER__HOST").as_deref() {
        Ok("0.0.0.0") | Ok("::") | Ok("[::]") | Ok("") | Err(_) => "127.0.0.1".to_string(),
        Ok(h) => h.to_string(),
    };
    let port = std::env::var("SAWABONA_SERVER__PORT").unwrap_or_else(|_| "8000".to_string());
    let probe = || -> std::io::Result<bool> {
        let addr = std::net::ToSocketAddrs::to_socket_addrs(&(
            host.as_str(),
            port.parse().unwrap_or(8000),
        ))?
        .next()
        .ok_or_else(|| std::io::Error::other("no address"))?;
        let mut stream = std::net::TcpStream::connect_timeout(&addr, Duration::from_secs(3))?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
        let mut head = [0u8; 12];
        stream.read_exact(&mut head)?;
        // "HTTP/1.1 200" — the status code's first digit.
        Ok(head.starts_with(b"HTTP/1.") && head[9] == b'2')
    };
    match probe() {
        Ok(true) => 0,
        Ok(false) => {
            eprintln!("healthcheck: /health did not answer 2xx");
            1
        }
        Err(e) => {
            eprintln!("healthcheck: {e}");
            1
        }
    }
}
