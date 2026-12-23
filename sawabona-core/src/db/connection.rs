//! Database connection management

use crate::config::DatabaseConfig;
use crate::error::Result;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Pool, Postgres};
use std::time::Duration;
use tracing::info;

/// Database connection pool type
pub type Database = Pool<Postgres>;

/// Create a database connection pool
pub async fn create_pool(config: &DatabaseConfig) -> Result<Database> {
    info!(
        "Creating database pool with max_connections: {}",
        config.max_connections
    );

    let pool = PgPoolOptions::new()
        .max_connections(config.max_connections)
        .acquire_timeout(Duration::from_secs(config.connection_timeout))
        .connect(&config.url)
        .await?;

    info!("Database pool created successfully");
    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_database_config_default() {
        let config = DatabaseConfig {
            url: "postgres://localhost/sawabona".to_string(),
            max_connections: 10,
            connection_timeout: 30,
            auto_migrate: true,
        };

        assert_eq!(config.max_connections, 10);
        assert_eq!(config.connection_timeout, 30);
    }
}
