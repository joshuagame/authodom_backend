use sqlx::{PgPool, Postgres, Transaction, postgres::PgPoolOptions};

use crate::config::DatabaseConfig;

/// Builds a `PostgreSQL` pool and establishes its configured minimum connections.
///
/// # Errors
///
/// Returns [`sqlx::Error`] when `PostgreSQL` cannot be reached or the pool cannot
/// establish its initial connections.
pub async fn connect_pool(config: &DatabaseConfig) -> Result<PgPool, sqlx::Error> {
    PgPoolOptions::new()
        .min_connections(config.min_connections)
        .max_connections(config.max_connections)
        .acquire_timeout(config.acquire_timeout())
        .connect(&config.url)
        .await
}

#[derive(Clone)]
pub struct PgUnitOfWork {
    pool: PgPool,
}

impl PgUnitOfWork {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Starts an explicit transaction for a multi-store use case.
    ///
    /// # Errors
    ///
    /// Returns [`sqlx::Error`] when `PostgreSQL` cannot acquire a connection or
    /// begin the transaction.
    pub async fn begin(&self) -> Result<Transaction<'_, Postgres>, sqlx::Error> {
        self.pool.begin().await
    }
}
