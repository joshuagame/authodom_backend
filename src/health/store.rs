use sqlx::PgPool;
use thiserror::Error;

#[derive(Clone)]
pub struct PgHealthStore {
    pool: PgPool,
}

#[derive(Debug, Error)]
pub enum HealthStoreError {
    #[error("PostgreSQL health query failed")]
    Database(#[from] sqlx::Error),
}

impl PgHealthStore {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Executes a minimal query against `PostgreSQL`.
    ///
    /// # Errors
    ///
    /// Returns [`HealthStoreError`] when a connection cannot be acquired or
    /// the query fails.
    pub async fn check(&self) -> Result<(), HealthStoreError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map(|_| ())
            .map_err(HealthStoreError::from)
    }
}
