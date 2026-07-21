use thiserror::Error;

use super::store::{HealthStoreError, PgHealthStore};

pub struct HealthService {
    store: PgHealthStore,
}

#[derive(Debug, Error)]
pub enum HealthServiceError {
    #[error("database is unavailable")]
    DatabaseUnavailable(#[from] HealthStoreError),
}

impl HealthService {
    #[must_use]
    pub const fn new(store: PgHealthStore) -> Self {
        Self { store }
    }

    /// Checks every dependency required to serve application requests.
    ///
    /// # Errors
    ///
    /// Returns [`HealthServiceError`] when `PostgreSQL` is unavailable.
    pub async fn readiness(&self) -> Result<(), HealthServiceError> {
        self.store.check().await?;
        Ok(())
    }
}
