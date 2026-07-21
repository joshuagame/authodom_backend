use std::sync::Arc;

use thiserror::Error;

use super::{
    domain::AuditEvent,
    store::{AuditStoreError, PgAuditStore},
};

#[derive(Clone)]
pub struct AuditService {
    store: Arc<PgAuditStore>,
}

#[derive(Debug, Error)]
pub enum AuditServiceError {
    #[error("audit store is unavailable")]
    Store(#[from] AuditStoreError),
}

impl AuditService {
    #[must_use]
    pub const fn new(store: Arc<PgAuditStore>) -> Self {
        Self { store }
    }

    /// Records one audit event.
    ///
    /// # Errors
    ///
    /// Returns [`AuditServiceError`] when persistence fails.
    pub async fn record(&self, event: &AuditEvent) -> Result<(), AuditServiceError> {
        self.store.insert_event(event).await?;
        Ok(())
    }
}
