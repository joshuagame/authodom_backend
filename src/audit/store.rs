use sqlx::PgPool;
use thiserror::Error;

use super::domain::AuditEvent;

#[derive(Clone)]
pub struct PgAuditStore {
    pool: PgPool,
}

#[derive(Debug, Error)]
pub enum AuditStoreError {
    #[error("audit persistence operation failed")]
    Database(#[from] sqlx::Error),
}

impl PgAuditStore {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Persists one audit event.
    ///
    /// # Errors
    ///
    /// Returns [`AuditStoreError`] when `PostgreSQL` cannot save the event.
    pub async fn insert_event(&self, event: &AuditEvent) -> Result<(), AuditStoreError> {
        sqlx::query(INSERT_AUDIT_EVENT)
            .bind(event.actor_user_id)
            .bind(&event.action)
            .bind(&event.resource_type)
            .bind(event.resource_id.as_deref())
            .bind(event.outcome.as_str())
            .bind(event.request_id)
            .bind(&event.metadata)
            .execute(&self.pool)
            .await?;

        Ok(())
    }
}

const INSERT_AUDIT_EVENT: &str = r"
    INSERT INTO audit_events (
        actor_user_id,
        action,
        resource_type,
        resource_id,
        outcome,
        request_id,
        metadata
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7)
";
