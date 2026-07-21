use std::sync::Arc;

use thiserror::Error;
use uuid::Uuid;

use super::{
    domain::Role,
    store::{PgRoleStore, RoleStoreError},
};

pub struct RoleService {
    store: Arc<PgRoleStore>,
}

#[derive(Debug, Error)]
pub enum RoleServiceError {
    #[error("role store is unavailable")]
    Store(#[from] RoleStoreError),
}

impl RoleService {
    #[must_use]
    pub const fn new(store: Arc<PgRoleStore>) -> Self {
        Self { store }
    }

    /// Returns the requested role, or `None` when it does not exist.
    ///
    /// # Errors
    ///
    /// Returns [`RoleServiceError`] when persistence fails.
    pub async fn find_by_id(&self, id: Uuid) -> Result<Option<Role>, RoleServiceError> {
        Ok(self.store.find_by_id(id).await?)
    }

    /// Returns the requested role by case-insensitive name.
    ///
    /// # Errors
    ///
    /// Returns [`RoleServiceError`] when persistence fails.
    pub async fn find_by_name(&self, name: &str) -> Result<Option<Role>, RoleServiceError> {
        Ok(self.store.find_by_name(name).await?)
    }

    /// Returns the full role catalog.
    ///
    /// # Errors
    ///
    /// Returns [`RoleServiceError`] when persistence fails.
    pub async fn list(&self) -> Result<Vec<Role>, RoleServiceError> {
        Ok(self.store.list().await?)
    }
}
