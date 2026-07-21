use sqlx::{FromRow, PgPool};
use thiserror::Error;
use uuid::Uuid;

use super::domain::{InvalidPermissionCode, PermissionCode, Role};

#[derive(Clone)]
pub struct PgRoleStore {
    pool: PgPool,
}

#[derive(Debug, Error)]
pub enum RoleStoreError {
    #[error("role persistence operation failed")]
    Database(#[from] sqlx::Error),
    #[error("database returned an invalid permission code")]
    InvalidPermission(#[from] InvalidPermissionCode),
}

#[derive(FromRow)]
struct RoleRow {
    id: Uuid,
    name: String,
    description: Option<String>,
    is_system: bool,
    permission_codes: Vec<String>,
}

impl PgRoleStore {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Finds one role and its permissions by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`RoleStoreError`] when `PostgreSQL` cannot execute the query or
    /// persisted data violates the domain mapping.
    pub async fn find_by_id(&self, id: Uuid) -> Result<Option<Role>, RoleStoreError> {
        let row = sqlx::query_as::<_, RoleRow>(ROLE_SELECT_BY_ID)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;

        row.map(Role::try_from).transpose()
    }

    /// Finds one role and its permissions by case-insensitive name.
    ///
    /// # Errors
    ///
    /// Returns [`RoleStoreError`] when `PostgreSQL` cannot execute the query or
    /// persisted data violates the domain mapping.
    pub async fn find_by_name(&self, name: &str) -> Result<Option<Role>, RoleStoreError> {
        let row = sqlx::query_as::<_, RoleRow>(ROLE_SELECT_BY_NAME)
            .bind(name)
            .fetch_optional(&self.pool)
            .await?;

        row.map(Role::try_from).transpose()
    }

    /// Lists every role with its permissions in deterministic order.
    ///
    /// # Errors
    ///
    /// Returns [`RoleStoreError`] when `PostgreSQL` cannot execute the query or
    /// persisted data violates the domain mapping.
    pub async fn list(&self) -> Result<Vec<Role>, RoleStoreError> {
        sqlx::query_as::<_, RoleRow>(ROLE_LIST)
            .fetch_all(&self.pool)
            .await?
            .into_iter()
            .map(Role::try_from)
            .collect()
    }
}

impl TryFrom<RoleRow> for Role {
    type Error = RoleStoreError;

    fn try_from(row: RoleRow) -> Result<Self, Self::Error> {
        let permissions = row
            .permission_codes
            .into_iter()
            .map(PermissionCode::new)
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            id: row.id,
            name: row.name,
            description: row.description,
            is_system: row.is_system,
            permissions,
        })
    }
}

const ROLE_SELECT_BY_ID: &str = r"
    SELECT
        r.id,
        r.name::text AS name,
        r.description,
        r.is_system,
        COALESCE(
            array_agg(p.code::text ORDER BY p.code::text)
                FILTER (WHERE p.id IS NOT NULL),
            ARRAY[]::text[]
        ) AS permission_codes
    FROM roles r
    LEFT JOIN role_permissions rp ON rp.role_id = r.id
    LEFT JOIN permissions p ON p.id = rp.permission_id
    WHERE r.id = $1
    GROUP BY r.id, r.name, r.description, r.is_system
";

const ROLE_SELECT_BY_NAME: &str = r"
    SELECT
        r.id,
        r.name::text AS name,
        r.description,
        r.is_system,
        COALESCE(
            array_agg(p.code::text ORDER BY p.code::text)
                FILTER (WHERE p.id IS NOT NULL),
            ARRAY[]::text[]
        ) AS permission_codes
    FROM roles r
    LEFT JOIN role_permissions rp ON rp.role_id = r.id
    LEFT JOIN permissions p ON p.id = rp.permission_id
    WHERE r.name = $1::citext
    GROUP BY r.id, r.name, r.description, r.is_system
";

const ROLE_LIST: &str = r"
    SELECT
        r.id,
        r.name::text AS name,
        r.description,
        r.is_system,
        COALESCE(
            array_agg(p.code::text ORDER BY p.code::text)
                FILTER (WHERE p.id IS NOT NULL),
            ARRAY[]::text[]
        ) AS permission_codes
    FROM roles r
    LEFT JOIN role_permissions rp ON rp.role_id = r.id
    LEFT JOIN permissions p ON p.id = rp.permission_id
    GROUP BY r.id, r.name, r.description, r.is_system
    ORDER BY r.name
";
