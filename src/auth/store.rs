use sqlx::{FromRow, PgPool};
use thiserror::Error;
use time::OffsetDateTime;
use uuid::Uuid;

#[derive(Clone)]
pub struct PgAuthStore {
    pool: PgPool,
}

#[derive(Debug, Clone)]
pub struct LoginTransaction {
    pub nonce: String,
    pub pkce_verifier: String,
    pub redirect_path: String,
}

#[derive(Debug, Clone)]
pub struct LocalUser {
    pub id: Uuid,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role_name: String,
}

#[derive(Debug, Clone)]
pub struct BrowserSession {
    pub user_id: Uuid,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role_name: String,
    pub refresh_token: Option<String>,
    pub access_token_expires_at: Option<OffsetDateTime>,
    pub version: i64,
}

#[derive(Debug, Clone, Copy)]
pub struct SessionTokenSet<'a> {
    pub refresh_token: Option<&'a str>,
    pub id_token: Option<&'a str>,
    pub access_token_expires_at: Option<OffsetDateTime>,
}

#[derive(Debug, Error)]
pub enum AuthStoreError {
    #[error("authentication persistence operation failed")]
    Database(#[from] sqlx::Error),

    #[error("stored login transaction contains invalid UTF-8")]
    InvalidLoginTransactionEncoding,

    #[error("stored session token contains invalid UTF-8")]
    InvalidSessionEncoding,
}

#[derive(FromRow)]
struct LocalUserRow {
    id: Uuid,
    issuer: String,
    subject: String,
    email: Option<String>,
    display_name: Option<String>,
    role_name: String,
}

#[derive(FromRow)]
struct LoginTransactionRow {
    nonce_ciphertext: Vec<u8>,
    pkce_verifier_ciphertext: Vec<u8>,
    redirect_path: String,
}

#[derive(FromRow)]
struct SessionRow {
    id: Uuid,
    issuer: String,
    subject: String,
    email: Option<String>,
    display_name: Option<String>,
    role_name: String,
    refresh_token_ciphertext: Option<Vec<u8>>,
    access_token_expires_at: Option<OffsetDateTime>,
    version: i64,
}

impl PgAuthStore {
    #[must_use]
    pub const fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Persists a short-lived OIDC login transaction.
    ///
    /// # Errors
    ///
    /// Returns [`AuthStoreError`] when `PostgreSQL` cannot save the transaction.
    pub async fn insert_login_transaction(
        &self,
        state_hash: &str,
        nonce: &str,
        pkce_verifier: &str,
        redirect_path: &str,
        ttl_seconds: i64,
    ) -> Result<(), AuthStoreError> {
        sqlx::query(INSERT_LOGIN_TRANSACTION)
            .bind(state_hash)
            .bind(nonce.as_bytes())
            .bind(pkce_verifier.as_bytes())
            .bind(redirect_path)
            .bind(ttl_seconds)
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    /// Atomically consumes a login transaction by state hash.
    ///
    /// # Errors
    ///
    /// Returns [`AuthStoreError`] when `PostgreSQL` cannot read or update the
    /// transaction, or when the persisted nonce/verifier are not valid UTF-8.
    pub async fn consume_login_transaction(
        &self,
        state_hash: &str,
    ) -> Result<Option<LoginTransaction>, AuthStoreError> {
        let row = sqlx::query_as::<_, LoginTransactionRow>(CONSUME_LOGIN_TRANSACTION)
            .bind(state_hash)
            .fetch_optional(&self.pool)
            .await?;

        row.map(TryInto::try_into).transpose()
    }

    /// Finds an active local user mapped to the given external identity.
    ///
    /// # Errors
    ///
    /// Returns [`AuthStoreError`] when `PostgreSQL` cannot execute the lookup.
    pub async fn find_active_user_by_external_identity(
        &self,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<LocalUser>, AuthStoreError> {
        sqlx::query_as::<_, LocalUserRow>(FIND_ACTIVE_USER_BY_EXTERNAL_IDENTITY)
            .bind(issuer)
            .bind(subject)
            .fetch_optional(&self.pool)
            .await
            .map(|row| row.map(Into::into))
            .map_err(Into::into)
    }

    /// Creates a new browser session for the given user.
    ///
    /// # Errors
    ///
    /// Returns [`AuthStoreError`] when `PostgreSQL` cannot save the session.
    pub async fn insert_session(
        &self,
        session_id_hash: &str,
        user: &LocalUser,
        idle_ttl_seconds: i64,
        absolute_ttl_seconds: i64,
        tokens: SessionTokenSet<'_>,
    ) -> Result<(), AuthStoreError> {
        sqlx::query(INSERT_SESSION)
            .bind(session_id_hash)
            .bind(user.id)
            .bind(&user.issuer)
            .bind(&user.subject)
            .bind(tokens.refresh_token.map(str::as_bytes))
            .bind(tokens.id_token.map(str::as_bytes))
            .bind(tokens.access_token_expires_at)
            .bind(idle_ttl_seconds)
            .bind(absolute_ttl_seconds)
            .execute(&self.pool)
            .await?;

        sqlx::query(UPDATE_LAST_LOGIN_AT)
            .bind(user.id)
            .execute(&self.pool)
            .await?;

        Ok(())
    }

    /// Loads a valid browser session and slides its idle deadline.
    ///
    /// # Errors
    ///
    /// Returns [`AuthStoreError`] when `PostgreSQL` cannot update or read the
    /// session state.
    pub async fn load_active_session(
        &self,
        session_id_hash: &str,
        idle_ttl_seconds: i64,
    ) -> Result<Option<BrowserSession>, AuthStoreError> {
        let row = sqlx::query_as::<_, SessionRow>(LOAD_ACTIVE_SESSION)
            .bind(session_id_hash)
            .bind(idle_ttl_seconds)
            .fetch_optional(&self.pool)
            .await?;

        row.map(TryInto::try_into).transpose()
    }

    /// Replaces refresh metadata atomically after a successful refresh.
    ///
    /// # Errors
    ///
    /// Returns [`AuthStoreError`] when `PostgreSQL` cannot update the session.
    pub async fn replace_session_tokens(
        &self,
        session_id_hash: &str,
        expected_version: i64,
        refresh_token: &str,
        access_token_expires_at: Option<OffsetDateTime>,
    ) -> Result<bool, AuthStoreError> {
        let affected = sqlx::query(REPLACE_SESSION_TOKENS)
            .bind(refresh_token.as_bytes())
            .bind(access_token_expires_at)
            .bind(session_id_hash)
            .bind(expected_version)
            .execute(&self.pool)
            .await?
            .rows_affected();

        Ok(affected > 0)
    }

    /// Revokes a browser session if it exists and is not already revoked.
    ///
    /// # Errors
    ///
    /// Returns [`AuthStoreError`] when `PostgreSQL` cannot execute the update.
    pub async fn revoke_session(&self, session_id_hash: &str) -> Result<bool, AuthStoreError> {
        let affected = sqlx::query(REVOKE_SESSION)
            .bind(session_id_hash)
            .execute(&self.pool)
            .await?
            .rows_affected();

        Ok(affected > 0)
    }
}

impl TryFrom<LoginTransactionRow> for LoginTransaction {
    type Error = AuthStoreError;

    fn try_from(row: LoginTransactionRow) -> Result<Self, Self::Error> {
        Ok(Self {
            nonce: String::from_utf8(row.nonce_ciphertext)
                .map_err(|_| AuthStoreError::InvalidLoginTransactionEncoding)?,
            pkce_verifier: String::from_utf8(row.pkce_verifier_ciphertext)
                .map_err(|_| AuthStoreError::InvalidLoginTransactionEncoding)?,
            redirect_path: row.redirect_path,
        })
    }
}

impl TryFrom<SessionRow> for BrowserSession {
    type Error = AuthStoreError;

    fn try_from(row: SessionRow) -> Result<Self, Self::Error> {
        let refresh_token = row
            .refresh_token_ciphertext
            .map(String::from_utf8)
            .transpose()
            .map_err(|_| AuthStoreError::InvalidSessionEncoding)?;

        Ok(Self {
            user_id: row.id,
            issuer: row.issuer,
            subject: row.subject,
            email: row.email,
            display_name: row.display_name,
            role_name: row.role_name,
            refresh_token,
            access_token_expires_at: row.access_token_expires_at,
            version: row.version,
        })
    }
}

impl From<LocalUserRow> for LocalUser {
    fn from(row: LocalUserRow) -> Self {
        Self {
            id: row.id,
            issuer: row.issuer,
            subject: row.subject,
            email: row.email,
            display_name: row.display_name,
            role_name: row.role_name,
        }
    }
}

const INSERT_LOGIN_TRANSACTION: &str = r"
    INSERT INTO oidc_login_transactions (
        state_hash,
        nonce_ciphertext,
        pkce_verifier_ciphertext,
        redirect_path,
        expires_at
    )
    VALUES ($1, $2, $3, $4, now() + make_interval(secs => $5))
";

const CONSUME_LOGIN_TRANSACTION: &str = r"
    UPDATE oidc_login_transactions
    SET consumed_at = now()
    WHERE state_hash = $1
      AND consumed_at IS NULL
      AND expires_at > now()
    RETURNING nonce_ciphertext, pkce_verifier_ciphertext, redirect_path
";

const FIND_ACTIVE_USER_BY_EXTERNAL_IDENTITY: &str = r"
    SELECT
        u.id,
        u.issuer,
        u.subject,
        u.email::text AS email,
        u.display_name,
        r.name::text AS role_name
    FROM users u
    INNER JOIN roles r ON r.id = u.role_id
    WHERE u.issuer = $1
      AND u.subject = $2
      AND u.status = 'active'
";

const INSERT_SESSION: &str = r"
    INSERT INTO auth_sessions (
        session_id_hash,
        user_id,
        issuer,
        subject,
        refresh_token_ciphertext,
        id_token_ciphertext,
        access_token_expires_at,
        idle_expires_at,
        absolute_expires_at
    )
    VALUES (
        $1,
        $2,
        $3,
        $4,
        $5,
        $6,
        $7,
        now() + make_interval(secs => $8),
        now() + make_interval(secs => $9)
    )
";

const UPDATE_LAST_LOGIN_AT: &str = r"
    UPDATE users
    SET last_login_at = now()
    WHERE id = $1
";

const LOAD_ACTIVE_SESSION: &str = r"
    UPDATE auth_sessions s
    SET
        last_seen_at = now(),
        idle_expires_at = LEAST(
            s.absolute_expires_at,
            now() + make_interval(secs => $2)
        )
    FROM users u
    INNER JOIN roles r ON r.id = u.role_id
    WHERE s.session_id_hash = $1
      AND s.user_id = u.id
      AND s.revoked_at IS NULL
      AND s.idle_expires_at > now()
      AND s.absolute_expires_at > now()
      AND u.status = 'active'
    RETURNING
        u.id,
        u.issuer,
        u.subject,
        u.email::text AS email,
        u.display_name,
        r.name::text AS role_name,
        s.refresh_token_ciphertext,
        s.access_token_expires_at,
        s.version
";

const REPLACE_SESSION_TOKENS: &str = r"
    UPDATE auth_sessions
    SET
        refresh_token_ciphertext = $1,
        access_token_expires_at = $2,
        version = version + 1
    WHERE session_id_hash = $3
      AND version = $4
      AND revoked_at IS NULL
";

const REVOKE_SESSION: &str = r"
    UPDATE auth_sessions
    SET revoked_at = COALESCE(revoked_at, now())
    WHERE session_id_hash = $1
      AND revoked_at IS NULL
";
