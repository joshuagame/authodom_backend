use std::{collections::HashMap, fmt::Write, sync::Arc, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{RngCore, rngs::OsRng};
use reqwest::Url;
use sha2::{Digest, Sha256};
use thiserror::Error;
use time::{Duration as TimeDuration, OffsetDateTime};
use tokio::sync::Mutex;
use tracing::warn;
use uuid::Uuid;

use crate::{
    audit::{
        domain::{AuditEvent, AuditOutcome},
        service::AuditService,
    },
    authn::service::{AuthnError, AuthnService},
    config::{OidcConfig, SecretString, SessionConfig},
};

use super::store::{AuthStoreError, BrowserSession, PgAuthStore, SessionTokenSet};

const LOGIN_TRANSACTION_TTL: Duration = Duration::from_secs(600);

pub struct BrowserAuthService {
    store: Arc<PgAuthStore>,
    authn_service: Arc<AuthnService>,
    audit_service: Arc<AuditService>,
    client_id: String,
    client_secret: SecretString,
    redirect_uri: String,
    cookie_name: String,
    cookie_secure: bool,
    idle_ttl: Duration,
    absolute_ttl: Duration,
    refresh_before_expiry: Duration,
    session_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
}

#[derive(Debug, Clone)]
pub struct LoginStart {
    pub authorization_url: String,
}

#[derive(Debug, Clone)]
pub struct CompletedLogin {
    pub session_id: String,
    pub redirect_path: String,
}

impl BrowserAuthService {
    #[must_use]
    pub fn new(
        store: Arc<PgAuthStore>,
        authn_service: Arc<AuthnService>,
        audit_service: Arc<AuditService>,
        oidc_config: &OidcConfig,
        session_config: &SessionConfig,
    ) -> Self {
        Self {
            store,
            authn_service,
            audit_service,
            client_id: oidc_config.client_id.clone(),
            client_secret: oidc_config.client_secret.clone(),
            redirect_uri: oidc_config.redirect_uri.clone(),
            cookie_name: session_config.cookie_name.clone(),
            cookie_secure: session_config.cookie_secure,
            idle_ttl: session_config.idle_ttl(),
            absolute_ttl: session_config.absolute_ttl(),
            refresh_before_expiry: session_config.refresh_before_expiry(),
            session_locks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Starts the browser login flow and returns the provider redirect URL.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserAuthError`] when the redirect path is unsafe, the OIDC
    /// provider metadata cannot be loaded or `PostgreSQL` cannot persist the
    /// login transaction.
    pub async fn begin_login(&self, redirect_path: &str) -> Result<LoginStart, BrowserAuthError> {
        validate_redirect_path(redirect_path)?;

        let state = random_token(32);
        let nonce = random_token(32);
        let pkce_verifier = random_token(32);
        let state_hash = sha256_hex(state.as_bytes());
        let code_challenge = pkce_s256(&pkce_verifier);

        self.store
            .insert_login_transaction(
                &state_hash,
                &nonce,
                &pkce_verifier,
                redirect_path,
                duration_seconds_i64(LOGIN_TRANSACTION_TTL),
            )
            .await?;

        let metadata = self.authn_service.provider_metadata().await?;
        let mut authorization_url = Url::parse(&metadata.authorization_endpoint)
            .map_err(|_| BrowserAuthError::InvalidProviderMetadata)?;
        authorization_url
            .query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", &self.redirect_uri)
            .append_pair("scope", "openid profile email")
            .append_pair("state", &state)
            .append_pair("nonce", &nonce)
            .append_pair("code_challenge", &code_challenge)
            .append_pair("code_challenge_method", "S256");

        Ok(LoginStart {
            authorization_url: authorization_url.into(),
        })
    }

    /// Completes the OIDC callback and creates a local browser session.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserAuthError`] when the callback state is invalid, the
    /// token exchange or ID token validation fails, or no active local user is
    /// mapped to the authenticated external identity.
    pub async fn complete_login(
        &self,
        state: &str,
        code: &str,
        request_id: Option<Uuid>,
    ) -> Result<CompletedLogin, BrowserAuthError> {
        let login_transaction = self
            .store
            .consume_login_transaction(&sha256_hex(state.as_bytes()))
            .await?
            .ok_or(BrowserAuthError::InvalidOrExpiredState)?;

        let token_response = self
            .authn_service
            .exchange_authorization_code(
                &self.client_secret,
                code,
                &login_transaction.pkce_verifier,
            )
            .await?;

        let id_token = token_response
            .id_token
            .as_deref()
            .ok_or(BrowserAuthError::MissingIdToken)?;
        let identity = self
            .authn_service
            .validate_id_token(id_token, &login_transaction.nonce)
            .await?;

        let user = self
            .store
            .find_active_user_by_external_identity(
                &identity.external_identity.issuer,
                &identity.external_identity.subject,
            )
            .await?
            .ok_or_else(|| {
                self.audit_local_user_denied(
                    &identity.external_identity.issuer,
                    &identity.external_identity.subject,
                    request_id,
                )
            })?;

        let session_id = random_token(32);
        let access_token_expires_at = token_response.expires_in.and_then(expiry_from_now);
        self.store
            .insert_session(
                &sha256_hex(session_id.as_bytes()),
                &user,
                duration_seconds_i64(self.idle_ttl),
                duration_seconds_i64(self.absolute_ttl),
                SessionTokenSet {
                    refresh_token: token_response.refresh_token.as_deref(),
                    id_token: token_response.id_token.as_deref(),
                    access_token_expires_at,
                },
            )
            .await?;
        self.record_audit_event(AuditEvent {
            actor_user_id: Some(user.id),
            action: "auth.login".to_owned(),
            resource_type: "user".to_owned(),
            resource_id: Some(user.id.to_string()),
            outcome: AuditOutcome::Success,
            request_id,
            metadata: serde_json::json!({
                "issuer": user.issuer,
                "subject": user.subject,
                "role": user.role_name,
            }),
        })
        .await;

        Ok(CompletedLogin {
            session_id,
            redirect_path: login_transaction.redirect_path,
        })
    }

    /// Loads the current browser session from the opaque session cookie.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserAuthError`] when the cookie is missing or `PostgreSQL`
    /// cannot read the active session.
    pub async fn current_session(
        &self,
        session_id: &str,
        request_id: Option<Uuid>,
    ) -> Result<BrowserSession, BrowserAuthError> {
        let session_id_hash = sha256_hex(session_id.as_bytes());
        let session = self
            .store
            .load_active_session(&session_id_hash, duration_seconds_i64(self.idle_ttl))
            .await?
            .ok_or(BrowserAuthError::SessionNotFound)?;

        if !self.should_refresh(&session) {
            return Ok(session);
        }

        let session_lock = self.session_lock(&session_id_hash).await;
        let _guard = session_lock.lock().await;

        let session = self
            .store
            .load_active_session(&session_id_hash, duration_seconds_i64(self.idle_ttl))
            .await?
            .ok_or(BrowserAuthError::SessionNotFound)?;

        if !self.should_refresh(&session) {
            return Ok(session);
        }

        self.refresh_session(&session_id_hash, session, request_id)
            .await
    }

    /// Revokes the current browser session locally.
    ///
    /// # Errors
    ///
    /// Returns [`BrowserAuthError`] when `PostgreSQL` cannot update the session.
    pub async fn logout(
        &self,
        session_id: &str,
        request_id: Option<Uuid>,
    ) -> Result<(), BrowserAuthError> {
        let session_id_hash = sha256_hex(session_id.as_bytes());
        let session = self
            .store
            .load_active_session(&session_id_hash, duration_seconds_i64(self.idle_ttl))
            .await?;
        let _ = self.store.revoke_session(&session_id_hash).await?;

        let mut provider_revocation = "skipped";
        if let Some(refresh_token) = session
            .as_ref()
            .and_then(|session| session.refresh_token.as_deref())
            && let Err(error) = self
                .authn_service
                .revoke_refresh_token(&self.client_secret, refresh_token)
                .await
        {
            warn!(error = ?error, "refresh token revocation failed after local logout");
            provider_revocation = "failed";
        } else if session.is_some() {
            provider_revocation = "success";
        }

        if let Some(session) = session {
            self.record_audit_event(AuditEvent {
                actor_user_id: Some(session.user_id),
                action: "auth.logout".to_owned(),
                resource_type: "auth_session".to_owned(),
                resource_id: Some(session_id_hash),
                outcome: AuditOutcome::Success,
                request_id,
                metadata: serde_json::json!({
                    "role": session.role_name,
                    "provider_revocation": provider_revocation,
                }),
            })
            .await;
        }

        Ok(())
    }

    #[must_use]
    pub fn session_cookie_header(&self, session_id: &str) -> String {
        let secure = if self.cookie_secure { "; Secure" } else { "" };
        format!(
            "{}={session_id}; Path=/; HttpOnly; SameSite=Lax{secure}",
            self.cookie_name
        )
    }

    #[must_use]
    pub fn expired_session_cookie_header(&self) -> String {
        let secure = if self.cookie_secure { "; Secure" } else { "" };
        format!(
            "{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT{secure}",
            self.cookie_name
        )
    }

    #[must_use]
    pub fn cookie_name(&self) -> &str {
        &self.cookie_name
    }
}

#[derive(Debug, Error)]
pub enum BrowserAuthError {
    #[error("redirect path is not allowed")]
    InvalidRedirectPath,

    #[error("OIDC provider metadata is invalid")]
    InvalidProviderMetadata,

    #[error("OIDC callback state is invalid or expired")]
    InvalidOrExpiredState,

    #[error("OIDC callback did not return an ID token")]
    MissingIdToken,

    #[error("no active local user is linked to this external identity")]
    LocalUserNotAuthorized,

    #[error("browser session was not found")]
    SessionNotFound,

    #[error("OIDC interaction failed")]
    Oidc(#[from] AuthnError),

    #[error("authentication store is unavailable")]
    Store(#[from] AuthStoreError),
}

impl BrowserAuthService {
    async fn session_lock(&self, session_id_hash: &str) -> Arc<Mutex<()>> {
        let mut locks = self.session_locks.lock().await;
        locks
            .entry(session_id_hash.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    fn should_refresh(&self, session: &BrowserSession) -> bool {
        let Some(expires_at) = session.access_token_expires_at else {
            return false;
        };
        if session.refresh_token.is_none() {
            return false;
        }

        let refresh_threshold =
            expiry_from_now(self.refresh_before_expiry.as_secs()).unwrap_or(expires_at);
        expires_at <= refresh_threshold
    }

    async fn refresh_session(
        &self,
        session_id_hash: &str,
        session: BrowserSession,
        request_id: Option<Uuid>,
    ) -> Result<BrowserSession, BrowserAuthError> {
        let refresh_token = session
            .refresh_token
            .as_deref()
            .ok_or(BrowserAuthError::SessionNotFound)?;

        let refreshed = self
            .authn_service
            .refresh_tokens(&self.client_secret, refresh_token)
            .await;

        match refreshed {
            Ok(token_response) => {
                let next_refresh_token = token_response
                    .refresh_token
                    .as_deref()
                    .unwrap_or(refresh_token);
                let updated = self
                    .store
                    .replace_session_tokens(
                        session_id_hash,
                        session.version,
                        next_refresh_token,
                        token_response.expires_in.and_then(expiry_from_now),
                    )
                    .await?;

                if !updated {
                    return self
                        .store
                        .load_active_session(session_id_hash, duration_seconds_i64(self.idle_ttl))
                        .await?
                        .ok_or(BrowserAuthError::SessionNotFound);
                }

                let refreshed_session = self
                    .store
                    .load_active_session(session_id_hash, duration_seconds_i64(self.idle_ttl))
                    .await?
                    .ok_or(BrowserAuthError::SessionNotFound)?;
                self.record_audit_event(AuditEvent {
                    actor_user_id: Some(refreshed_session.user_id),
                    action: "auth.session_refresh".to_owned(),
                    resource_type: "auth_session".to_owned(),
                    resource_id: Some(session_id_hash.to_owned()),
                    outcome: AuditOutcome::Success,
                    request_id,
                    metadata: serde_json::json!({
                        "role": refreshed_session.role_name,
                        "version": refreshed_session.version,
                    }),
                })
                .await;

                Ok(refreshed_session)
            }
            Err(AuthnError::ProviderUnavailable(source)) if is_invalid_grant_error(&source) => {
                let _ = self.store.revoke_session(session_id_hash).await?;
                self.record_audit_event(AuditEvent {
                    actor_user_id: Some(session.user_id),
                    action: "auth.session_revoke".to_owned(),
                    resource_type: "auth_session".to_owned(),
                    resource_id: Some(session_id_hash.to_owned()),
                    outcome: AuditOutcome::Success,
                    request_id,
                    metadata: serde_json::json!({
                        "reason": "invalid_grant",
                        "role": session.role_name,
                    }),
                })
                .await;
                Err(BrowserAuthError::SessionNotFound)
            }
            Err(error) => {
                self.record_audit_event(AuditEvent {
                    actor_user_id: Some(session.user_id),
                    action: "auth.session_refresh".to_owned(),
                    resource_type: "auth_session".to_owned(),
                    resource_id: Some(session_id_hash.to_owned()),
                    outcome: AuditOutcome::Failure,
                    request_id,
                    metadata: serde_json::json!({
                        "role": session.role_name,
                    }),
                })
                .await;
                Err(BrowserAuthError::Oidc(error))
            }
        }
    }

    async fn record_audit_event(&self, event: AuditEvent) {
        if let Err(error) = self.audit_service.record(&event).await {
            warn!(error = ?error, action = %event.action, "audit event could not be persisted");
        }
    }

    fn audit_local_user_denied(
        &self,
        issuer: &str,
        subject: &str,
        request_id: Option<Uuid>,
    ) -> BrowserAuthError {
        let event = AuditEvent {
            actor_user_id: None,
            action: "auth.login".to_owned(),
            resource_type: "user".to_owned(),
            resource_id: None,
            outcome: AuditOutcome::Denied,
            request_id,
            metadata: serde_json::json!({
                "issuer": issuer,
                "subject": subject,
                "reason": "local_user_not_authorized",
            }),
        };
        let audit_service = self.audit_service.clone();
        tokio::spawn(async move {
            if let Err(error) = audit_service.record(&event).await {
                warn!(error = ?error, "login denial audit event could not be persisted");
            }
        });
        BrowserAuthError::LocalUserNotAuthorized
    }
}

fn validate_redirect_path(redirect_path: &str) -> Result<(), BrowserAuthError> {
    if redirect_path.starts_with('/') && !redirect_path.starts_with("//") {
        Ok(())
    } else {
        Err(BrowserAuthError::InvalidRedirectPath)
    }
}

fn random_token(num_bytes: usize) -> String {
    let mut bytes = vec![0_u8; num_bytes];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn pkce_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn sha256_hex(input: &[u8]) -> String {
    let mut output = String::with_capacity(64);
    for byte in Sha256::digest(input) {
        let _ = write!(output, "{byte:02x}");
    }
    output
}

fn expiry_from_now(seconds: u64) -> Option<OffsetDateTime> {
    let delta = TimeDuration::seconds(i64::try_from(seconds).ok()?);
    OffsetDateTime::now_utc().checked_add(delta)
}

fn duration_seconds_i64(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).expect("configured duration must fit in i64 seconds")
}

fn is_invalid_grant_error(error: &crate::authn::gateway::OidcGatewayError) -> bool {
    match error {
        crate::authn::gateway::OidcGatewayError::TokenEndpoint {
            oauth_error: Some(oauth_error),
            ..
        } => oauth_error == "invalid_grant",
        _ => false,
    }
}
