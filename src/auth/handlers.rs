use axum::{
    Json,
    extract::{Extension, Query, State},
    http::{
        HeaderMap, StatusCode,
        header::{COOKIE, LOCATION, SET_COOKIE},
    },
    response::Response,
};
use serde::Deserialize;
use tower_http::request_id::RequestId;
use tracing::{error, warn};

use crate::{app_state::AppState, http::error::AppError};

use super::{
    dto::{MeResponse, SessionResponse},
    policy::require_authenticated,
    service::BrowserAuthError,
};

#[derive(Debug, Deserialize)]
pub struct LoginQuery {
    #[serde(default = "default_redirect_path", rename = "redirect")]
    redirect_path: String,
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct LogoutQuery {
    #[serde(default = "default_redirect_path", rename = "redirect")]
    redirect_path: String,
}

/// Starts the browser OIDC login flow.
///
/// # Errors
///
/// Returns an `application/problem+json` response when the redirect path is
/// unsafe, the provider metadata is unavailable or the login transaction
/// cannot be persisted.
pub async fn login(
    State(state): State<AppState>,
    Query(query): Query<LoginQuery>,
    Extension(request_id): Extension<RequestId>,
) -> Result<Response, AppError> {
    let start = state
        .browser_auth_service
        .begin_login(&query.redirect_path)
        .await
        .map_err(|source| map_auth_error(source, &request_id))?;

    Response::builder()
        .status(StatusCode::FOUND)
        .header(LOCATION, start.authorization_url)
        .body(axum::body::Body::empty())
        .map_err(|_| {
            AppError::internal("login_redirect_response_invalid").with_request_id(&request_id)
        })
}

/// Completes the browser OIDC callback and creates an opaque local session.
///
/// # Errors
///
/// Returns an `application/problem+json` response when the callback is
/// malformed, the login transaction is invalid or already consumed, the token
/// exchange fails, or no active local user is linked to the authenticated
/// identity.
pub async fn callback(
    State(state): State<AppState>,
    Query(query): Query<CallbackQuery>,
    Extension(request_id): Extension<RequestId>,
) -> Result<Response, AppError> {
    if let Some(error_code) = query.error.as_deref() {
        warn!(
            oidc_error = error_code,
            oidc_error_description = query.error_description.as_deref().unwrap_or_default(),
            "oidc callback returned an authorization error"
        );
        return Err(AppError::unauthorized(
            "oidc_callback_error",
            "The identity provider rejected the login request",
        )
        .with_request_id(&request_id));
    }

    let code = query.code.as_deref().ok_or_else(|| {
        AppError::bad_request(
            "missing_authorization_code",
            "The callback is missing the authorization code",
        )
        .with_request_id(&request_id)
    })?;
    let state_value = query.state.as_deref().ok_or_else(|| {
        AppError::bad_request(
            "missing_oidc_state",
            "The callback is missing the OIDC state parameter",
        )
        .with_request_id(&request_id)
    })?;

    let completed = state
        .browser_auth_service
        .complete_login(
            state_value,
            code,
            super::policy::request_id_uuid(&request_id),
        )
        .await
        .map_err(|source| map_auth_error(source, &request_id))?;

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(LOCATION, completed.redirect_path)
        .header(
            SET_COOKIE,
            state
                .browser_auth_service
                .session_cookie_header(&completed.session_id),
        )
        .body(axum::body::Body::empty())
        .map_err(|_| {
            AppError::internal("callback_redirect_response_invalid").with_request_id(&request_id)
        })
}

/// Returns the current authenticated browser session without exposing tokens.
///
/// # Errors
///
/// Returns an `application/problem+json` response when the session cookie is
/// missing, expired, revoked or cannot be loaded from persistence.
pub async fn session(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
) -> Result<Json<SessionResponse>, AppError> {
    let session_id = extract_cookie(&headers, state.browser_auth_service.cookie_name())
        .ok_or_else(|| {
            AppError::unauthorized(
                "session_cookie_missing",
                "No active browser session is present",
            )
            .with_request_id(&request_id)
        })?;

    let session = state
        .browser_auth_service
        .current_session(&session_id, super::policy::request_id_uuid(&request_id))
        .await
        .map_err(|source| map_auth_error(source, &request_id))?;

    Ok(Json(SessionResponse {
        user_id: session.user_id,
        issuer: session.issuer,
        subject: session.subject,
        email: session.email,
        display_name: session.display_name,
        role: session.role_name,
    }))
}

/// Returns the current application principal with effective permissions.
///
/// # Errors
///
/// Returns an `application/problem+json` response when the browser session is
/// missing, invalid or the assigned role cannot be resolved.
pub async fn me(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
) -> Result<Json<MeResponse>, AppError> {
    let principal = require_authenticated(&state, &headers, &request_id).await?;

    Ok(Json(MeResponse {
        user_id: principal.user_id,
        issuer: principal.issuer,
        subject: principal.subject,
        email: principal.email,
        display_name: principal.display_name,
        role: principal.role,
        permissions: principal.permissions,
    }))
}

/// Revokes the current browser session and clears the opaque cookie.
///
/// # Errors
///
/// Returns an `application/problem+json` response when the local session
/// cannot be revoked from persistence.
pub async fn logout(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LogoutQuery>,
    Extension(request_id): Extension<RequestId>,
) -> Result<Response, AppError> {
    if !query.redirect_path.starts_with('/') || query.redirect_path.starts_with("//") {
        return Err(AppError::bad_request(
            "invalid_redirect_path",
            "The redirect path must be a relative in-app path",
        )
        .with_request_id(&request_id));
    }

    if let Some(session_id) = extract_cookie(&headers, state.browser_auth_service.cookie_name()) {
        state
            .browser_auth_service
            .logout(&session_id, super::policy::request_id_uuid(&request_id))
            .await
            .map_err(|source| map_auth_error(source, &request_id))?;
    }

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(LOCATION, query.redirect_path)
        .header(
            SET_COOKIE,
            state.browser_auth_service.expired_session_cookie_header(),
        )
        .body(axum::body::Body::empty())
        .map_err(|_| {
            AppError::internal("logout_redirect_response_invalid").with_request_id(&request_id)
        })
}

pub(crate) fn map_auth_error(source: BrowserAuthError, request_id: &RequestId) -> AppError {
    match source {
        BrowserAuthError::InvalidRedirectPath => AppError::bad_request(
            "invalid_redirect_path",
            "The redirect path must be a relative in-app path",
        )
        .with_request_id(request_id),
        BrowserAuthError::InvalidOrExpiredState => AppError::unauthorized(
            "invalid_oidc_state",
            "The login transaction is invalid, expired or already consumed",
        )
        .with_request_id(request_id),
        BrowserAuthError::MissingIdToken => AppError::unauthorized(
            "missing_id_token",
            "The provider response did not contain an ID token",
        )
        .with_request_id(request_id),
        BrowserAuthError::LocalUserNotAuthorized => AppError::forbidden(
            "local_user_not_authorized",
            "No active local user is linked to this identity",
        )
        .with_request_id(request_id),
        BrowserAuthError::SessionNotFound => AppError::unauthorized(
            "session_not_found",
            "The browser session is missing, expired or revoked",
        )
        .with_request_id(request_id),
        BrowserAuthError::Oidc(source) => {
            error!(error = ?source, "oidc browser authentication failed");
            AppError::unauthorized(
                "oidc_authentication_failed",
                "The OIDC authentication flow could not be completed",
            )
            .with_request_id(request_id)
        }
        BrowserAuthError::Store(source) => {
            error!(error = ?source, "browser authentication store failed");
            AppError::service_unavailable(
                "auth_store_unavailable",
                "Authentication data could not be persisted or loaded",
            )
            .with_request_id(request_id)
        }
        BrowserAuthError::InvalidProviderMetadata => AppError::service_unavailable(
            "invalid_oidc_provider_metadata",
            "The identity provider metadata is invalid",
        )
        .with_request_id(request_id),
    }
}

fn extract_cookie(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    headers
        .get(COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|header| {
            header.split(';').find_map(|chunk| {
                let trimmed = chunk.trim();
                let (name, value) = trimmed.split_once('=')?;
                (name == cookie_name).then(|| value.to_owned())
            })
        })
}

fn default_redirect_path() -> String {
    "/".to_owned()
}
