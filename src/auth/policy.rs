use axum::http::{HeaderMap, header::COOKIE};
use tower_http::request_id::RequestId;
use uuid::Uuid;

use crate::{
    app_state::AppState,
    audit::domain::{AuditEvent, AuditOutcome},
    http::error::AppError,
};

#[derive(Clone, Debug)]
pub struct AuthenticatedPrincipal {
    pub user_id: Uuid,
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role: String,
    pub permissions: Vec<String>,
}

/// Resolves the authenticated browser principal and its current permissions.
///
/// # Errors
///
/// Returns [`AppError`] when the browser session is missing/invalid, the
/// current role cannot be resolved or persistence is unavailable.
pub async fn require_authenticated(
    state: &AppState,
    headers: &HeaderMap,
    request_id: &RequestId,
) -> Result<AuthenticatedPrincipal, AppError> {
    let session_id =
        extract_cookie(headers, state.browser_auth_service.cookie_name()).ok_or_else(|| {
            AppError::unauthorized(
                "session_cookie_missing",
                "No active browser session is present",
            )
            .with_request_id(request_id)
        })?;

    let session = state
        .browser_auth_service
        .current_session(&session_id, request_id_uuid(request_id))
        .await
        .map_err(|source| super::handlers::map_auth_error(source, request_id))?;

    let role = state
        .role_service
        .find_by_name(&session.role_name)
        .await
        .map_err(|source| {
            tracing::error!(error = ?source, "role resolution failed during authorization");
            AppError::service_unavailable(
                "role_store_unavailable",
                "The assigned role could not be resolved",
            )
            .with_request_id(request_id)
        })?
        .ok_or_else(|| {
            AppError::service_unavailable(
                "assigned_role_missing",
                "The assigned role could not be resolved",
            )
            .with_request_id(request_id)
        })?;

    Ok(AuthenticatedPrincipal {
        user_id: session.user_id,
        issuer: session.issuer,
        subject: session.subject,
        email: session.email,
        display_name: session.display_name,
        role: role.name,
        permissions: role
            .permissions
            .into_iter()
            .map(|permission| permission.as_str().to_owned())
            .collect(),
    })
}

/// Resolves the authenticated principal and enforces one permission.
///
/// # Errors
///
/// Returns [`AppError`] with `401` for missing/invalid sessions and `403` for
/// authenticated principals that do not have the requested permission.
pub async fn require_permission(
    state: &AppState,
    headers: &HeaderMap,
    request_id: &RequestId,
    required_permission: &'static str,
) -> Result<AuthenticatedPrincipal, AppError> {
    let principal = require_authenticated(state, headers, request_id).await?;

    if principal
        .permissions
        .iter()
        .any(|permission| permission == required_permission)
    {
        return Ok(principal);
    }

    let event = AuditEvent {
        actor_user_id: Some(principal.user_id),
        action: "authz.permission_denied".to_owned(),
        resource_type: "permission".to_owned(),
        resource_id: Some(required_permission.to_owned()),
        outcome: AuditOutcome::Denied,
        request_id: request_id_uuid(request_id),
        metadata: serde_json::json!({
            "role": principal.role,
            "issuer": principal.issuer,
            "subject": principal.subject,
        }),
    };
    if let Err(error) = state.audit_service.record(&event).await {
        tracing::warn!(error = ?error, "permission denial audit event could not be persisted");
    }

    Err(AppError::forbidden(
        "permission_denied",
        format!("The authenticated user is missing permission '{required_permission}'"),
    )
    .with_request_id(request_id))
}

pub(crate) fn request_id_uuid(request_id: &RequestId) -> Option<Uuid> {
    request_id
        .header_value()
        .to_str()
        .ok()
        .and_then(|value| Uuid::parse_str(value).ok())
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
