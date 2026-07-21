use axum::{
    Json,
    extract::{Extension, State},
    http::HeaderMap,
};
use tower_http::request_id::RequestId;

use crate::{app_state::AppState, auth::policy::require_permission, http::error::AppError};

use super::dto::RoleResponse;

pub const LIST_ROLES_PERMISSION: &str = "roles:readall";

/// Returns the full role catalog for administrative UI/API consumers.
///
/// # Errors
///
/// Returns an `application/problem+json` response when the current browser
/// session is missing/invalid, the principal lacks the required permission or
/// role persistence is unavailable.
pub async fn list_roles(
    State(state): State<AppState>,
    headers: HeaderMap,
    Extension(request_id): Extension<RequestId>,
) -> Result<Json<Vec<RoleResponse>>, AppError> {
    let _principal =
        require_permission(&state, &headers, &request_id, LIST_ROLES_PERMISSION).await?;

    let roles = state.role_service.list().await.map_err(|source| {
        tracing::error!(error = ?source, "role list query failed");
        AppError::service_unavailable(
            "role_store_unavailable",
            "The role catalog could not be loaded",
        )
        .with_request_id(&request_id)
    })?;

    Ok(Json(
        roles
            .into_iter()
            .map(|role| RoleResponse {
                id: role.id,
                name: role.name,
                description: role.description,
                is_system: role.is_system,
                permissions: role
                    .permissions
                    .into_iter()
                    .map(|permission| permission.as_str().to_owned())
                    .collect(),
            })
            .collect(),
    ))
}
