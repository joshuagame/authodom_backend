use axum::{Json, extract::Extension, extract::State};
use tower_http::request_id::RequestId;
use tracing::error;

use crate::{app_state::AppState, http::error::AppError};

use super::dto::HealthResponse;

pub async fn live() -> Json<HealthResponse> {
    Json(HealthResponse::ok())
}

/// Reports whether all mandatory backend dependencies are ready.
///
/// # Errors
///
/// Returns an HTTP service-unavailable problem when `PostgreSQL` cannot be
/// reached or does not answer the readiness query.
pub async fn ready(
    State(state): State<AppState>,
    Extension(request_id): Extension<RequestId>,
) -> Result<Json<HealthResponse>, AppError> {
    state.health_service.readiness().await.map_err(|source| {
        error!(error = ?source, "readiness check failed");
        AppError::service_unavailable(
            "database_unavailable",
            "PostgreSQL is not ready to serve requests",
        )
        .with_request_id(&request_id)
    })?;

    Ok(Json(HealthResponse::ok()))
}
