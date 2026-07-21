use axum::{Router, routing::get};

use crate::app_state::AppState;

use super::handlers::list_roles;

pub fn router() -> Router<AppState> {
    Router::new().route("/api/v1/roles", get(list_roles))
}
