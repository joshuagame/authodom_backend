use axum::{Router, routing::get};

use crate::app_state::AppState;

use super::handlers::{live, ready};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/health/live", get(live))
        .route("/health/ready", get(ready))
}
