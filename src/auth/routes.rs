use axum::{
    Router,
    routing::{get, post},
};

use crate::app_state::AppState;

use super::handlers::{callback, login, logout, me, session};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/auth/login", get(login))
        .route("/api/auth/callback", get(callback))
        .route("/api/auth/session", get(session))
        .route("/api/me", get(me))
        .route("/api/auth/logout", post(logout))
}
