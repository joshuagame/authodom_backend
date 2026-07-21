use axum::{Router, http::HeaderName};
use tower_http::{
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};

use crate::{app_state::AppState, auth, health, roles};

use super::error;

pub fn build_router(state: AppState) -> Router {
    let request_id_header = HeaderName::from_static("x-request-id");

    Router::new()
        .merge(auth::routes::router())
        .merge(health::routes::router())
        .merge(roles::routes::router())
        .fallback(error::route_not_found)
        .method_not_allowed_fallback(error::method_not_allowed)
        .with_state(state)
        .layer(PropagateRequestIdLayer::new(request_id_header.clone()))
        .layer(SetRequestIdLayer::new(request_id_header, MakeRequestUuid))
        .layer(TraceLayer::new_for_http())
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::{
        Router,
        body::{Body, to_bytes},
        http::{Request, StatusCode, header::CONTENT_TYPE},
        response::Response,
    };
    use reqwest::Client;
    use serde_json::Value;
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    use crate::{
        app_state::AppState,
        audit::{service::AuditService, store::PgAuditStore},
        auth::{service::BrowserAuthService, store::PgAuthStore},
        authn::{
            gateway::OidcGateway,
            jwks_cache::JwksCache,
            service::{AuthnService, JwtValidationConfig},
        },
        health::{service::HealthService, store::PgHealthStore},
        roles::{service::RoleService, store::PgRoleStore},
    };

    use super::build_router;

    #[tokio::test]
    async fn liveness_does_not_require_database_access() {
        let response = test_app()
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .body(Body::empty())
                    .expect("request must be valid"),
            )
            .await
            .expect("liveness request must complete");

        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key("x-request-id"));
    }

    #[tokio::test]
    async fn unknown_route_uses_problem_details_with_request_id() {
        let response = test_app()
            .oneshot(
                Request::builder()
                    .uri("/missing")
                    .body(Body::empty())
                    .expect("request must be valid"),
            )
            .await
            .expect("fallback request must complete");

        assert_problem(response, StatusCode::NOT_FOUND, "route_not_found").await;
    }

    #[tokio::test]
    async fn unsupported_method_uses_problem_details_with_request_id() {
        let response = test_app()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/health/live")
                    .body(Body::empty())
                    .expect("request must be valid"),
            )
            .await
            .expect("method fallback request must complete");

        assert_problem(
            response,
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
        )
        .await;
    }

    fn test_app() -> Router {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@localhost/unused")
            .expect("lazy pool URL must be valid");
        let authn_service = Arc::new(AuthnService::new(
            Arc::new(
                OidcGateway::new(Client::new(), "http://localhost:8080/auth/v1/")
                    .expect("OIDC gateway test configuration must be valid"),
            ),
            JwksCache::new(std::time::Duration::from_secs(60)),
            JwtValidationConfig {
                expected_issuer: "http://localhost:8080/auth/v1/".to_owned(),
                audience: "authodom-api".to_owned(),
                client_id: "authodom-web".to_owned(),
                redirect_uri: "http://localhost:3000/api/auth/callback".to_owned(),
                allowed_algorithms: vec![jsonwebtoken::Algorithm::RS256],
                accepted_token_header_types: vec!["JWT".to_owned()],
                clock_skew_seconds: 60,
                reject_tokens_expiring_in_less_than_seconds: 5,
            },
        ));
        let browser_auth_service = BrowserAuthService::new(
            Arc::new(PgAuthStore::new(pool.clone())),
            authn_service.clone(),
            Arc::new(AuditService::new(Arc::new(PgAuditStore::new(pool.clone())))),
            &crate::config::OidcConfig {
                issuer_url: "http://localhost:8080/auth/v1/".to_owned(),
                client_id: "authodom-web".to_owned(),
                client_secret: crate::config::SecretString::from("secret".to_owned()),
                audience: "authodom-api".to_owned(),
                redirect_uri: "http://localhost:3000/api/auth/callback".to_owned(),
                http_timeout_seconds: 5,
                jwks_cache_ttl_seconds: 60,
                clock_skew_seconds: 60,
                reject_tokens_expiring_in_less_than_seconds: 5,
                allowed_signing_algorithms: vec![
                    crate::config::JwtAlgorithm::try_from("RS256".to_owned())
                        .expect("algorithm must parse"),
                ],
                accepted_token_header_types: vec!["JWT".to_owned()],
            },
            &crate::config::SessionConfig {
                cookie_name: "authodom_session".to_owned(),
                cookie_secure: false,
                absolute_ttl_seconds: 3600,
                idle_ttl_seconds: 1800,
                refresh_before_expiry_seconds: 60,
            },
        );
        let health_service = HealthService::new(PgHealthStore::new(pool.clone()));
        let audit_service = Arc::new(AuditService::new(Arc::new(PgAuditStore::new(pool.clone()))));
        let role_service = RoleService::new(Arc::new(PgRoleStore::new(pool)));

        build_router(AppState::new(
            Arc::new(browser_auth_service),
            authn_service,
            audit_service,
            Arc::new(health_service),
            Arc::new(role_service),
        ))
    }

    async fn assert_problem(response: Response, status: StatusCode, code: &str) {
        assert_eq!(response.status(), status);
        assert_eq!(
            response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/problem+json")
        );
        assert!(response.headers().contains_key("x-request-id"));

        let body = to_bytes(response.into_body(), 16 * 1024)
            .await
            .expect("problem body must be readable");
        let problem: Value = serde_json::from_slice(&body).expect("problem body must be JSON");
        assert_eq!(problem["status"], status.as_u16());
        assert_eq!(problem["code"], code);
        assert!(problem["request_id"].as_str().is_some());
    }
}
