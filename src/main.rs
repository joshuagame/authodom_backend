use std::sync::Arc;

use anyhow::Context;
use authodom_backend::{
    app_state::AppState,
    audit::{service::AuditService, store::PgAuditStore},
    auth::{service::BrowserAuthService, store::PgAuthStore},
    authn::{
        gateway::OidcGateway,
        jwks_cache::JwksCache,
        service::{AuthnService, JwtValidationConfig},
    },
    config::AppConfig,
    health::{service::HealthService, store::PgHealthStore},
    http::app::build_router,
    infrastructure::postgres::connect_pool,
    roles::{service::RoleService, store::PgRoleStore},
    telemetry,
};
use tokio::net::TcpListener;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = AppConfig::load().context("failed to load application configuration")?;
    telemetry::init(&config.telemetry).context("failed to initialize telemetry")?;

    let pool = connect_pool(&config.database)
        .await
        .context("failed to connect to PostgreSQL")?;

    let health_store = PgHealthStore::new(pool.clone());
    let health_service = HealthService::new(health_store);
    let auth_store = Arc::new(PgAuthStore::new(pool.clone()));
    let audit_store = Arc::new(PgAuditStore::new(pool.clone()));
    let audit_service = Arc::new(AuditService::new(audit_store));
    let role_store = Arc::new(PgRoleStore::new(pool.clone()));
    let role_service = RoleService::new(role_store);
    let oidc_http_client = reqwest::Client::builder()
        .timeout(config.oidc.http_timeout())
        .build()
        .context("failed to build OIDC HTTP client")?;
    let oidc_gateway = Arc::new(
        OidcGateway::new(oidc_http_client, &config.oidc.issuer_url)
            .context("failed to configure OIDC gateway")?,
    );
    let authn_service = Arc::new(AuthnService::new(
        oidc_gateway,
        JwksCache::new(config.oidc.jwks_cache_ttl()),
        JwtValidationConfig::from_config(&config.oidc),
    ));
    let browser_auth_service = BrowserAuthService::new(
        auth_store,
        authn_service.clone(),
        audit_service.clone(),
        &config.oidc,
        &config.session,
    );
    let state = AppState::new(
        Arc::new(browser_auth_service),
        authn_service,
        audit_service,
        Arc::new(health_service),
        Arc::new(role_service),
    );
    let app = build_router(state);

    let address = config.server.socket_address();
    let listener = TcpListener::bind(address)
        .await
        .with_context(|| format!("failed to bind HTTP listener on {address}"))?;

    info!(%address, "authodom backend started");

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("HTTP server stopped unexpectedly")?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            warn!(%error, "failed to install Ctrl+C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(error) => warn!(%error, "failed to install SIGTERM handler"),
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    info!("shutdown signal received");
}
