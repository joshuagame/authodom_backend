use anyhow::Context;
use authodom_backend::{config::AppConfig, infrastructure::postgres::connect_pool, telemetry};
use tracing::info;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let config = AppConfig::load().context("failed to load application configuration")?;
    telemetry::init(&config.telemetry).context("failed to initialize telemetry")?;

    let pool = connect_pool(&config.database)
        .await
        .context("failed to connect to PostgreSQL")?;

    info!("applying database migrations");
    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .context("database migration failed")?;
    info!("database migrations completed");

    Ok(())
}
