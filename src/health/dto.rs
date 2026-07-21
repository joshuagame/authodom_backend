use serde::Serialize;

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub service: &'static str,
    pub version: &'static str,
}

impl HealthResponse {
    #[must_use]
    pub const fn ok() -> Self {
        Self {
            status: "ok",
            service: "authodom_backend",
            version: env!("CARGO_PKG_VERSION"),
        }
    }
}
