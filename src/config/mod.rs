use std::{
    env, fmt,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use config::{Config, Environment, File};
use jsonwebtoken::Algorithm;
use serde::{Deserialize, Deserializer};
use thiserror::Error;

const DEFAULT_CONFIG_FILE: &str = "config/development.toml";

#[derive(Clone, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub database: DatabaseConfig,
    pub oidc: OidcConfig,
    pub session: SessionConfig,
    pub telemetry: TelemetryConfig,
}

#[derive(Clone, Deserialize)]
pub struct ServerConfig {
    pub host: IpAddr,
    pub port: u16,
}

impl ServerConfig {
    #[must_use]
    pub const fn socket_address(&self) -> SocketAddr {
        SocketAddr::new(self.host, self.port)
    }
}

#[derive(Clone, Deserialize)]
pub struct DatabaseConfig {
    pub url: String,
    pub min_connections: u32,
    pub max_connections: u32,
    pub acquire_timeout_seconds: u64,
}

impl DatabaseConfig {
    #[must_use]
    pub const fn acquire_timeout(&self) -> Duration {
        Duration::from_secs(self.acquire_timeout_seconds)
    }
}

#[derive(Clone, Deserialize)]
pub struct OidcConfig {
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: SecretString,
    pub audience: String,
    pub redirect_uri: String,
    pub http_timeout_seconds: u64,
    pub jwks_cache_ttl_seconds: u64,
    pub clock_skew_seconds: u64,
    pub reject_tokens_expiring_in_less_than_seconds: u64,
    pub allowed_signing_algorithms: Vec<JwtAlgorithm>,
    pub accepted_token_header_types: Vec<String>,
}

impl OidcConfig {
    #[must_use]
    pub const fn http_timeout(&self) -> Duration {
        Duration::from_secs(self.http_timeout_seconds)
    }

    #[must_use]
    pub const fn jwks_cache_ttl(&self) -> Duration {
        Duration::from_secs(self.jwks_cache_ttl_seconds)
    }

    #[must_use]
    pub fn allowed_algorithms(&self) -> Vec<Algorithm> {
        self.allowed_signing_algorithms
            .iter()
            .copied()
            .map(JwtAlgorithm::into_inner)
            .collect()
    }
}

#[derive(Clone, Deserialize)]
pub struct SessionConfig {
    pub cookie_name: String,
    pub cookie_secure: bool,
    pub absolute_ttl_seconds: u64,
    pub idle_ttl_seconds: u64,
    pub refresh_before_expiry_seconds: u64,
}

impl SessionConfig {
    #[must_use]
    pub const fn absolute_ttl(&self) -> Duration {
        Duration::from_secs(self.absolute_ttl_seconds)
    }

    #[must_use]
    pub const fn idle_ttl(&self) -> Duration {
        Duration::from_secs(self.idle_ttl_seconds)
    }

    #[must_use]
    pub const fn refresh_before_expiry(&self) -> Duration {
        Duration::from_secs(self.refresh_before_expiry_seconds)
    }
}

#[derive(Clone, Deserialize)]
pub struct TelemetryConfig {
    pub filter: String,
    pub json: bool,
}

#[derive(Clone, Eq, PartialEq)]
pub struct SecretString(String);

impl SecretString {
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn is_blank(&self) -> bool {
        self.0.trim().is_empty()
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SecretString([redacted])")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(try_from = "String")]
pub struct JwtAlgorithm(Algorithm);

impl JwtAlgorithm {
    #[must_use]
    pub const fn into_inner(self) -> Algorithm {
        self.0
    }
}

impl TryFrom<String> for JwtAlgorithm {
    type Error = String;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::from_str(&value)
    }
}

impl FromStr for JwtAlgorithm {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let algorithm = match value.trim() {
            "RS256" => Algorithm::RS256,
            "RS384" => Algorithm::RS384,
            "RS512" => Algorithm::RS512,
            "PS256" => Algorithm::PS256,
            "PS384" => Algorithm::PS384,
            "PS512" => Algorithm::PS512,
            "ES256" => Algorithm::ES256,
            "ES384" => Algorithm::ES384,
            "EdDSA" => Algorithm::EdDSA,
            other => {
                return Err(format!(
                    "unsupported JWT signing algorithm '{other}' in oidc.allowed_signing_algorithms"
                ));
            }
        };

        Ok(Self(algorithm))
    }
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot load configuration file {path}")]
    Load {
        path: PathBuf,
        #[source]
        source: config::ConfigError,
    },

    #[error("invalid configuration: {0}")]
    Invalid(String),
}

impl AppConfig {
    /// Loads and validates the application configuration.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when the configuration file cannot be read,
    /// values cannot be deserialized, or a validation rule is violated.
    pub fn load() -> Result<Self, ConfigError> {
        let _ = dotenvy::dotenv();

        let path = env::var_os("AUTHODOM_CONFIG_FILE")
            .map_or_else(|| PathBuf::from(DEFAULT_CONFIG_FILE), PathBuf::from);

        Self::load_from(&path)
    }

    fn load_from(path: &Path) -> Result<Self, ConfigError> {
        let source = File::from(path.to_path_buf()).required(true);
        let environment = Environment::with_prefix("AUTHODOM")
            .prefix_separator("__")
            .separator("__")
            .try_parsing(true);

        let config: Self = Config::builder()
            .add_source(source)
            .add_source(environment)
            .build()
            .and_then(Config::try_deserialize)
            .map_err(|source| ConfigError::Load {
                path: path.to_path_buf(),
                source,
            })?;

        config.validate()?;
        Ok(config)
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if self.server.port == 0 {
            return Err(ConfigError::Invalid(
                "server.port must be greater than zero".to_owned(),
            ));
        }

        if self.database.url.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "database.url cannot be empty".to_owned(),
            ));
        }

        if self.database.min_connections > self.database.max_connections {
            return Err(ConfigError::Invalid(
                "database.min_connections cannot exceed database.max_connections".to_owned(),
            ));
        }

        if self.database.acquire_timeout_seconds == 0 {
            return Err(ConfigError::Invalid(
                "database.acquire_timeout_seconds must be greater than zero".to_owned(),
            ));
        }

        if self.oidc.issuer_url.trim().is_empty()
            || self.oidc.client_id.trim().is_empty()
            || self.oidc.client_secret.is_blank()
            || self.oidc.audience.trim().is_empty()
            || self.oidc.redirect_uri.trim().is_empty()
        {
            return Err(ConfigError::Invalid(
                "all oidc fields are required".to_owned(),
            ));
        }

        if self.oidc.http_timeout_seconds == 0
            || self.oidc.jwks_cache_ttl_seconds == 0
            || self.oidc.allowed_signing_algorithms.is_empty()
        {
            return Err(ConfigError::Invalid(
                "oidc timeouts, cache TTL and algorithm allowlist must be configured".to_owned(),
            ));
        }

        if self.session.cookie_name.trim().is_empty() {
            return Err(ConfigError::Invalid(
                "session.cookie_name cannot be empty".to_owned(),
            ));
        }

        if self.session.idle_ttl_seconds == 0
            || self.session.refresh_before_expiry_seconds == 0
            || self.session.absolute_ttl_seconds < self.session.idle_ttl_seconds
        {
            return Err(ConfigError::Invalid(
                "session TTLs must be positive, refresh threshold must be positive and absolute TTL must not be shorter than idle TTL"
                    .to_owned(),
            ));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{AppConfig, ConfigError};

    #[test]
    fn rejects_invalid_pool_bounds() {
        let config: AppConfig = toml_config(
            r#"
            [server]
            host = "127.0.0.1"
            port = 3000

            [database]
            url = "postgres://localhost/authodom"
            min_connections = 10
            max_connections = 2
            acquire_timeout_seconds = 5

            [oidc]
            issuer_url = "http://localhost:8080/auth/v1/"
            client_id = "authodom"
            client_secret = "secret"
            audience = "authodom-api"
            redirect_uri = "http://localhost:3000/api/auth/callback"
            http_timeout_seconds = 5
            jwks_cache_ttl_seconds = 60
            clock_skew_seconds = 60
            reject_tokens_expiring_in_less_than_seconds = 5
            allowed_signing_algorithms = ["RS256"]
            accepted_token_header_types = ["at+jwt"]

            [session]
            cookie_name = "authodom_session"
            cookie_secure = false
            absolute_ttl_seconds = 3600
            idle_ttl_seconds = 1800
            refresh_before_expiry_seconds = 60

            [telemetry]
            filter = "info"
            json = false
            "#,
        );

        assert!(matches!(config.validate(), Err(ConfigError::Invalid(_))));
    }

    #[test]
    fn rejects_empty_oidc_algorithm_allowlist() {
        let config: AppConfig = toml_config(
            r#"
            [server]
            host = "127.0.0.1"
            port = 3000

            [database]
            url = "postgres://localhost/authodom"
            min_connections = 1
            max_connections = 2
            acquire_timeout_seconds = 5

            [oidc]
            issuer_url = "http://localhost:8080/auth/v1/"
            client_id = "authodom"
            client_secret = "secret"
            audience = "authodom-api"
            redirect_uri = "http://localhost:3000/api/auth/callback"
            http_timeout_seconds = 5
            jwks_cache_ttl_seconds = 60
            clock_skew_seconds = 60
            reject_tokens_expiring_in_less_than_seconds = 5
            allowed_signing_algorithms = []
            accepted_token_header_types = []

            [session]
            cookie_name = "authodom_session"
            cookie_secure = false
            absolute_ttl_seconds = 3600
            idle_ttl_seconds = 1800
            refresh_before_expiry_seconds = 60

            [telemetry]
            filter = "info"
            json = false
            "#,
        );

        assert!(matches!(config.validate(), Err(ConfigError::Invalid(_))));
    }

    fn toml_config(input: &str) -> AppConfig {
        config::Config::builder()
            .add_source(config::File::from_str(input, config::FileFormat::Toml))
            .build()
            .expect("test TOML must be valid")
            .try_deserialize()
            .expect("test configuration must deserialize")
    }
}
