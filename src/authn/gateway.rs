use std::sync::Arc;

use jsonwebtoken::jwk::JwkSet;
use reqwest::{Client, Response, Url};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::RwLock;

use crate::config::SecretString;

use super::domain::{OidcProviderMetadata, TokenResponse};

#[derive(Clone)]
pub struct OidcGateway {
    http_client: Client,
    discovery_url: Url,
    expected_issuer: String,
    metadata_cache: Arc<RwLock<Option<Arc<OidcProviderMetadata>>>>,
}

#[derive(Serialize)]
struct AuthorizationCodeExchange<'a> {
    grant_type: &'static str,
    code: &'a str,
    redirect_uri: &'a str,
    code_verifier: &'a str,
}

#[derive(Serialize)]
struct RefreshTokenExchange<'a> {
    grant_type: &'static str,
    refresh_token: &'a str,
}

#[derive(Serialize)]
struct RevocationRequest<'a> {
    token: &'a str,
    token_type_hint: &'static str,
}

#[derive(Debug, Deserialize)]
struct OAuthErrorResponse {
    error: String,
}

impl OidcGateway {
    /// Creates a gateway for OIDC discovery, token exchange and JWKS retrieval.
    ///
    /// # Errors
    ///
    /// Returns [`OidcGatewayConfigurationError`] when the issuer URL cannot be
    /// transformed into the well-known discovery endpoint.
    pub fn new(
        http_client: Client,
        issuer_url: &str,
    ) -> Result<Self, OidcGatewayConfigurationError> {
        let issuer = issuer_url.trim().to_owned();
        let discovery_url = Url::parse(&format!("{issuer}.well-known/openid-configuration"))
            .map_err(|_| OidcGatewayConfigurationError::InvalidIssuerUrl(issuer.clone()))?;

        Ok(Self {
            http_client,
            discovery_url,
            expected_issuer: issuer,
            metadata_cache: Arc::new(RwLock::new(None)),
        })
    }

    /// Fetches and caches the provider metadata from OIDC discovery.
    ///
    /// # Errors
    ///
    /// Returns [`OidcGatewayError`] when discovery cannot be reached, the
    /// payload is invalid, or the returned issuer does not exactly match the
    /// configured issuer.
    pub async fn provider_metadata(&self) -> Result<Arc<OidcProviderMetadata>, OidcGatewayError> {
        if let Some(metadata) = self.metadata_cache.read().await.clone() {
            return Ok(metadata);
        }

        let metadata = self
            .http_client
            .get(self.discovery_url.clone())
            .send()
            .await
            .map_err(OidcGatewayError::DiscoveryRequest)?
            .error_for_status()
            .map_err(OidcGatewayError::DiscoveryRequest)?
            .json::<OidcProviderMetadata>()
            .await
            .map_err(OidcGatewayError::DiscoveryPayload)?;

        if metadata.issuer != self.expected_issuer {
            return Err(OidcGatewayError::IssuerMismatch {
                expected: self.expected_issuer.clone(),
                actual: metadata.issuer,
            });
        }

        let metadata = Arc::new(metadata);
        *self.metadata_cache.write().await = Some(metadata.clone());
        Ok(metadata)
    }

    /// Exchanges an authorization code for OIDC tokens.
    ///
    /// # Errors
    ///
    /// Returns [`OidcGatewayError`] when the provider metadata is unavailable,
    /// the token endpoint rejects the request or the payload is invalid.
    pub async fn exchange_authorization_code(
        &self,
        client_id: &str,
        client_secret: &SecretString,
        code: &str,
        redirect_uri: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse, OidcGatewayError> {
        let metadata = self.provider_metadata().await?;
        let response = self
            .http_client
            .post(&metadata.token_endpoint)
            .basic_auth(client_id, Some(client_secret.expose_secret()))
            .form(&AuthorizationCodeExchange {
                grant_type: "authorization_code",
                code,
                redirect_uri,
                code_verifier,
            })
            .send()
            .await
            .map_err(OidcGatewayError::TokenRequest)?;
        token_response(response).await
    }

    /// Downloads the current JWKS from the provider.
    ///
    /// # Errors
    ///
    /// Returns [`OidcGatewayError`] when the JWKS endpoint cannot be reached or
    /// the response body is not a valid JWK set.
    pub async fn fetch_jwks(&self, jwks_uri: &str) -> Result<JwkSet, OidcGatewayError> {
        self.http_client
            .get(jwks_uri)
            .send()
            .await
            .map_err(OidcGatewayError::JwksRequest)?
            .error_for_status()
            .map_err(OidcGatewayError::JwksRequest)?
            .json::<JwkSet>()
            .await
            .map_err(OidcGatewayError::JwksPayload)
    }

    /// Exchanges a refresh token for a new token set.
    ///
    /// # Errors
    ///
    /// Returns [`OidcGatewayError`] when provider metadata is unavailable, the
    /// token endpoint rejects the refresh, or the payload is invalid.
    pub async fn refresh_tokens(
        &self,
        client_id: &str,
        client_secret: &SecretString,
        refresh_token: &str,
    ) -> Result<TokenResponse, OidcGatewayError> {
        let metadata = self.provider_metadata().await?;
        let response = self
            .http_client
            .post(&metadata.token_endpoint)
            .basic_auth(client_id, Some(client_secret.expose_secret()))
            .form(&RefreshTokenExchange {
                grant_type: "refresh_token",
                refresh_token,
            })
            .send()
            .await
            .map_err(OidcGatewayError::TokenRequest)?;
        token_response(response).await
    }

    /// Revokes a refresh token when the provider exposes a revocation endpoint.
    ///
    /// # Errors
    ///
    /// Returns [`OidcGatewayError`] when the provider metadata is unavailable,
    /// the revocation endpoint rejects the request or the provider does not
    /// expose revocation.
    pub async fn revoke_refresh_token(
        &self,
        client_id: &str,
        client_secret: &SecretString,
        refresh_token: &str,
    ) -> Result<(), OidcGatewayError> {
        let metadata = self.provider_metadata().await?;
        let revocation_endpoint = metadata
            .revocation_endpoint
            .as_deref()
            .ok_or(OidcGatewayError::RevocationNotSupported)?;

        self.http_client
            .post(revocation_endpoint)
            .basic_auth(client_id, Some(client_secret.expose_secret()))
            .form(&RevocationRequest {
                token: refresh_token,
                token_type_hint: "refresh_token",
            })
            .send()
            .await
            .map_err(OidcGatewayError::RevocationRequest)?
            .error_for_status()
            .map_err(OidcGatewayError::RevocationRequest)?;

        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum OidcGatewayConfigurationError {
    #[error("invalid OIDC issuer URL {0}")]
    InvalidIssuerUrl(String),
}

#[derive(Debug, Error)]
pub enum OidcGatewayError {
    #[error("OIDC discovery request failed")]
    DiscoveryRequest(#[source] reqwest::Error),

    #[error("OIDC discovery payload is invalid")]
    DiscoveryPayload(#[source] reqwest::Error),

    #[error("OIDC provider issuer mismatch: expected {expected}, got {actual}")]
    IssuerMismatch { expected: String, actual: String },

    #[error("OIDC token request failed")]
    TokenRequest(#[source] reqwest::Error),

    #[error("OIDC token endpoint returned status {status} with oauth error {oauth_error:?}")]
    TokenEndpoint {
        status: u16,
        oauth_error: Option<String>,
    },

    #[error("OIDC token payload is invalid")]
    TokenPayload(#[source] reqwest::Error),

    #[error("JWKS request failed")]
    JwksRequest(#[source] reqwest::Error),

    #[error("JWKS payload is invalid")]
    JwksPayload(#[source] reqwest::Error),

    #[error("OIDC revocation request failed")]
    RevocationRequest(#[source] reqwest::Error),

    #[error("OIDC provider does not expose a revocation endpoint")]
    RevocationNotSupported,
}

async fn token_response(response: Response) -> Result<TokenResponse, OidcGatewayError> {
    let status = response.status();
    if !status.is_success() {
        let oauth_error = response
            .json::<OAuthErrorResponse>()
            .await
            .ok()
            .map(|payload| payload.error);
        return Err(OidcGatewayError::TokenEndpoint {
            status: status.as_u16(),
            oauth_error,
        });
    }

    response
        .json::<TokenResponse>()
        .await
        .map_err(OidcGatewayError::TokenPayload)
}
