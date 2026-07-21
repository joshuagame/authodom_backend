use std::sync::Arc;

use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use thiserror::Error;

use crate::config::OidcConfig;

use super::{
    domain::{
        AccessTokenClaims, AuthenticatedPrincipal, IdTokenClaims, IdTokenIdentity, TokenResponse,
    },
    gateway::{OidcGateway, OidcGatewayError},
    jwks_cache::{CachedSnapshot, JwksCache},
};

#[derive(Clone)]
pub struct AuthnService {
    gateway: Arc<OidcGateway>,
    jwks_cache: JwksCache,
    validation: JwtValidationConfig,
}

#[derive(Clone)]
pub struct JwtValidationConfig {
    pub expected_issuer: String,
    pub audience: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub allowed_algorithms: Vec<Algorithm>,
    pub accepted_token_header_types: Vec<String>,
    pub clock_skew_seconds: u64,
    pub reject_tokens_expiring_in_less_than_seconds: u64,
}

impl JwtValidationConfig {
    #[must_use]
    pub fn from_config(config: &OidcConfig) -> Self {
        Self {
            expected_issuer: config.issuer_url.clone(),
            audience: config.audience.clone(),
            client_id: config.client_id.clone(),
            redirect_uri: config.redirect_uri.clone(),
            allowed_algorithms: config.allowed_algorithms(),
            accepted_token_header_types: config.accepted_token_header_types.clone(),
            clock_skew_seconds: config.clock_skew_seconds,
            reject_tokens_expiring_in_less_than_seconds: config
                .reject_tokens_expiring_in_less_than_seconds,
        }
    }
}

impl AuthnService {
    #[must_use]
    pub fn new(
        gateway: Arc<OidcGateway>,
        jwks_cache: JwksCache,
        validation: JwtValidationConfig,
    ) -> Self {
        Self {
            gateway,
            jwks_cache,
            validation,
        }
    }

    /// Returns the discovered OIDC provider metadata.
    ///
    /// # Errors
    ///
    /// Returns [`AuthnError`] when OIDC discovery is unavailable or invalid.
    pub async fn provider_metadata(
        &self,
    ) -> Result<Arc<super::domain::OidcProviderMetadata>, AuthnError> {
        self.gateway
            .provider_metadata()
            .await
            .map_err(AuthnError::ProviderUnavailable)
    }

    /// Exchanges an authorization code for tokens with the configured provider.
    ///
    /// # Errors
    ///
    /// Returns [`AuthnError`] when the provider metadata is unavailable or the
    /// token endpoint rejects the exchange.
    pub async fn exchange_authorization_code(
        &self,
        client_secret: &crate::config::SecretString,
        code: &str,
        code_verifier: &str,
    ) -> Result<TokenResponse, AuthnError> {
        self.gateway
            .exchange_authorization_code(
                &self.validation.client_id,
                client_secret,
                code,
                &self.validation.redirect_uri,
                code_verifier,
            )
            .await
            .map_err(AuthnError::ProviderUnavailable)
    }

    /// Exchanges a refresh token for a new token set.
    ///
    /// # Errors
    ///
    /// Returns [`AuthnError`] when the provider metadata is unavailable or the
    /// token endpoint rejects the refresh exchange.
    pub async fn refresh_tokens(
        &self,
        client_secret: &crate::config::SecretString,
        refresh_token: &str,
    ) -> Result<TokenResponse, AuthnError> {
        self.gateway
            .refresh_tokens(&self.validation.client_id, client_secret, refresh_token)
            .await
            .map_err(AuthnError::ProviderUnavailable)
    }

    /// Revokes a refresh token when the provider supports revocation.
    ///
    /// # Errors
    ///
    /// Returns [`AuthnError`] when the provider metadata is unavailable or the
    /// revocation endpoint rejects the request.
    pub async fn revoke_refresh_token(
        &self,
        client_secret: &crate::config::SecretString,
        refresh_token: &str,
    ) -> Result<(), AuthnError> {
        self.gateway
            .revoke_refresh_token(&self.validation.client_id, client_secret, refresh_token)
            .await
            .map_err(AuthnError::ProviderUnavailable)
    }

    /// Validates a bearer access token against the configured OIDC provider.
    ///
    /// # Errors
    ///
    /// Returns [`AuthnError`] when discovery or JWKS retrieval fails, the JWT
    /// header is malformed, the token signature cannot be verified, or the
    /// claims do not represent a valid API access token for Authodom.
    pub async fn validate_access_token(
        &self,
        token: &str,
    ) -> Result<AuthenticatedPrincipal, AuthnError> {
        let claims = self.validate_token::<AccessTokenClaims>(token).await?;

        let audiences = claims.aud.clone().into_vec();
        let has_expected_audience = audiences.iter().any(|aud| aud == &self.validation.audience);
        if !has_expected_audience {
            if audiences
                .iter()
                .any(|aud| aud == &self.validation.client_id)
            {
                return Err(AuthnError::IdTokenPresented);
            }
            return Err(AuthnError::InvalidAudience(
                self.validation.audience.clone(),
            ));
        }

        Ok(claims.into_principal())
    }

    /// Validates an ID token and enforces the expected nonce.
    ///
    /// # Errors
    ///
    /// Returns [`AuthnError`] when the token is malformed, does not validate
    /// against the provider keys, or the nonce/audience are not those expected
    /// for the confidential client.
    pub async fn validate_id_token(
        &self,
        token: &str,
        expected_nonce: &str,
    ) -> Result<IdTokenIdentity, AuthnError> {
        let claims = self.validate_token::<IdTokenClaims>(token).await?;

        let audiences = claims.aud.clone().into_vec();
        if !audiences
            .iter()
            .any(|aud| aud == &self.validation.client_id)
        {
            return Err(AuthnError::InvalidAudience(
                self.validation.client_id.clone(),
            ));
        }

        let nonce = claims.nonce.clone().ok_or(AuthnError::MissingNonce)?;
        if nonce != expected_nonce {
            return Err(AuthnError::NonceMismatch);
        }

        Ok(claims.into_identity())
    }

    async fn validate_token<T>(&self, token: &str) -> Result<T, AuthnError>
    where
        T: for<'de> serde::Deserialize<'de>,
    {
        let metadata = self
            .gateway
            .provider_metadata()
            .await
            .map_err(AuthnError::ProviderUnavailable)?;
        let header = decode_header(token).map_err(AuthnError::MalformedToken)?;

        if !self.validation.allowed_algorithms.contains(&header.alg) {
            return Err(AuthnError::UnsupportedAlgorithm(format!(
                "{:?}",
                header.alg
            )));
        }

        if !self.validation.accepted_token_header_types.is_empty()
            && let Some(token_type) = header.typ.as_deref()
            && !self
                .validation
                .accepted_token_header_types
                .iter()
                .any(|expected| expected.eq_ignore_ascii_case(token_type))
        {
            return Err(AuthnError::UnexpectedTokenType(token_type.to_owned()));
        }

        let kid = header.kid.ok_or(AuthnError::MissingKeyId)?;
        let jwks = self
            .resolve_jwks_for_kid(metadata.jwks_uri.clone(), &kid)
            .await?;
        let jwk = jwks
            .find(&kid)
            .ok_or_else(|| AuthnError::UnknownKeyId(kid.clone()))?;
        let decoding_key = DecodingKey::from_jwk(jwk).map_err(AuthnError::InvalidJwk)?;

        let mut validation = Validation::new(self.validation.allowed_algorithms[0]);
        validation
            .algorithms
            .clone_from(&self.validation.allowed_algorithms);
        validation.set_issuer(&[self.validation.expected_issuer.as_str()]);
        validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        validation.leeway = self.validation.clock_skew_seconds;
        validation.reject_tokens_expiring_in_less_than =
            self.validation.reject_tokens_expiring_in_less_than_seconds;
        validation.validate_aud = false;
        validation.validate_nbf = true;

        decode::<T>(token, &decoding_key, &validation)
            .map(|token_data| token_data.claims)
            .map_err(AuthnError::TokenValidation)
    }

    async fn resolve_jwks_for_kid(
        &self,
        jwks_uri: String,
        kid: &str,
    ) -> Result<Arc<jsonwebtoken::jwk::JwkSet>, AuthnError> {
        let cached = self.jwks_cache.snapshot().await;
        let mut jwks = match cached.clone() {
            Some(snapshot) if !snapshot.expired => snapshot.jwks,
            Some(snapshot) => {
                self.refresh_jwks_or_fallback(jwks_uri.clone(), snapshot)
                    .await?
            }
            None => self.refresh_jwks(jwks_uri.clone()).await?,
        };

        if jwks.find(kid).is_some() {
            return Ok(jwks);
        }

        jwks = self.refresh_jwks(jwks_uri).await?;
        if jwks.find(kid).is_none() {
            return Err(AuthnError::UnknownKeyId(kid.to_owned()));
        }

        Ok(jwks)
    }

    async fn refresh_jwks_or_fallback(
        &self,
        jwks_uri: String,
        cached: CachedSnapshot,
    ) -> Result<Arc<jsonwebtoken::jwk::JwkSet>, AuthnError> {
        match self.refresh_jwks(jwks_uri).await {
            Ok(jwks) => Ok(jwks),
            Err(_) => Ok(cached.jwks),
        }
    }

    async fn refresh_jwks(
        &self,
        jwks_uri: String,
    ) -> Result<Arc<jsonwebtoken::jwk::JwkSet>, AuthnError> {
        let jwks = self
            .gateway
            .fetch_jwks(&jwks_uri)
            .await
            .map_err(AuthnError::ProviderUnavailable)?;
        Ok(self.jwks_cache.replace(jwks).await)
    }
}

#[derive(Debug, Error)]
pub enum AuthnError {
    #[error("OIDC provider unavailable")]
    ProviderUnavailable(#[source] OidcGatewayError),

    #[error("JWT header is malformed")]
    MalformedToken(#[source] jsonwebtoken::errors::Error),

    #[error("JWT uses unsupported signing algorithm {0}")]
    UnsupportedAlgorithm(String),

    #[error("JWT header is missing kid")]
    MissingKeyId,

    #[error("JWT header type {0} is not accepted")]
    UnexpectedTokenType(String),

    #[error("JWT key {0} was not found in the JWKS")]
    UnknownKeyId(String),

    #[error("JWT JWK is invalid")]
    InvalidJwk(#[source] jsonwebtoken::errors::Error),

    #[error("JWT validation failed")]
    TokenValidation(#[source] jsonwebtoken::errors::Error),

    #[error("JWT audience does not contain expected value {0}")]
    InvalidAudience(String),

    #[error("an ID token was presented where an access token is required")]
    IdTokenPresented,

    #[error("ID token is missing nonce")]
    MissingNonce,

    #[error("ID token nonce does not match the login transaction")]
    NonceMismatch,
}
