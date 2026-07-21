use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize)]
pub struct OidcProviderMetadata {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub revocation_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExternalIdentity {
    pub issuer: String,
    pub subject: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedPrincipal {
    pub external_identity: ExternalIdentity,
    pub audience: Vec<String>,
    pub scope: Vec<String>,
    pub client_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IdTokenIdentity {
    pub external_identity: ExternalIdentity,
}

#[derive(Clone, Debug, Deserialize)]
pub struct AccessTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: AudienceClaim,
    pub exp: u64,
    pub nbf: Option<u64>,
    pub iat: Option<u64>,
    pub scope: Option<String>,
    pub client_id: Option<String>,
    pub azp: Option<String>,
}

impl AccessTokenClaims {
    #[must_use]
    pub fn into_principal(self) -> AuthenticatedPrincipal {
        let _ = self.exp;
        let _ = self.nbf;
        let _ = self.iat;
        let _ = self.azp;

        AuthenticatedPrincipal {
            external_identity: ExternalIdentity {
                issuer: self.iss,
                subject: self.sub,
            },
            audience: self.aud.into_vec(),
            scope: self
                .scope
                .as_deref()
                .map(|scope| scope.split_whitespace().map(ToOwned::to_owned).collect())
                .unwrap_or_default(),
            client_id: self.client_id,
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct IdTokenClaims {
    pub iss: String,
    pub sub: String,
    pub aud: AudienceClaim,
    pub exp: u64,
    pub nbf: Option<u64>,
    pub iat: Option<u64>,
    pub nonce: Option<String>,
    pub azp: Option<String>,
}

impl IdTokenClaims {
    #[must_use]
    pub fn into_identity(self) -> IdTokenIdentity {
        let _ = self.exp;
        let _ = self.nbf;
        let _ = self.iat;
        let _ = self.azp;
        let _ = self.aud;

        IdTokenIdentity {
            external_identity: ExternalIdentity {
                issuer: self.iss,
                subject: self.sub,
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum AudienceClaim {
    Single(String),
    Multiple(Vec<String>),
}

impl AudienceClaim {
    #[must_use]
    pub fn into_vec(self) -> Vec<String> {
        match self {
            Self::Single(value) => vec![value],
            Self::Multiple(values) => values,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: Option<u64>,
    pub refresh_token: Option<String>,
    pub id_token: Option<String>,
    pub scope: Option<String>,
}
