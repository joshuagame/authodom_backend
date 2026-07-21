use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use authodom_backend::authn::{
    gateway::OidcGateway,
    jwks_cache::JwksCache,
    service::{AuthnError, AuthnService, JwtValidationConfig},
};
use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
};
use jsonwebtoken::{
    Algorithm, EncodingKey, Header, encode,
    jwk::{Jwk, JwkSet},
};
use serde::Serialize;
use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::RwLock, task::JoinHandle};

const KEY_1_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDHSTL7L0gvluOB
Ia3kHkI639JK6BgjrirhbjBRentbLaAiehzwtEeiCKy7qVvKA2S7E3bHZz4hliZ6
izvNdum0/ZN5Xe+1JWWwJwUxmogoO/qprNcf1fF9krTEypFRpXACJfuv7vCIXBtq
uCHiM36VJaYmYQYEUw7Fib7ODR5uMZKBg3RbvWOLRg7vgu6ILXbGirRU8S5b/PAQ
OjaemGTqZ6SNifNBTTjo0J21eBJfNVJ8WuQp28xMNH37Qj+dDW219rDe0UxeXC3t
9RyJui0Y8b3e4JzAMEJH+7kiUD4C55Gmj7f/Go0zQ9GBRhV+n2BA9U+wFDXqWg8F
KrkLDqXVAgMBAAECggEAVJSNrawgoAoTXtAThJkPFPu/vgkJjcMy8eCZY0tvpYAU
0e0v8T0ilfPGlBNKINAV5YxaQkFgTlLy29nSNN7+S9G/0Kf8v84yfXPiMW5b0W+7
cF4qI5ni15/3Vvp+eL+VbWP/kWkA727gOAgUYXPnipejD/Dn49f4kgBnWf6ZZryl
rUjbS1JKVp8k/uK6gNYT0fEYlBBUVnktHYfYdqcLxwOppvBu11z35Kp6h3dGyquv
z/cdC2VP6dtvYwRSfxaMrOi770cXoF8yul1fwFhaiLSoAHQ/ry4a0+8wfYO470fm
9KMPkArWsem72JZf9DRlvKKYnbcUM08Ys0TxyA/uVQKBgQDjE6edb/CMEW19d6t1
pftYOwjc/j9AnlmTzPiI1DRAoCQ9IS+oR7Pq/9RlgWKjLDDYK0qS2hbrpY01JBhB
xF/PviAmA4Y4932eAX2/Gis9s9QCPSxaYS4xes9iBZNTMOEgf0kZ7s01e44tcf39
Of5EOFmJVjDGKIlApJ1joIjRQwKBgQDgq1yoboYPNtRiU6C3TDLB7aMwwpAXoOPt
i5kFj7aOf/Zv0hbZtRRMvp4JYC4nLlsk7/vwzBkdqRkyMf9pI5PEIao6apzOI9Tc
UXKt4zqjzgIywPLClV3rDDMjTF/KWY9Tcr7qruoXvGr5RgOIHWshat9730esqdQC
SqtF0NoPBwKBgQCSgh/nKE4fUS8/gHKT2Z+tcYlqbHALFR/eiKTiQ2fjOm+nMT46
aOjgemdjhnNJrD1ne6cF0MhxCcNtwfgUlsrqklTTsfprzuKxi2zCW/QCP4BOYYG4
XnMbYY1kRQyk5CicewODQ9wK4cj98Upak4xGH8VFIuMdNxI3Lv6NRQqBWQKBgQCZ
6MqxGAX+pjEYqvGOoESlVYZWAPN1PGLoeJl7ldgaBs9sCyBcRBCEApGBGsKDVN5b
j4uoiikqiI0aNeYiwJyZ3/YdzqtdDG7l/2XweZnSXW5kFoo3gtu0Ccd+hvOYS4JE
SHdBjlIPsKQX4D7LIFwjqHMxCOSxBCaY604ppcm8QQKBgQDaKq2EGkxPBjbwhCXq
gzpV7UEUi2jh45e2cQWgdgq/puyy0YSGJ1BB+2lUG9ALlTwh4LvCuTu8xOrWwHPw
nWnKtK28FB8oqbBiOcdB0VegE+4Qj2C/chh/vwrAHPWHT54QPnFJBbGQo/Yx1wvV
gjN8gnCn9IvqrVIvQ4m0d/yQZA==
-----END PRIVATE KEY-----";

const KEY_2_PEM: &str = r"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCvJgykeWo8cQ8E
pwgd31AyczoshggvxoKTPN12shaPk2zhtEtfGvmE2zfaeJscntW281NMf60bQNhP
dv08WZhypJCeO0ZnWZxc5jNHAajSoV6zig4ghPqq11+DtekugpsatZ+NpENxjaw8
gIZwrG2wtY1hCDemt8ZDv1lyS91QXb8xRhDdevdKQJrgPy1PYWqrKe0GjRHbw+Ur
3CFYPz9FuYYSFr/BRvDcm1gMg4GmY7KMO9zh2gYirRovfPkXCjRuo2hTQAPwQGIw
C8H+JiRoGz+SI9VPLanN2umwQzGSW8LFSNs5TqdeKUs/i6BRf0wXcYeLAQKYve9K
7l34zJC1AgMBAAECggEAJP85EW8SOUU6gmWUCddXleiQI8KGLS1V/KsRLtbsfBSM
ndqbRzIn/d/emvf57+A/TZ91e4XGt6iJaLO+R0a3tJO9dqcXtpIPvPHlZ/zaP+/V
VMB3PnhIiNjotKYy5N+yysANvXoywuRFuxv9CgTqQLcA77uwIbfVGg9r4gBTdfuW
Bwknc3EXr9StGLmVMHo+DogECKRhPRhss/ntXZSFJz/LQrfI7CM44fH+4y3lcjfz
HV7gsRp7aGqVBOxP5fqrOAdkztkzQkBTiTzVKfob3ZL1uGSJnVzi+og4XcNsFzN/
blEgJJvKEbn4N29czA9+aF4nCKqdy6lR3TKBzy1uAQKBgQDVQyPMamXUDi3ARd6E
Uj0T8OD8WFgY67wylIptaiJJBk6x26nY85uHCU6Ib+wRLmeT5MwsYs8Cn0a/f7VL
QOuyFL7h1FIkWpjncnFFoLRD4Xod5Dvxm0KjX4jX409Xq9aLGO94o+zTLO1FA+KK
CJVp/dgNJiMy5Rmw9py4H9oVAQKBgQDSP5b0cxKQl1Fecljujma52e7yDiWzKoch
+Qyb2lQOSGyRKwYi85OOyeYdyQOutkwJsjoNDR3++asZ3t1m1qw2iapxk46ufPJe
Vce1+1GlzL8oZ2+FpvIS2/7a/6KNSLasTJgj0N1DOHk54lmOWS57QcOT9DLSXmYI
0jogFpi3tQKBgDTycV3cAKIQTx2Qezlg7ZcY09Ly4BR32oa4SFH36sE0lq8juVyK
xs9U6TGIkBSH7+FRCbvvYDPndXov68PeP2Y8LlQFEcvCznmP+T1vM7Iytc3cD2Hh
yT6khmYLInTCzgZEz5elIzQe0F21JDZfATGKe2xwTobhSGqeH7S6+7sBAoGBAMHu
m+xhlHdAzHJk4Tkyqvi1WF13xTiNetZQZlwAOFZwYYxJ9kAZEzu7agKBX18xkdPD
zR4qwkdlvnh/hRON4o3v0AMxi4PRhrKTR0LKTda0lILNXiYXBuV0fZE+CY9uyekG
QbOPvfh6R/+nlNnj0ycoUyHPN22qW025tJnSng2dAoGAM2pX0CaT2nHun+Up03WC
kL+r6e2vrsiNaNv4nUOtv9dO/giDtmjU1EWuXlYTkKJ2HTPTmE58ZPq58UV4UIPM
kyZgZnujPCqPI2Bh7HmiEEE8+S/ErOrxiWEPp6L5AqvfTIkFs19q4TcRB19M7ROd
9r2dSpDTP0afarBkATlw5v4=
-----END PRIVATE KEY-----";

#[tokio::test]
async fn validates_access_token_against_discovery_and_jwks() {
    let server = MockOidcServer::spawn().await;
    server
        .install_keys(&[key_material(KEY_1_PEM, "kid-1")])
        .await;
    let service = server.authn_service();

    let principal = service
        .validate_access_token(&server.issue_access_token(KEY_1_PEM, "kid-1", &["authodom-api"]))
        .await
        .expect("access token must validate");

    assert_eq!(principal.external_identity.issuer, server.issuer(),);
    assert_eq!(principal.external_identity.subject, "user-123");
    assert_eq!(
        principal.scope,
        vec!["users:read".to_owned(), "roles:read".to_owned()]
    );

    let metadata = service
        .provider_metadata()
        .await
        .expect("provider metadata must be available");
    assert_eq!(metadata.token_endpoint, format!("{}token", server.issuer()));
}

#[tokio::test]
async fn refreshes_jwks_once_when_a_new_kid_appears() {
    let server = MockOidcServer::spawn().await;
    server
        .install_keys(&[key_material(KEY_1_PEM, "kid-1")])
        .await;
    let service = server.authn_service();

    service
        .validate_access_token(&server.issue_access_token(KEY_1_PEM, "kid-1", &["authodom-api"]))
        .await
        .expect("first token must warm the JWKS cache");

    server
        .install_keys(&[key_material(KEY_2_PEM, "kid-2")])
        .await;

    let principal = service
        .validate_access_token(&server.issue_access_token(KEY_2_PEM, "kid-2", &["authodom-api"]))
        .await
        .expect("new kid must trigger a JWKS refresh");

    assert_eq!(principal.external_identity.subject, "user-123");
}

#[tokio::test]
async fn rejects_id_token_audience_for_api_authorization() {
    let server = MockOidcServer::spawn().await;
    server
        .install_keys(&[key_material(KEY_1_PEM, "kid-1")])
        .await;
    let service = server.authn_service();

    let error = service
        .validate_access_token(&server.issue_access_token(KEY_1_PEM, "kid-1", &["authodom-web"]))
        .await
        .expect_err("token with client audience only must be rejected");

    assert!(matches!(error, AuthnError::IdTokenPresented));
}

#[tokio::test]
async fn fails_closed_when_jwks_payload_is_invalid() {
    let server = MockOidcServer::spawn().await;
    server.set_invalid_jwks(true);
    let service = server.authn_service();

    let error = service
        .validate_access_token(&server.issue_access_token(KEY_1_PEM, "kid-1", &["authodom-api"]))
        .await
        .expect_err("invalid JWKS payload must fail closed");

    assert!(matches!(error, AuthnError::ProviderUnavailable(_)));
}

#[derive(Clone)]
struct MockOidcState {
    issuer: Arc<RwLock<String>>,
    jwks: Arc<RwLock<JwkSet>>,
    invalid_jwks: Arc<AtomicBool>,
}

struct MockOidcServer {
    issuer: String,
    state: MockOidcState,
    _task: JoinHandle<()>,
}

impl MockOidcServer {
    async fn spawn() -> Self {
        let state = MockOidcState {
            issuer: Arc::new(RwLock::new(String::new())),
            jwks: Arc::new(RwLock::new(JwkSet { keys: Vec::new() })),
            invalid_jwks: Arc::new(AtomicBool::new(false)),
        };

        let app = Router::new()
            .route("/auth/v1/.well-known/openid-configuration", get(discovery))
            .route("/auth/v1/jwks", get(jwks))
            .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("test listener must bind");
        let address = listener
            .local_addr()
            .expect("test listener address must be known");
        let issuer = format!("http://{address}/auth/v1/");
        *state.issuer.write().await = issuer.clone();

        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("mock OIDC server must stay alive");
        });

        Self {
            issuer,
            state,
            _task: task,
        }
    }

    fn issuer(&self) -> &str {
        &self.issuer
    }

    fn authn_service(&self) -> AuthnService {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("test reqwest client must build");

        AuthnService::new(
            Arc::new(
                OidcGateway::new(client, &self.issuer).expect("test OIDC gateway must be valid"),
            ),
            JwksCache::new(Duration::from_secs(60)),
            JwtValidationConfig {
                expected_issuer: self.issuer.clone(),
                audience: "authodom-api".to_owned(),
                client_id: "authodom-web".to_owned(),
                redirect_uri: "http://localhost:3000/api/auth/callback".to_owned(),
                allowed_algorithms: vec![Algorithm::RS256],
                accepted_token_header_types: vec!["JWT".to_owned()],
                clock_skew_seconds: 60,
                reject_tokens_expiring_in_less_than_seconds: 5,
            },
        )
    }

    async fn install_keys(&self, keys: &[KeyMaterial]) {
        *self.state.jwks.write().await = JwkSet {
            keys: keys.iter().map(|key| key.jwk.clone()).collect(),
        };
        self.set_invalid_jwks(false);
    }

    fn set_invalid_jwks(&self, value: bool) {
        self.state.invalid_jwks.store(value, Ordering::Relaxed);
    }

    fn issue_access_token(&self, pem: &str, kid: &str, aud: &[&str]) -> String {
        let encoding_key =
            EncodingKey::from_rsa_pem(pem.as_bytes()).expect("RSA test key must parse");
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_owned());
        header.typ = Some("JWT".to_owned());

        let claims = TestClaims {
            iss: self.issuer.clone(),
            sub: "user-123".to_owned(),
            aud: aud.iter().map(|value| (*value).to_owned()).collect(),
            exp: unix_now() + 3600,
            nbf: unix_now().saturating_sub(30),
            iat: unix_now().saturating_sub(30),
            scope: "users:read roles:read".to_owned(),
            client_id: "authodom-web".to_owned(),
        };

        encode(&header, &claims, &encoding_key).expect("JWT test token must encode")
    }
}

#[derive(Clone)]
struct KeyMaterial {
    jwk: Jwk,
}

fn key_material(pem: &str, kid: &str) -> KeyMaterial {
    let encoding_key = EncodingKey::from_rsa_pem(pem.as_bytes()).expect("RSA test key must parse");
    let jwk = Jwk::from_encoding_key(&encoding_key, Algorithm::RS256)
        .expect("JWK must derive from RSA private key");
    let mut jwk_value = serde_json::to_value(jwk).expect("JWK must serialize");
    if let Value::Object(ref mut object) = jwk_value {
        object.insert("kid".to_owned(), Value::String(kid.to_owned()));
        object.insert("use".to_owned(), Value::String("sig".to_owned()));
        object.insert("alg".to_owned(), Value::String("RS256".to_owned()));
    }

    KeyMaterial {
        jwk: serde_json::from_value(jwk_value).expect("JWK JSON must deserialize"),
    }
}

#[derive(Serialize)]
struct TestClaims {
    iss: String,
    sub: String,
    aud: Vec<String>,
    exp: u64,
    nbf: u64,
    iat: u64,
    scope: String,
    client_id: String,
}

async fn discovery(State(state): State<MockOidcState>) -> Json<Value> {
    let issuer = state.issuer.read().await.clone();
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{}authorize", state.issuer.read().await.clone()),
        "token_endpoint": format!("{}token", state.issuer.read().await.clone()),
        "jwks_uri": format!("{}jwks", state.issuer.read().await.clone()),
        "revocation_endpoint": format!("{}revoke", state.issuer.read().await.clone()),
        "end_session_endpoint": format!("{}logout", state.issuer.read().await.clone()),
    }))
}

async fn jwks(State(state): State<MockOidcState>) -> Response {
    if state.invalid_jwks.load(Ordering::Relaxed) {
        return (
            StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/json")],
            "{invalid json",
        )
            .into_response();
    }

    Json(state.jwks.read().await.clone()).into_response()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock must be after unix epoch")
        .as_secs()
}
