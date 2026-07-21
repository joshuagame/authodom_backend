use std::{
    collections::HashMap,
    env,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use authodom_backend::{
    app_state::AppState,
    audit::{service::AuditService, store::PgAuditStore},
    auth::{service::BrowserAuthService, store::PgAuthStore},
    authn::{
        gateway::OidcGateway,
        jwks_cache::JwksCache,
        service::{AuthnService, JwtValidationConfig},
    },
    config::{JwtAlgorithm, OidcConfig, SecretString, SessionConfig},
    health::{service::HealthService, store::PgHealthStore},
    http::app::build_router,
    roles::{service::RoleService, store::PgRoleStore},
};
use axum::{
    Form, Json, Router,
    body::{Body, to_bytes},
    extract::State,
    http::{
        Request, StatusCode,
        header::{COOKIE, LOCATION, SET_COOKIE},
    },
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{
    Algorithm, EncodingKey, Header, encode,
    jwk::{Jwk, JwkSet},
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{
    ConnectOptions, PgPool, Row,
    postgres::{PgConnectOptions, PgPoolOptions},
};
use tokio::{net::TcpListener, sync::RwLock, task::JoinHandle, time::sleep};
use tower::ServiceExt;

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

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

#[tokio::test]
async fn browser_auth_flow_regression_suite() {
    let database = TestDatabase::create().await;

    login_rejects_open_redirect(&database.pool).await;
    callback_creates_session_and_session_endpoint_works(&database.pool).await;
    callback_is_monouso(&database.pool).await;
    logout_revokes_session_and_clears_cookie(&database.pool).await;
    me_returns_effective_permissions(&database.pool).await;
    roles_endpoint_requires_permission(&database.pool).await;
    session_refreshes_tokens_when_near_expiry(&database.pool).await;
    concurrent_session_requests_trigger_single_refresh(&database.pool).await;
    logout_is_local_best_effort_when_revocation_fails(&database.pool).await;
    auth_events_are_audited(&database.pool).await;

    database.cleanup().await;
}

async fn login_rejects_open_redirect(pool: &PgPool) {
    let oidc = MockBrowserOidcServer::spawn().await;
    let app = test_app(pool.clone(), &oidc.issuer());

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/login?redirect=https://evil.example")
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("request must complete");

    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

async fn callback_creates_session_and_session_endpoint_works(pool: &PgPool) {
    let oidc = MockBrowserOidcServer::spawn().await;
    seed_active_user(pool, &oidc.issuer()).await;
    let app = test_app(pool.clone(), &oidc.issuer());

    let cookie = login_and_callback(&app, pool, &oidc, "/console").await;

    let session_response = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/session")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("session request must complete");

    assert_eq!(session_response.status(), StatusCode::OK);
    let body = to_bytes(session_response.into_body(), 16 * 1024)
        .await
        .expect("body must be readable");
    let payload: Value = serde_json::from_slice(&body).expect("body must be JSON");
    assert_eq!(payload["subject"], "user-123");
    assert_eq!(payload["role"], "admin");
}

async fn callback_is_monouso(pool: &PgPool) {
    let oidc = MockBrowserOidcServer::spawn().await;
    seed_active_user(pool, &oidc.issuer()).await;
    let app = test_app(pool.clone(), &oidc.issuer());

    let login_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/login?redirect=/")
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("login request must complete");
    let state = extract_state(login_response.headers().get(LOCATION));
    oidc.set_nonce(&fetch_nonce(pool, &state).await).await;

    let first = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/auth/callback?code=good-code&state={state}"))
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("callback must complete");
    assert_eq!(first.status(), StatusCode::SEE_OTHER);

    let second = app
        .oneshot(
            Request::builder()
                .uri(format!("/api/auth/callback?code=good-code&state={state}"))
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("callback replay must complete");
    assert_eq!(second.status(), StatusCode::UNAUTHORIZED);
}

async fn logout_revokes_session_and_clears_cookie(pool: &PgPool) {
    let oidc = MockBrowserOidcServer::spawn().await;
    seed_active_user(pool, &oidc.issuer()).await;
    let app = test_app(pool.clone(), &oidc.issuer());

    let cookie = login_and_callback(&app, pool, &oidc, "/").await;

    let logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/logout?redirect=/bye")
                .header(COOKIE, cookie.clone())
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("logout request must complete");

    assert_eq!(logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(
        logout
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some("/bye")
    );
    let cleared_cookie = logout
        .headers()
        .get(SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .expect("logout must clear cookie");
    assert!(cleared_cookie.contains("Max-Age=0"));

    let session = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/session")
                .header(COOKIE, cookie)
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("session request must complete");
    assert_eq!(session.status(), StatusCode::UNAUTHORIZED);
}

async fn me_returns_effective_permissions(pool: &PgPool) {
    let oidc = MockBrowserOidcServer::spawn().await;
    seed_active_user(pool, &oidc.issuer()).await;
    let app = test_app(pool.clone(), &oidc.issuer());

    let cookie = login_and_callback(&app, pool, &oidc, "/").await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/me")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("me request must complete");

    assert_eq!(response.status(), StatusCode::OK);
    let body = to_bytes(response.into_body(), 16 * 1024)
        .await
        .expect("body must be readable");
    let payload: Value = serde_json::from_slice(&body).expect("body must be JSON");
    assert_eq!(payload["subject"], "user-123");
    assert_eq!(payload["role"], "admin");
    assert!(
        payload["permissions"]
            .as_array()
            .is_some_and(|permissions| permissions.iter().any(|value| value == "roles:readall"))
    );
}

async fn roles_endpoint_requires_permission(pool: &PgPool) {
    let admin_oidc = MockBrowserOidcServer::spawn().await;
    seed_active_user(pool, &admin_oidc.issuer()).await;
    let app = test_app(pool.clone(), &admin_oidc.issuer());

    let anonymous = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/roles")
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("anonymous request must complete");
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);

    let limited_oidc = MockBrowserOidcServer::spawn().await;
    seed_active_user_with_role(pool, &limited_oidc.issuer(), "viewer").await;
    let limited_app = test_app(pool.clone(), &limited_oidc.issuer());
    let limited_cookie = login_and_callback(&limited_app, pool, &limited_oidc, "/").await;

    let forbidden = limited_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/v1/roles")
                .header(COOKIE, &limited_cookie)
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("forbidden request must complete");
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);

    let admin_cookie = login_and_callback(&app, pool, &admin_oidc, "/").await;
    let allowed = app
        .oneshot(
            Request::builder()
                .uri("/api/v1/roles")
                .header(COOKIE, &admin_cookie)
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("allowed request must complete");
    assert_eq!(allowed.status(), StatusCode::OK);
}

async fn session_refreshes_tokens_when_near_expiry(pool: &PgPool) {
    let oidc = MockBrowserOidcServer::spawn().await;
    oidc.set_authorization_expires_in(30).await;
    oidc.set_refresh_response("rotated-refresh-token", 3600)
        .await;
    seed_active_user(pool, &oidc.issuer()).await;
    let app = test_app(pool.clone(), &oidc.issuer());

    let cookie = login_and_callback(&app, pool, &oidc, "/").await;

    let response = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/session")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("session request must complete");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(oidc.refresh_call_count(), 1);

    let row = sqlx::query(
        r"
        SELECT convert_from(refresh_token_ciphertext, 'UTF8') AS refresh_token, version
        FROM auth_sessions
        WHERE revoked_at IS NULL
        ORDER BY created_at DESC
        LIMIT 1
        ",
    )
    .fetch_one(pool)
    .await
    .expect("session row must exist");
    assert_eq!(
        row.try_get::<String, _>("refresh_token")
            .expect("refresh token must decode"),
        "rotated-refresh-token"
    );
    assert_eq!(
        row.try_get::<i64, _>("version")
            .expect("version must exist"),
        2
    );
}

async fn concurrent_session_requests_trigger_single_refresh(pool: &PgPool) {
    let oidc = MockBrowserOidcServer::spawn().await;
    oidc.set_authorization_expires_in(30).await;
    oidc.set_refresh_response("rotated-refresh-token", 3600)
        .await;
    oidc.set_refresh_delay_ms(150).await;
    seed_active_user(pool, &oidc.issuer()).await;
    let app = test_app(pool.clone(), &oidc.issuer());

    let cookie = login_and_callback(&app, pool, &oidc, "/").await;

    let request = || {
        Request::builder()
            .uri("/api/auth/session")
            .header(COOKIE, &cookie)
            .body(Body::empty())
            .expect("request must be valid")
    };

    let first = app.clone().oneshot(request());
    let second = app.clone().oneshot(request());
    let (first, second) = tokio::join!(first, second);

    assert_eq!(
        first.expect("first request must complete").status(),
        StatusCode::OK
    );
    assert_eq!(
        second.expect("second request must complete").status(),
        StatusCode::OK
    );
    assert_eq!(oidc.refresh_call_count(), 1);
}

async fn logout_is_local_best_effort_when_revocation_fails(pool: &PgPool) {
    let oidc = MockBrowserOidcServer::spawn().await;
    oidc.fail_revocation(true);
    seed_active_user(pool, &oidc.issuer()).await;
    let app = test_app(pool.clone(), &oidc.issuer());

    let cookie = login_and_callback(&app, pool, &oidc, "/").await;

    let logout = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/logout?redirect=/done")
                .header(COOKIE, cookie.clone())
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("logout request must complete");

    assert_eq!(logout.status(), StatusCode::SEE_OTHER);
    assert_eq!(oidc.revoke_call_count(), 1);

    let session = app
        .oneshot(
            Request::builder()
                .uri("/api/auth/session")
                .header(COOKIE, cookie)
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("session request must complete");
    assert_eq!(session.status(), StatusCode::UNAUTHORIZED);
}

async fn auth_events_are_audited(pool: &PgPool) {
    let oidc = MockBrowserOidcServer::spawn().await;
    oidc.set_authorization_expires_in(30).await;
    oidc.set_refresh_response("audit-refresh-token", 3600).await;
    seed_active_user(pool, &oidc.issuer()).await;
    let app = test_app(pool.clone(), &oidc.issuer());

    let cookie = login_and_callback(&app, pool, &oidc, "/");
    let cookie = cookie.await;

    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/session")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("session request must complete");

    let _ = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/auth/logout?redirect=/done")
                .header(COOKIE, &cookie)
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("logout request must complete");

    let actions: Vec<String> = sqlx::query_scalar(
        r"
        SELECT action
        FROM audit_events
        WHERE metadata ->> 'issuer' = $1
           OR action IN ('auth.session_refresh', 'auth.logout')
        ORDER BY id
        ",
    )
    .bind(oidc.issuer())
    .fetch_all(pool)
    .await
    .expect("audit events must be queryable");

    assert!(actions.iter().any(|action| action == "auth.login"));
    assert!(
        actions
            .iter()
            .any(|action| action == "auth.session_refresh")
    );
    assert!(actions.iter().any(|action| action == "auth.logout"));
}

fn test_app(pool: PgPool, issuer: &str) -> Router {
    let authn_service = Arc::new(AuthnService::new(
        Arc::new(
            OidcGateway::new(
                reqwest::Client::builder()
                    .timeout(Duration::from_secs(2))
                    .build()
                    .expect("http client must build"),
                issuer,
            )
            .expect("oidc gateway must be valid"),
        ),
        JwksCache::new(Duration::from_secs(60)),
        JwtValidationConfig {
            expected_issuer: issuer.to_owned(),
            audience: "authodom-api".to_owned(),
            client_id: "authodom-web".to_owned(),
            redirect_uri: "http://localhost:3000/api/auth/callback".to_owned(),
            allowed_algorithms: vec![Algorithm::RS256],
            accepted_token_header_types: vec!["JWT".to_owned()],
            clock_skew_seconds: 60,
            reject_tokens_expiring_in_less_than_seconds: 5,
        },
    ));
    let browser_auth_service = BrowserAuthService::new(
        Arc::new(PgAuthStore::new(pool.clone())),
        authn_service.clone(),
        Arc::new(AuditService::new(Arc::new(PgAuditStore::new(pool.clone())))),
        &OidcConfig {
            issuer_url: issuer.to_owned(),
            client_id: "authodom-web".to_owned(),
            client_secret: SecretString::from("secret".to_owned()),
            audience: "authodom-api".to_owned(),
            redirect_uri: "http://localhost:3000/api/auth/callback".to_owned(),
            http_timeout_seconds: 2,
            jwks_cache_ttl_seconds: 60,
            clock_skew_seconds: 60,
            reject_tokens_expiring_in_less_than_seconds: 5,
            allowed_signing_algorithms: vec![
                JwtAlgorithm::try_from("RS256".to_owned()).expect("algorithm must parse"),
            ],
            accepted_token_header_types: vec!["JWT".to_owned()],
        },
        &SessionConfig {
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

async fn seed_active_user(pool: &PgPool, issuer: &str) {
    seed_active_user_with_role(pool, issuer, "admin").await;
}

async fn seed_active_user_with_role(pool: &PgPool, issuer: &str, role_name: &str) {
    if role_name == "viewer" {
        sqlx::query(
            r"
            INSERT INTO roles (name, description, is_system)
            VALUES ('viewer', 'Limited viewer', false)
            ON CONFLICT (name) DO NOTHING
            ",
        )
        .execute(pool)
        .await
        .expect("viewer role must be inserted");
    }

    sqlx::query(
        r"
        INSERT INTO users (issuer, subject, email, display_name, status, role_id)
        VALUES (
            $1,
            'user-123',
            'user@example.com',
            'Demo User',
            'active',
            (SELECT id FROM roles WHERE name = $2)
        )
        ",
    )
    .bind(issuer)
    .bind(role_name)
    .execute(pool)
    .await
    .expect("test user must be inserted");
}

async fn login_and_callback(
    app: &Router,
    pool: &PgPool,
    oidc: &MockBrowserOidcServer,
    redirect: &str,
) -> String {
    let login_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/auth/login?redirect={redirect}"))
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("login request must complete");
    let state = extract_state(login_response.headers().get(LOCATION));
    oidc.set_nonce(&fetch_nonce(pool, &state).await).await;

    let callback_response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/api/auth/callback?code=good-code&state={state}"))
                .body(Body::empty())
                .expect("request must be valid"),
        )
        .await
        .expect("callback request must complete");

    assert_eq!(callback_response.status(), StatusCode::SEE_OTHER);
    cookie_from_set_cookie(
        callback_response
            .headers()
            .get(SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .expect("session cookie must be set"),
    )
}

async fn fetch_nonce(pool: &PgPool, state: &str) -> String {
    let state_hash = sha256_hex(state.as_bytes());
    let row = sqlx::query(
        "SELECT convert_from(nonce_ciphertext, 'UTF8') AS nonce FROM oidc_login_transactions WHERE state_hash = $1",
    )
    .bind(state_hash)
    .fetch_one(pool)
    .await
    .expect("nonce row must exist");

    row.try_get::<String, _>("nonce")
        .expect("nonce must decode as UTF-8")
}

fn extract_state(location: Option<&axum::http::HeaderValue>) -> String {
    let location = location
        .and_then(|value| value.to_str().ok())
        .expect("location header must be present");
    let location = reqwest::Url::parse(location).expect("authorization URL must parse");
    location
        .query_pairs()
        .find_map(|(key, value)| (key == "state").then(|| value.into_owned()))
        .expect("state must be present")
}

fn cookie_from_set_cookie(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .expect("set-cookie must contain name and value")
        .to_owned()
}

fn sha256_hex(input: &[u8]) -> String {
    let mut output = String::with_capacity(64);
    for byte in Sha256::digest(input) {
        use std::fmt::Write as _;
        let _ = write!(output, "{byte:02x}");
    }
    output
}

#[derive(Clone)]
struct MockBrowserOidcState {
    issuer: Arc<RwLock<String>>,
    jwks: Arc<RwLock<JwkSet>>,
    nonce: Arc<RwLock<String>>,
    invalid_jwks: Arc<AtomicBool>,
    authorization_expires_in: Arc<RwLock<u64>>,
    refresh_expires_in: Arc<RwLock<u64>>,
    refresh_token_value: Arc<RwLock<String>>,
    refresh_calls: Arc<AtomicUsize>,
    revoke_calls: Arc<AtomicUsize>,
    refresh_delay_ms: Arc<RwLock<u64>>,
    fail_revocation: Arc<AtomicBool>,
}

struct MockBrowserOidcServer {
    issuer: String,
    state: MockBrowserOidcState,
    _task: JoinHandle<()>,
}

impl MockBrowserOidcServer {
    async fn spawn() -> Self {
        let state = MockBrowserOidcState {
            issuer: Arc::new(RwLock::new(String::new())),
            jwks: Arc::new(RwLock::new(JwkSet {
                keys: vec![test_jwk()],
            })),
            nonce: Arc::new(RwLock::new(String::new())),
            invalid_jwks: Arc::new(AtomicBool::new(false)),
            authorization_expires_in: Arc::new(RwLock::new(3600)),
            refresh_expires_in: Arc::new(RwLock::new(3600)),
            refresh_token_value: Arc::new(RwLock::new("initial-refresh-token".to_owned())),
            refresh_calls: Arc::new(AtomicUsize::new(0)),
            revoke_calls: Arc::new(AtomicUsize::new(0)),
            refresh_delay_ms: Arc::new(RwLock::new(0)),
            fail_revocation: Arc::new(AtomicBool::new(false)),
        };

        let app = Router::new()
            .route("/auth/v1/.well-known/openid-configuration", get(discovery))
            .route("/auth/v1/jwks", get(jwks))
            .route("/auth/v1/token", post(token))
            .route("/auth/v1/revoke", post(revoke))
            .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener must bind");
        let issuer = format!(
            "http://{}/auth/v1/",
            listener.local_addr().expect("listener must expose address")
        );
        *state.issuer.write().await = issuer.clone();

        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .await
                .expect("mock oidc server must stay alive");
        });

        Self {
            issuer,
            state,
            _task: task,
        }
    }

    fn issuer(&self) -> String {
        self.issuer.clone()
    }

    async fn set_nonce(&self, nonce: &str) {
        *self.state.nonce.write().await = nonce.to_owned();
    }

    async fn set_authorization_expires_in(&self, value: u64) {
        *self.state.authorization_expires_in.write().await = value;
    }

    async fn set_refresh_response(&self, refresh_token: &str, expires_in: u64) {
        *self.state.refresh_token_value.write().await = refresh_token.to_owned();
        *self.state.refresh_expires_in.write().await = expires_in;
    }

    async fn set_refresh_delay_ms(&self, value: u64) {
        *self.state.refresh_delay_ms.write().await = value;
    }

    fn fail_revocation(&self, value: bool) {
        self.state.fail_revocation.store(value, Ordering::Relaxed);
    }

    fn refresh_call_count(&self) -> usize {
        self.state.refresh_calls.load(Ordering::Relaxed)
    }

    fn revoke_call_count(&self) -> usize {
        self.state.revoke_calls.load(Ordering::Relaxed)
    }
}

async fn discovery(State(state): State<MockBrowserOidcState>) -> Json<Value> {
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

async fn jwks(State(state): State<MockBrowserOidcState>) -> Response {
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

async fn token(
    State(state): State<MockBrowserOidcState>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    let grant_type = form
        .get("grant_type")
        .map(String::as_str)
        .unwrap_or_default();
    let encoding_key = EncodingKey::from_rsa_pem(KEY_1_PEM.as_bytes()).expect("rsa key must parse");
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("kid-1".to_owned());
    header.typ = Some("JWT".to_owned());
    let now = time::OffsetDateTime::now_utc()
        .unix_timestamp()
        .cast_unsigned();

    match grant_type {
        "authorization_code" => {
            let claims = IdTokenFixture {
                iss: state.issuer.read().await.clone(),
                sub: "user-123".to_owned(),
                aud: vec!["authodom-web".to_owned()],
                exp: now + 3600,
                nbf: now.saturating_sub(10),
                iat: now.saturating_sub(10),
                nonce: state.nonce.read().await.clone(),
            };
            let id_token = encode(&header, &claims, &encoding_key).expect("id token must encode");
            Json(json!({
                "access_token": URL_SAFE_NO_PAD.encode("access-token"),
                "refresh_token": "initial-refresh-token",
                "token_type": "Bearer",
                "expires_in": *state.authorization_expires_in.read().await,
                "id_token": id_token,
                "scope": "openid profile email"
            }))
            .into_response()
        }
        "refresh_token" => {
            state.refresh_calls.fetch_add(1, Ordering::Relaxed);
            let delay_ms = *state.refresh_delay_ms.read().await;
            if delay_ms > 0 {
                sleep(Duration::from_millis(delay_ms)).await;
            }
            Json(json!({
                "access_token": URL_SAFE_NO_PAD.encode("refreshed-access-token"),
                "refresh_token": state.refresh_token_value.read().await.clone(),
                "token_type": "Bearer",
                "expires_in": *state.refresh_expires_in.read().await,
                "scope": "openid profile email"
            }))
            .into_response()
        }
        _ => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "unsupported_grant_type"})),
        )
            .into_response(),
    }
}

async fn revoke(
    State(state): State<MockBrowserOidcState>,
    Form(_form): Form<HashMap<String, String>>,
) -> Response {
    state.revoke_calls.fetch_add(1, Ordering::Relaxed);
    if state.fail_revocation.load(Ordering::Relaxed) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "server_error"})),
        )
            .into_response();
    }

    StatusCode::OK.into_response()
}

fn test_jwk() -> Jwk {
    let encoding_key = EncodingKey::from_rsa_pem(KEY_1_PEM.as_bytes()).expect("rsa key must parse");
    let jwk = Jwk::from_encoding_key(&encoding_key, Algorithm::RS256)
        .expect("jwk must derive from encoding key");
    let mut value = serde_json::to_value(jwk).expect("jwk must serialize");
    if let Value::Object(ref mut object) = value {
        object.insert("kid".to_owned(), Value::String("kid-1".to_owned()));
        object.insert("use".to_owned(), Value::String("sig".to_owned()));
        object.insert("alg".to_owned(), Value::String("RS256".to_owned()));
    }
    serde_json::from_value(value).expect("jwk JSON must deserialize")
}

#[derive(Serialize)]
struct IdTokenFixture {
    iss: String,
    sub: String,
    aud: Vec<String>,
    exp: u64,
    nbf: u64,
    iat: u64,
    nonce: String,
}

struct TestDatabase {
    admin_database_url: String,
    database_name: String,
    pool: PgPool,
}

impl TestDatabase {
    async fn create() -> Self {
        let _ = dotenvy::dotenv();
        let base_url = env::var("DATABASE_URL").expect("DATABASE_URL must be set for tests");
        let admin_options = admin_connect_options(&base_url, "postgres");
        let admin_database_url = admin_options.to_url_lossy().to_string();
        let database_name = format!("authodom_browser_{}", uuid::Uuid::new_v4().simple());
        let admin_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(admin_options.clone())
            .await
            .expect("admin pool must connect");

        sqlx::query(&format!("CREATE DATABASE \"{database_name}\""))
            .execute(&admin_pool)
            .await
            .expect("temp database must be created");
        drop(admin_pool);

        let test_options = admin_connect_options(&base_url, &database_name);
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect_with(test_options)
            .await
            .expect("test database must connect");
        MIGRATOR.run(&pool).await.expect("migrations must apply");

        Self {
            admin_database_url,
            database_name,
            pool,
        }
    }

    async fn cleanup(self) {
        self.pool.close().await;
        let admin_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&self.admin_database_url)
            .await
            .expect("admin pool must reconnect");

        sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = $1 AND pid <> pg_backend_pid()",
        )
        .bind(&self.database_name)
        .execute(&admin_pool)
        .await
        .expect("connections to temp database must terminate");

        sqlx::query(&format!("DROP DATABASE \"{}\"", self.database_name))
            .execute(&admin_pool)
            .await
            .expect("temp database must be dropped");
    }
}

fn admin_connect_options(database_url: &str, database_name: &str) -> PgConnectOptions {
    let options = PgConnectOptions::from_str(database_url).expect("DATABASE_URL must parse");
    options.database(database_name).disable_statement_logging()
}
