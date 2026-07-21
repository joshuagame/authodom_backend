use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use jsonwebtoken::jwk::JwkSet;
use tokio::sync::RwLock;

#[derive(Clone)]
pub struct JwksCache {
    ttl: Duration,
    state: Arc<RwLock<Option<CachedJwks>>>,
}

#[derive(Clone)]
pub struct CachedSnapshot {
    pub jwks: Arc<JwkSet>,
    pub expired: bool,
}

#[derive(Clone)]
struct CachedJwks {
    jwks: Arc<JwkSet>,
    expires_at: Instant,
}

impl JwksCache {
    #[must_use]
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            state: Arc::new(RwLock::new(None)),
        }
    }

    pub async fn snapshot(&self) -> Option<CachedSnapshot> {
        self.state
            .read()
            .await
            .as_ref()
            .map(|cached| CachedSnapshot {
                jwks: cached.jwks.clone(),
                expired: Instant::now() >= cached.expires_at,
            })
    }

    pub async fn replace(&self, jwks: JwkSet) -> Arc<JwkSet> {
        let jwks = Arc::new(jwks);
        *self.state.write().await = Some(CachedJwks {
            jwks: jwks.clone(),
            expires_at: Instant::now() + self.ttl,
        });
        jwks
    }
}
