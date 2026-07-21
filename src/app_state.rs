use std::sync::Arc;

use crate::{
    audit::service::AuditService, auth::service::BrowserAuthService, authn::service::AuthnService,
    health::service::HealthService, roles::service::RoleService,
};

#[derive(Clone)]
pub struct AppState {
    pub browser_auth_service: Arc<BrowserAuthService>,
    pub authn_service: Arc<AuthnService>,
    pub audit_service: Arc<AuditService>,
    pub health_service: Arc<HealthService>,
    pub role_service: Arc<RoleService>,
}

impl AppState {
    #[must_use]
    pub const fn new(
        browser_auth_service: Arc<BrowserAuthService>,
        authn_service: Arc<AuthnService>,
        audit_service: Arc<AuditService>,
        health_service: Arc<HealthService>,
        role_service: Arc<RoleService>,
    ) -> Self {
        Self {
            browser_auth_service,
            authn_service,
            audit_service,
            health_service,
            role_service,
        }
    }
}
