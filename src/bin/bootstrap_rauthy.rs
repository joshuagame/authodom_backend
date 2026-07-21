use anyhow::Context;
use authodom_backend::config::AppConfig;
use reqwest::Url;
use serde_json::json;

fn main() -> anyhow::Result<()> {
    let config = AppConfig::load().context("failed to load application configuration")?;
    let redirect_uri =
        Url::parse(&config.oidc.redirect_uri).context("redirect_uri must be a valid URL")?;
    let app_base_url = redirect_uri
        .join("/")
        .context("redirect_uri must derive an application base URL")?;

    let manifest = json!({
        "generated_at": "2026-07-21",
        "issuer_url": config.oidc.issuer_url,
        "client": {
            "client_id": config.oidc.client_id,
            "client_name": "Authodom Web (development)",
            "confidential": true,
            "token_endpoint_auth_method": "client_secret_basic",
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "redirect_uris": [config.oidc.redirect_uri],
            "post_logout_redirect_uris": [app_base_url.as_str()],
            "scopes": ["openid", "profile", "email"],
            "audience": config.oidc.audience,
        },
        "notes": [
            "Use the client secret configured in AUTHODOM__OIDC__CLIENT_SECRET.",
            "The current backend MVP needs a local Authodom user already mapped to the external (issuer, subject).",
            "Administrative Rauthy API automation is intentionally deferred until its Swagger contract is verified for the pinned version."
        ]
    });

    println!("{}", serde_json::to_string_pretty(&manifest)?);
    Ok(())
}
