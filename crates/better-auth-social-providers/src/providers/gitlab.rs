//! GitLab, hosted or self-managed.

use better_auth_oauth2::OAuth2UserInfo;
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, flag, non_empty, provider_options,
    social_provider, text, truthy,
};

provider_options! {
    /// Options of [`GitLab`].
    pub struct GitLabOptions {
        /// The URL of a self-managed instance. Defaults to
        /// `https://gitlab.com`.
        pub issuer: Option<String>,
    }
}

/// GitLab.
#[derive(Clone)]
pub struct GitLab {
    core: ProviderCore,
}

/// Joins a path to a base URL and removes repeated slashes outside the scheme.
fn join(base_url: &str, path: &str) -> String {
    let url = format!("{base_url}{path}");
    let parts = url.split("://").map(|part| {
        let mut clean = String::with_capacity(part.len());
        for char in part.chars() {
            if char != '/' || !clean.ends_with('/') {
                clean.push(char);
            }
        }
        clean
    });
    parts.collect::<Vec<_>>().join("://")
}

impl GitLab {
    /// Creates the provider.
    pub fn new(options: GitLabOptions) -> Self {
        let issuer = non_empty(options.issuer.as_deref()).unwrap_or("https://gitlab.com");
        Self {
            core: ProviderCore::new(
                ("gitlab", "Gitlab"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    join(issuer, "/oauth/authorize"),
                    join(issuer, "/oauth/token"),
                    join(issuer, "/api/v4/user"),
                ),
                Flow {
                    scopes: &["read_user"],
                    pkce: true,
                    login_hint: true,
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for GitLab {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    /// Refuses blocked and locked users.
    fn profile(&self, response: Value) -> Option<Value> {
        let is_active = response["state"] == "active" && !truthy(response.get("locked"));
        is_active.then_some(response)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name")
                .or_else(|| text(profile, "username"))
                .or_else(|| Some(String::new())),
            email: text(profile, "email"),
            image: text(profile, "avatar_url"),
            email_verified: flag(profile, "email_verified"),
        }))
    }
}

social_provider!(GitLab);
