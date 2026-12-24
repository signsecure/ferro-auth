//! Linear.

use better_auth_oauth2::OAuth2UserInfo;
use serde_json::{Value, json};

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Request, Result, endpoint,
    provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`Linear`].
    pub struct LinearOptions {}
}

/// Linear. The profile comes from its GraphQL API.
#[derive(Clone)]
pub struct Linear {
    core: ProviderCore,
}

const VIEWER_QUERY: &str = "\
query {
  viewer {
    id
    name
    email
    avatarUrl
    active
    createdAt
    updatedAt
  }
}";

impl Linear {
    /// Creates the provider.
    pub fn new(options: LinearOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("linear", "Linear"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://linear.app/oauth/authorize",
                    "https://api.linear.app/oauth/token",
                    "https://api.linear.app/graphql",
                ),
                Flow {
                    scopes: &["read"],
                    login_hint: true,
                    ..Default::default()
                },
            ),
        }
    }
}

impl ProviderSpec for Linear {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn user_info_request(&self, access_token: &str) -> Request {
        Request::post(endpoint(&self.core.endpoints.user_info))
            .bearer(access_token)
            .body(
                "application/json",
                json!({ "query": VIEWER_QUERY }).to_string(),
            )
    }

    fn profile(&self, mut response: Value) -> Option<Value> {
        let viewer = response.pointer_mut("/data/viewer")?.take();
        viewer.is_object().then_some(viewer)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: text(profile, "name"),
            email: text(profile, "email"),
            image: text(profile, "avatarUrl"),
            // Linear does not say whether the email is verified.
            email_verified: false,
        }))
    }
}

social_provider!(Linear);
