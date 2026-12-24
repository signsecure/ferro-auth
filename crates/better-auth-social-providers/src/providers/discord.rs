//! Discord.

use better_auth_oauth2::{CreateAuthorizationUrlParams, OAuth2UserInfo, ProviderAuthUrlInput};
use serde_json::Value;

use crate::provider::{
    Flow, ProviderCore, ProviderEndpoints, ProviderSpec, Result, default_param, first_text, flag,
    non_empty, provider_options, social_provider, text,
};

provider_options! {
    /// Options of [`Discord`]. The prompt defaults to `none`.
    pub struct DiscordOptions {
        /// The permissions to request for a bot. Only sent with the `bot`
        /// scope.
        pub permissions: Option<u64>,
    }
}

/// Discord.
#[derive(Clone)]
pub struct Discord {
    core: ProviderCore,
    permissions: Option<u64>,
}

impl Discord {
    /// Creates the provider.
    pub fn new(options: DiscordOptions) -> Self {
        Self {
            core: ProviderCore::new(
                ("discord", "Discord"),
                options.provider,
                options.endpoints,
                ProviderEndpoints::defaults(
                    "https://discord.com/api/oauth2/authorize",
                    "https://discord.com/api/oauth2/token",
                    "https://discord.com/api/users/@me",
                ),
                Flow {
                    scopes: &["identify", "email"],
                    request_scopes_first: true,
                    ..Default::default()
                },
            ),
            permissions: options.permissions,
        }
    }
}

impl ProviderSpec for Discord {
    const SUBJECT: &'static str = "/id";

    fn core(&self) -> &ProviderCore {
        &self.core
    }

    fn customize_authorization(
        &self,
        _data: &ProviderAuthUrlInput,
        params: &mut CreateAuthorizationUrlParams,
    ) -> Result<()> {
        let prompt = non_empty(self.core.options.prompt.as_deref());
        params.prompt = Some(prompt.unwrap_or("none").into());
        let is_bot = params.scopes.iter().flatten().any(|scope| scope == "bot");
        if let Some(permissions) = self.permissions
            && is_bot
        {
            default_param(params, "permissions", &permissions.to_string());
        }
        Ok(())
    }

    /// Adds the URL of the avatar to the profile.
    fn profile(&self, mut profile: Value) -> Option<Value> {
        profile["image_url"] = avatar_url(&profile).into();
        Some(profile)
    }

    fn user(&self, profile: &Value) -> Result<Option<OAuth2UserInfo>> {
        Ok(Some(OAuth2UserInfo {
            name: first_text(profile, &["global_name", "username"]),
            email: text(profile, "email"),
            image: text(profile, "image_url"),
            email_verified: flag(profile, "verified"),
        }))
    }
}

/// The uploaded avatar of a user, or the default one Discord shows for them.
fn avatar_url(profile: &Value) -> String {
    let id = text(profile, "id").unwrap_or_default();
    if let Some(avatar) = text(profile, "avatar") {
        let format = if avatar.starts_with("a_") {
            "gif"
        } else {
            "png"
        };
        return format!("https://cdn.discordapp.com/avatars/{id}/{avatar}.{format}");
    }
    let discriminator = text(profile, "discriminator").unwrap_or_default();
    let index = if discriminator == "0" {
        (id.parse::<u64>().unwrap_or_default() >> 22) % 6
    } else {
        discriminator.parse::<u64>().unwrap_or_default() % 5
    };
    format!("https://cdn.discordapp.com/embed/avatars/{index}.png")
}

social_provider!(Discord);
