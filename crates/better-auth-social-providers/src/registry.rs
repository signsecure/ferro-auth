//! The built-in providers by id, and how to set them up from options.

use std::fmt;
use std::future::Future;
use std::sync::Arc;

use better_auth_core::env::Logger;
use better_auth_core::error::{Error, Result};
use better_auth_core::types::{AsyncCallback, SocialProvider};
use better_auth_oauth2::{BoxFuture, ProviderOptions};

use crate::bridge::ProviderBridge;
use crate::provider::SocialOAuthProvider;
use crate::providers::*;

/// The options of a provider in [`SocialProvidersConfig`].
#[derive(Clone)]
pub enum ProviderConfig<O> {
    /// The provider is set up with these options.
    Enabled(O),
    /// The provider is left out, but its options stay in the configuration.
    Disabled(O),
    /// Loads the options while the providers are created, for example from a
    /// secret store. `None` leaves the provider out.
    Lazy(AsyncCallback<(), Option<O>>),
}

impl<O: 'static> ProviderConfig<O> {
    /// Loads the options with an async function.
    pub fn lazy<F, Fut>(load: F) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Option<O>>> + Send + 'static,
    {
        Self::Lazy(AsyncCallback::from_async(move |()| load()))
    }

    async fn load(self) -> Result<Option<O>> {
        match self {
            Self::Enabled(options) => Ok(Some(options)),
            Self::Disabled(_) => Ok(None),
            Self::Lazy(load) => load(()).await,
        }
    }
}

impl<O> From<O> for ProviderConfig<O> {
    fn from(options: O) -> Self {
        Self::Enabled(options)
    }
}

/// Shows no options, since they hold secrets.
impl<O> fmt::Debug for ProviderConfig<O> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Enabled(_) => "Enabled",
            Self::Disabled(_) => "Disabled",
            Self::Lazy(_) => "Lazy",
        })
    }
}

fn warn_without_client_id(id: &str, options: &ProviderOptions, logger: &Logger) {
    let client_id = options.client_id.as_ref().and_then(|id| id.primary());
    if client_id.is_none() {
        logger.warn(
            &format!("Social provider {id} is missing clientId or clientSecret"),
            &[],
        );
    }
}

/// Constructors that cannot fail, next to those that check their options.
trait IntoProvider<P> {
    fn into_provider(self) -> Result<P>;
}

impl<P> IntoProvider<P> for P {
    fn into_provider(self) -> Result<P> {
        Ok(self)
    }
}

impl<P> IntoProvider<P> for crate::provider::Result<P> {
    fn into_provider(self) -> Result<P> {
        self.map_err(Error::other)
    }
}

/// Loads the options and creates the provider. Boxed to keep the options of
/// all providers off the stack of the caller.
fn load_provider<'a, O, P>(
    config: ProviderConfig<O>,
    create: impl FnOnce(O) -> Result<P> + Send + 'a,
) -> BoxFuture<'a, Result<Option<Arc<dyn SocialProvider>>>>
where
    O: Send + 'static,
    P: SocialOAuthProvider + 'static,
{
    Box::pin(async move {
        let Some(options) = config.load().await? else {
            return Ok(None);
        };
        let provider = ProviderBridge::built_in(Arc::new(create(options)?));
        Ok(Some(Arc::new(provider) as _))
    })
}

macro_rules! registry {
    ($($id:ident: $provider:ident($options:ident) $doc:literal,)*) => {
        /// The ids of the built-in providers.
        pub const SOCIAL_PROVIDER_LIST: &[&str] = &[$(stringify!($id)),*];

        /// The built-in providers to offer. See [`create_social_providers`].
        #[derive(Debug, Clone, Default)]
        pub struct SocialProvidersConfig {
            $(
                #[doc = $doc]
                pub $id: Option<ProviderConfig<$options>>,
            )*
        }

        /// Creates the configured providers, for
        /// [`BetterAuthOptions::social_providers`](better_auth_core::types::BetterAuthOptions).
        ///
        /// ```
        /// # tokio::runtime::Runtime::new().unwrap().block_on(async {
        /// use better_auth_social_providers::providers::GitHubOptions;
        /// use better_auth_social_providers::{SocialProvidersConfig, create_social_providers};
        ///
        /// let providers = create_social_providers(SocialProvidersConfig {
        ///     github: Some(GitHubOptions::new("client-id", "client-secret").into()),
        ///     ..Default::default()
        /// })
        /// .await?;
        /// assert_eq!(providers[0].id(), "github");
        /// # Ok::<_, better_auth_core::Error>(())
        /// # }).unwrap();
        /// ```
        ///
        /// # Errors
        ///
        /// Fails when lazy options cannot be loaded, and when a provider
        /// refuses its options.
        pub async fn create_social_providers(
            config: SocialProvidersConfig,
        ) -> Result<Vec<Arc<dyn SocialProvider>>> {
            create_social_providers_with_logger(config, &better_auth_core::env::logger()).await
        }

        /// Like [`create_social_providers`], warning about missing client ids
        /// with the given logger.
        pub async fn create_social_providers_with_logger(
            config: SocialProvidersConfig,
            logger: &Logger,
        ) -> Result<Vec<Arc<dyn SocialProvider>>> {
            let mut providers: Vec<Arc<dyn SocialProvider>> = Vec::new();
            $(
                if let Some(config) = config.$id {
                    let create = |options: $options| {
                        warn_without_client_id(stringify!($id), &options.provider, logger);
                        IntoProvider::<$provider>::into_provider($provider::new(options))
                    };
                    providers.extend(load_provider(config, create).await?);
                }
            )*
            Ok(providers)
        }

        /// Creates a built-in provider from the options all providers share.
        /// Returns `None` for an unknown id.
        ///
        /// # Errors
        ///
        /// Fails for providers that need more than these options, such as the
        /// domain of a Cognito user pool.
        pub fn create_social_provider(
            id: &str,
            options: ProviderOptions,
        ) -> Result<Option<Arc<dyn SocialOAuthProvider>>> {
            Ok(match id {
                $(
                    stringify!($id) => {
                        let provider = $provider::new($options::from(options));
                        Some(Arc::new(IntoProvider::<$provider>::into_provider(provider)?))
                    }
                )*
                _ => None,
            })
        }
    };
}

registry! {
    apple: Apple(AppleOptions) "Apple.",
    atlassian: Atlassian(AtlassianOptions) "Atlassian.",
    cloudflare: Cloudflare(CloudflareOptions) "Cloudflare.",
    cognito: Cognito(CognitoOptions) "Amazon Cognito.",
    discord: Discord(DiscordOptions) "Discord.",
    facebook: Facebook(FacebookOptions) "Facebook.",
    figma: Figma(FigmaOptions) "Figma.",
    github: GitHub(GitHubOptions) "GitHub.",
    microsoft: Microsoft(MicrosoftOptions) "Microsoft Entra ID.",
    google: Google(GoogleOptions) "Google.",
    huggingface: HuggingFace(HuggingFaceOptions) "Hugging Face.",
    slack: Slack(SlackOptions) "Slack.",
    spotify: Spotify(SpotifyOptions) "Spotify.",
    twitch: Twitch(TwitchOptions) "Twitch.",
    twitter: Twitter(TwitterOptions) "Twitter.",
    dropbox: Dropbox(DropboxOptions) "Dropbox.",
    kick: Kick(KickOptions) "Kick.",
    linear: Linear(LinearOptions) "Linear.",
    linkedin: LinkedIn(LinkedInOptions) "LinkedIn.",
    gitlab: GitLab(GitLabOptions) "GitLab.",
    tiktok: TikTok(TikTokOptions) "TikTok.",
    reddit: Reddit(RedditOptions) "Reddit.",
    roblox: Roblox(RobloxOptions) "Roblox.",
    salesforce: Salesforce(SalesforceOptions) "Salesforce.",
    vk: Vk(VkOptions) "VK.",
    zoom: Zoom(ZoomOptions) "Zoom.",
    notion: Notion(NotionOptions) "Notion.",
    kakao: Kakao(KakaoOptions) "Kakao.",
    naver: Naver(NaverOptions) "Naver.",
    line: Line(LineOptions) "LINE.",
    paybin: Paybin(PaybinOptions) "Paybin.",
    paypal: PayPal(PayPalOptions) "PayPal.",
    polar: Polar(PolarOptions) "Polar.",
    railway: Railway(RailwayOptions) "Railway.",
    vercel: Vercel(VercelOptions) "Vercel.",
    wechat: WeChat(WeChatOptions) "WeChat.",
}
