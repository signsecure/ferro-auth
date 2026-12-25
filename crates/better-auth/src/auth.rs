//! The auth instance.

use std::sync::Arc;

use better_auth_adapters::SqliteAdapter;
use better_auth_core::context::run_with_adapter;
use better_auth_core::env::Env;
use better_auth_core::error::{BaseErrorCodes, Result};
use better_auth_core::types::{AuthContext, AuthRequest, AuthResponse, BetterAuthOptions};
use http::StatusCode;
use indexmap::IndexMap;
use tokio::sync::OnceCell;

use crate::api::request_path::check_authority;
use crate::api::router::Router;
use crate::api::{Api, error_to_response, get_endpoints, with_request_state};
use crate::context::helpers::context_for_request;
use crate::context::{Setup, create_auth_context};

struct ContextCell {
    options: Arc<BetterAuthOptions>,
    setup: Setup,
    context: OnceCell<Result<Arc<AuthContext>>>,
}

/// A context that is created when it is first needed.
#[derive(Clone)]
pub(crate) struct LazyContext(Arc<ContextCell>);

impl LazyContext {
    pub(crate) async fn get(&self) -> Result<Arc<AuthContext>> {
        let create = || {
            Box::pin(async {
                let options = (*self.0.options).clone();
                let context = create_auth_context(options, self.0.setup.clone()).await?;
                Ok(Arc::new(context))
            })
        };
        self.0.context.get_or_init(create).await.clone()
    }
}

/// An instance of Better Auth.
///
/// It is cheap to clone. Create one with [`better_auth`].
#[derive(Clone)]
pub struct BetterAuth {
    options: Arc<BetterAuthOptions>,
    context: LazyContext,
    api: Api,
    router: Arc<Router>,
}

impl std::fmt::Debug for BetterAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BetterAuth")
            .field("options", &self.options)
            .field("api", &self.api)
            .finish_non_exhaustive()
    }
}

impl BetterAuth {
    fn new(options: BetterAuthOptions, setup: Setup) -> Self {
        let options = Arc::new(options);
        let endpoints = get_endpoints(&options);
        let router = Arc::new(Router::new(&endpoints, &options));
        let context = LazyContext(Arc::new(ContextCell {
            options: options.clone(),
            setup,
            context: OnceCell::new(),
        }));
        Self {
            options,
            api: Api::new(endpoints, context.clone()),
            context,
            router,
        }
    }

    /// Answers a request. Failures that [`try_handler`](Self::try_handler)
    /// returns are logged. The client gets those that are API errors, and an
    /// empty response with status 500 for any other.
    pub async fn handler(&self, request: AuthRequest) -> AuthResponse {
        match self.try_handler(request).await {
            Ok(response) => response,
            Err(error) => {
                let logger = self.options.logger.clone().unwrap_or_default();
                logger.error("Failed to handle the request", &[error.clone().into()]);
                if let Some(error) = error.as_api_error() {
                    return error_to_response(error, None);
                }
                let mut response = AuthResponse::default();
                *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
                response
            }
        }
    }

    /// Answers a request, and returns failures of the server that concern more
    /// than this request: an invalid configuration, a base URL that cannot be
    /// resolved, or an outdated database schema. With
    /// [`throw`](better_auth_core::types::OnApiErrorOptions::throw) it returns
    /// every failure of the router, its middlewares, and hooks before an
    /// endpoint, except for redirects.
    ///
    /// Requests with a malformed host are answered with status 400.
    ///
    /// # Errors
    ///
    /// Fails as described above.
    pub async fn try_handler(&self, request: AuthRequest) -> Result<AuthResponse> {
        if let Err(error) = check_authority(&request) {
            return Ok(error_to_response(&error, None));
        }
        let context = self.context.get().await?;
        // Plugins can use the state of the request in every step of it.
        with_request_state(Box::pin(async {
            let request = Arc::new(request);
            let context = Arc::new(Box::pin(context_for_request(&context, &request)).await?);
            let request = Arc::unwrap_or_clone(request);
            let adapter = context.adapter.clone();
            let run = self.router.handle(&self.api, context, request);
            Box::pin(run_with_adapter(&adapter, run)).await
        }))
        .await
    }

    /// The endpoints for direct calls.
    pub fn api(&self) -> &Api {
        &self.api
    }

    /// The options the instance was created with.
    pub fn options(&self) -> &Arc<BetterAuthOptions> {
        &self.options
    }

    /// The context every request shares. The first call creates it.
    ///
    /// # Errors
    ///
    /// Fails when the options are invalid.
    pub async fn context(&self) -> Result<Arc<AuthContext>> {
        self.context.get().await
    }

    /// The messages of the error codes of the core and the plugins.
    pub fn error_codes(&self) -> IndexMap<&'static str, &'static str> {
        let plugins = self.options.plugins.iter();
        let of_plugins = plugins.flat_map(|plugin| plugin.error_codes().to_vec());
        of_plugins
            .chain(BaseErrorCodes::ALL.iter().copied())
            .map(|error| (error.code, error.message))
            .collect()
    }
}

/// How to create an instance, for what the options cannot express.
///
/// ```
/// use better_auth::BetterAuthBuilder;
/// use better_auth_adapters::SqliteAdapter;
/// use better_auth_core::types::BetterAuthOptions;
///
/// let options = BetterAuthOptions {
///     secret: Some("a-secret-of-at-least-32-characters".into()),
///     ..Default::default()
/// };
/// let auth = BetterAuthBuilder::new(options)
///     .sqlite(SqliteAdapter::in_memory()?)
///     .build();
/// # Ok::<_, better_auth_core::Error>(())
/// ```
#[derive(Clone, Default)]
pub struct BetterAuthBuilder {
    options: BetterAuthOptions,
    setup: Setup,
}

impl BetterAuthBuilder {
    /// Starts with these options.
    pub fn new(options: BetterAuthOptions) -> Self {
        Self {
            options,
            setup: Setup::default(),
        }
    }

    /// Uses a SQLite database that the instance can migrate.
    #[must_use]
    pub fn sqlite(mut self, database: SqliteAdapter) -> Self {
        self.setup.sqlite = Some(database);
        self
    }

    /// Reads other environment variables than those of the process.
    #[must_use]
    pub fn env(mut self, env: Env) -> Self {
        self.setup.env = Some(env);
        self
    }

    /// Leaves out migrations. See [`better_auth_minimal`].
    #[must_use]
    pub fn minimal(mut self) -> Self {
        self.setup.is_minimal = true;
        self
    }

    /// Creates the instance.
    pub fn build(self) -> BetterAuth {
        BetterAuth::new(self.options, self.setup)
    }
}

/// Creates an instance.
///
/// Without a database it keeps data in memory. To use a SQLite database with
/// migrations, see [`BetterAuthBuilder::sqlite`].
///
/// Set a [`secret`](BetterAuthOptions::secret), or `BETTER_AUTH_SECRET` in the
/// environment. Without one every call fails in release builds, unless
/// `NODE_ENV` is `development` or `test`.
///
/// ```
/// use better_auth::better_auth;
/// use better_auth_core::types::BetterAuthOptions;
///
/// # tokio::runtime::Runtime::new().unwrap().block_on(async {
/// let auth = better_auth(BetterAuthOptions {
///     base_url: Some("http://localhost:3000".into()),
///     secret: Some("a-secret-of-at-least-32-characters".into()),
///     ..Default::default()
/// });
/// let output = auth.api().call("ok", Default::default()).await.unwrap();
/// assert_eq!(output.json()["ok"], true);
/// # });
/// ```
pub fn better_auth(options: BetterAuthOptions) -> BetterAuth {
    BetterAuthBuilder::new(options).build()
}

/// Creates an instance without the migration engine. It works with database
/// adapters only.
pub fn better_auth_minimal(options: BetterAuthOptions) -> BetterAuth {
    BetterAuthBuilder::new(options).minimal().build()
}
