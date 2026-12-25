//! Changes what `/get-session` returns, for example to add data that is not in
//! the session table.

use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;
use better_auth_core::context::AuthEndpointContext;
use better_auth_core::error::Result;
use better_auth_core::types::{
    AsyncCallback, Callback, EndpointDef, EndpointResponse, HookEndpointContext, MiddlewareOutcome,
    Plugin, PluginHook, PluginHooks, SessionWithUser,
};
use futures::future::try_join_all;
use http::Method;
use http::header::SET_COOKIE;
use indexmap::IndexMap;
use serde_json::{Value, json};

use crate::route::{Ctx, Route, returned_json};
use crate::validation::{Input, Type, object, optional};

/// The session a client asked for, and the context of its call.
type Arguments = (SessionWithUser, Arc<AuthEndpointContext>);

/// Options of the custom session plugin.
#[derive(Debug, Clone, Copy, Default)]
pub struct CustomSessionOptions {
    /// Also changes the sessions that the `/multi-session/list-device-sessions`
    /// endpoint of the multi session plugin lists.
    pub should_mutate_list_device_sessions_endpoint: bool,
}

/// The custom session plugin. See [`custom_session`].
#[derive(Clone)]
pub struct CustomSession {
    transform: AsyncCallback<Arguments, Value>,
    options: CustomSessionOptions,
}

impl fmt::Debug for CustomSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomSession")
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

/// Creates a plugin whose `/get-session` returns what `transform` makes of the
/// session and its user. Without a session it still returns null.
///
/// ```
/// use better_auth_plugins_org::custom_session::{CustomSessionOptions, custom_session};
/// use serde_json::json;
///
/// let plugin = custom_session(
///     |found, _ctx| async move {
///         Ok(json!({
///             "user": { "firstName": found.user.name.split(' ').next() },
///             "session": found.session,
///         }))
///     },
///     CustomSessionOptions::default(),
/// );
/// ```
pub fn custom_session<F, Fut>(transform: F, options: CustomSessionOptions) -> Arc<CustomSession>
where
    F: Fn(SessionWithUser, Arc<AuthEndpointContext>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<Value>> + Send + 'static,
{
    let transform = AsyncCallback::from_async(move |(session, ctx)| transform(session, ctx));
    Arc::new(CustomSession { transform, options })
}

fn parse(mut found: Value) -> Result<SessionWithUser> {
    Ok(SessionWithUser {
        session: serde_json::from_value(found["session"].take())?,
        user: serde_json::from_value(found["user"].take())?,
    })
}

/// A copy of the context for the original endpoint.
fn copy_context(ctx: &AuthEndpointContext) -> Ctx {
    let mut copy = AuthEndpointContext::new(ctx.context.clone());
    copy.path.clone_from(&ctx.path);
    copy.method = Some(Method::GET);
    copy.headers.clone_from(&ctx.headers);
    copy.query.clone_from(&ctx.query);
    copy.params.clone_from(&ctx.params);
    copy.body.clone_from(&ctx.body);
    copy.request.clone_from(&ctx.request);
    copy.set_session(ctx.session());
    copy.set_new_session(ctx.new_session());
    Arc::new(copy)
}

impl CustomSession {
    async fn get_session(&self, original: &EndpointDef, ctx: Ctx) -> Result<Value> {
        let lookup = copy_context(&ctx);
        let found = match (original.handler)(lookup.clone()).await? {
            EndpointResponse::Json(found) => found,
            EndpointResponse::Response(response) => serde_json::from_slice(response.body())?,
        };
        ctx.set_session(lookup.session());
        ctx.set_new_session(lookup.new_session());
        let session = if found.is_null() {
            Value::Null
        } else {
            (self.transform)((parse(found)?, ctx.clone())).await?
        };
        for (name, value) in &lookup.response_headers() {
            if *name == SET_COOKIE {
                ctx.append_header(name.clone(), value.clone());
            } else {
                ctx.set_header(name.clone(), value.clone());
            }
        }
        Ok(session)
    }

    async fn change_device_sessions(&self, ctx: HookEndpointContext) -> Result<MiddlewareOutcome> {
        let Some(Value::Array(sessions)) = returned_json(&ctx) else {
            return Ok(MiddlewareOutcome::Continue);
        };
        let sessions = sessions
            .into_iter()
            .map(|found| async { (self.transform)((parse(found)?, ctx.endpoint.clone())).await });
        let sessions = try_join_all(sessions).await?;
        Ok(MiddlewareOutcome::Respond(Value::Array(sessions).into()))
    }
}

#[async_trait]
impl Plugin for CustomSession {
    fn id(&self) -> &str {
        "custom-session"
    }

    fn version(&self) -> Option<&str> {
        Some(better_auth_core::VERSION)
    }

    fn endpoints(&self) -> IndexMap<String, EndpointDef> {
        let plugin = self.clone();
        let original = Arc::new(better_auth::api::routes::session::get_session());
        // The original endpoint takes any text for true, so `false` must become a
        // boolean. Other values keep the meaning they have for it.
        let flag = || Type::Union(vec![Type::Boolean, Type::Any]);
        let query = object([
            optional("disableCookieCache", flag()),
            optional("disableRefresh", flag()),
        ]);
        let route = Route::get("/get-session")
            .operation("getSession")
            .describe("Get custom session data")
            .input(Input::new().query(query).headers())
            .handle(move |ctx| {
                let plugin = plugin.clone();
                let original = original.clone();
                async move { plugin.get_session(&original, ctx).await }
            });
        IndexMap::from([("getSession".to_owned(), route)])
    }

    fn hooks(&self) -> PluginHooks {
        let changes_devices = self.options.should_mutate_list_device_sessions_endpoint;
        let plugin = self.clone();
        let hook = PluginHook {
            matcher: Callback(Arc::new(move |ctx: &HookEndpointContext| {
                changes_devices && ctx.path == "/multi-session/list-device-sessions"
            })),
            handler: AsyncCallback::from_async(move |ctx| {
                let plugin = plugin.clone();
                async move { plugin.change_device_sessions(ctx).await }
            }),
        };
        PluginHooks {
            after: vec![hook],
            ..Default::default()
        }
    }

    fn options(&self) -> Option<Value> {
        let changes_devices = self.options.should_mutate_list_device_sessions_endpoint;
        Some(json!({ "shouldMutateListDeviceSessionsEndpoint": changes_devices }))
    }
}
