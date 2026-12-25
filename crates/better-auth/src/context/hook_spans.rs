//! Spans around database hooks.

use std::sync::Arc;

use better_auth_core::instrumentation::{
    ATTR_CONTEXT, ATTR_DB_COLLECTION_NAME, ATTR_HOOK_TYPE, SpanRunner, create_with_span,
};
use better_auth_core::types::{
    AsyncCallback, BetterAuthOptions, DatabaseHooks, ModelHooks, OperationHooks,
    SourcedDatabaseHooks,
};

struct Place {
    spans: SpanRunner,
    model: &'static str,
    source: Arc<str>,
}

fn wrap<A: Send + 'static, T: Send + 'static>(
    place: &Place,
    hook: Option<AsyncCallback<A, T>>,
    hook_type: String,
) -> Option<AsyncCallback<A, T>> {
    let hook = hook?;
    let Place { spans, model, .. } = *place;
    let source = place.source.clone();
    let name = format!("db {hook_type} {model}");
    Some(AsyncCallback::from_async(move |argument| {
        let attributes = vec![
            (ATTR_HOOK_TYPE, hook_type.as_str().into()),
            (ATTR_DB_COLLECTION_NAME, model.into()),
            (ATTR_CONTEXT, (&*source).into()),
        ];
        let name = name.clone();
        let call = hook(argument);
        async move { spans.run(&name, attributes, call).await }
    }))
}

fn operation(place: &Place, name: &str, hooks: OperationHooks) -> OperationHooks {
    OperationHooks {
        before: wrap(place, hooks.before, format!("{name}.before")),
        after: wrap(place, hooks.after, format!("{name}.after")),
    }
}

/// Runs every hook in a span that names its operation, model, and source.
pub(super) fn with_spans(
    sourced: SourcedDatabaseHooks,
    options: &BetterAuthOptions,
) -> DatabaseHooks {
    let spans = create_with_span(options);
    let source: Arc<str> = sourced.source.into();
    let model = |model: &'static str, hooks: ModelHooks| {
        let source = source.clone();
        let place = Place {
            spans,
            model,
            source,
        };
        ModelHooks {
            create: operation(&place, "create", hooks.create),
            update: operation(&place, "update", hooks.update),
            delete: operation(&place, "delete", hooks.delete),
        }
    };
    DatabaseHooks {
        user: model("user", sourced.hooks.user),
        session: model("session", sourced.hooks.session),
        account: model("account", sourced.hooks.account),
        verification: model("verification", sourced.hooks.verification),
    }
}
