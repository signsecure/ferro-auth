use std::fmt;
use std::future::Future;
use std::ops::Deref;
use std::sync::Arc;

use futures::future::BoxFuture;

use crate::error::Result;

/// A shared, user-provided function.
///
/// Wrapping the function keeps the structs that hold one `Clone` and `Debug`.
/// It dereferences to the function, so it is called as `callback(args)`.
///
/// ```
/// use std::sync::Arc;
/// use better_auth_core::types::Callback;
///
/// let double: Callback<dyn Fn(i32) -> i32 + Send + Sync> = Callback(Arc::new(|n| n * 2));
/// assert_eq!(double(21), 42);
/// ```
pub struct Callback<F: ?Sized>(pub Arc<F>);

/// A shared, user-provided async function of one argument.
///
/// ```
/// use better_auth_core::types::AsyncCallback;
///
/// let greet: AsyncCallback<String, String> =
///     AsyncCallback::from_async(|name| async move { Ok(format!("Hello {name}")) });
/// ```
pub type AsyncCallback<A, T = ()> =
    Callback<dyn Fn(A) -> BoxFuture<'static, Result<T>> + Send + Sync>;

impl<A: 'static, T: 'static> AsyncCallback<A, T> {
    /// Wraps an async function.
    pub fn from_async<F, Fut>(f: F) -> Self
    where
        F: Fn(A) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<T>> + Send + 'static,
    {
        Self(Arc::new(move |argument| Box::pin(f(argument))))
    }
}

impl<F: ?Sized> Clone for Callback<F> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl<F: ?Sized> fmt::Debug for Callback<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<function>")
    }
}

impl<F: ?Sized> Deref for Callback<F> {
    type Target = F;

    fn deref(&self) -> &F {
        &self.0
    }
}
