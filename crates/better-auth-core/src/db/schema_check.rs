//! Cached schema validation, shared by the callers of one adapter.

use std::fmt;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use futures::FutureExt;
use futures::future::{BoxFuture, Shared, WeakShared};

use super::adapter::DbAdapter;
use super::schema_diff::{SchemaFinding, SchemaMismatchError, SchemaSource};
use crate::env::{RuntimeName, RuntimeProbe, runtime_name};
use crate::error::{Error, Result};
use crate::types::BetterAuthOptions;
use crate::utils::WeakMap;

/// Whether adapters should validate their schema, which they do unless
/// `advanced.database.validate_schema` is `false`.
pub fn checks_schema(options: &BetterAuthOptions) -> bool {
    options.advanced.database.validate_schema != Some(false)
}

type Find = dyn Fn() -> BoxFuture<'static, Result<Vec<SchemaFinding>>> + Send + Sync;
type Lookup = BoxFuture<'static, Result<()>>;

/// Counts the schema changes of each database.
static REVISIONS: WeakMap<Arc<AtomicU64>> = WeakMap::new();

/// Verifies that a store can hold what Better Auth writes.
///
/// Concurrent callers share one lookup, except on Cloudflare Workers, where
/// each runs its own and the result of the newest lookup counts. A clean result
/// is kept, and so is a mismatch, which every later call returns without asking
/// the store again. Failures to reach the store are not kept.
///
/// ```
/// use better_auth_core::db::schema_check::SchemaCheck;
/// use better_auth_core::db::SchemaSource;
///
/// # futures::executor::block_on(async {
/// let check = SchemaCheck::new(|| async { Ok(Vec::new()) }, SchemaSource::Database).shared();
/// if let Some(pending) = check.check() {
///     pending.await?;
/// }
/// assert!(check.check().is_none());
/// # Ok::<_, better_auth_core::Error>(())
/// # }).unwrap();
/// ```
pub struct SchemaCheck {
    find: Box<Find>,
    source: SchemaSource,
    revision: Option<Arc<AtomicU64>>,
    shares_lookups: bool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    verdict: Option<Verdict>,
    pending: Option<Pending>,
    /// The number of lookups started so far.
    sequence: u64,
}

struct Verdict {
    revision: u64,
    sequence: u64,
    error: Option<Error>,
}

struct Pending {
    revision: u64,
    sequence: u64,
    /// Weak, since the lookup holds the check. A lookup every caller gave up
    /// on is started over.
    lookup: WeakShared<Lookup>,
}

impl SchemaCheck {
    /// Creates a check from a function that compares the schemas.
    pub fn new<F, Fut>(find: F, source: SchemaSource) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<SchemaFinding>>> + Send + 'static,
    {
        Self::for_runtime(find, source, runtime_name())
    }

    /// Like [`new`](Self::new), for a host that has to be described because a
    /// native binary cannot detect it.
    ///
    /// ```
    /// use better_auth_core::db::{SchemaCheck, SchemaSource};
    /// use better_auth_core::env::RuntimeProbe;
    ///
    /// let probe = RuntimeProbe {
    ///     user_agent: Some("Cloudflare-Workers"),
    ///     ..Default::default()
    /// };
    /// let find = || async { Ok(Vec::new()) };
    /// let check = SchemaCheck::with_runtime_probe(find, SchemaSource::Database, &probe);
    /// ```
    pub fn with_runtime_probe<F, Fut>(
        find: F,
        source: SchemaSource,
        probe: &RuntimeProbe<'_>,
    ) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<SchemaFinding>>> + Send + 'static,
    {
        Self::for_runtime(find, source, probe.runtime_name())
    }

    fn for_runtime<F, Fut>(find: F, source: SchemaSource, runtime: Option<RuntimeName>) -> Self
    where
        F: Fn() -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<Vec<SchemaFinding>>> + Send + 'static,
    {
        Self {
            find: Box::new(move || Box::pin(find())),
            source,
            revision: None,
            // Workers tie I/O to the request that started it, so a lookup begun
            // by another request may never settle.
            shares_lookups: runtime != Some(RuntimeName::Workerd),
            state: Mutex::default(),
        }
    }

    /// Makes [`invalidate_schema_checks`] for this database apply to the check.
    #[must_use]
    pub fn for_database<T: ?Sized + Send + Sync + 'static>(mut self, database: &Arc<T>) -> Self {
        let revision = REVISIONS.get_or_insert(
            database,
            |revision| Some(revision.clone()),
            || {
                let revision = Arc::new(AtomicU64::new(0));
                (revision.clone(), revision)
            },
        );
        self.revision = Some(revision);
        self
    }

    /// Whether concurrent callers share one lookup. Detected by default.
    #[must_use]
    pub fn share_lookups(mut self, share: bool) -> Self {
        self.shares_lookups = share;
        self
    }

    /// Finishes the configuration.
    pub fn shared(self) -> Arc<Self> {
        Arc::new(self)
    }

    /// Where the schema comes from.
    pub fn source(&self) -> SchemaSource {
        self.source
    }

    /// Resolves once the schema is known to hold what Better Auth writes, and
    /// fails with [`Error::SchemaMismatch`] if it cannot. Returns `None` when
    /// there is nothing left to verify.
    pub fn check(self: &Arc<Self>) -> Option<BoxFuture<'static, Result<()>>> {
        let revision = self.revision();
        let mut state = self.state();
        if let Some(verdict) = &state.verdict
            && verdict.revision == revision
        {
            let error = verdict.error.clone()?;
            return Some(Box::pin(async { Err(error) }));
        }
        if self.shares_lookups
            && let Some(pending) = &state.pending
            && pending.revision == revision
            && let Some(lookup) = pending.lookup.upgrade()
        {
            return Some(lookup.boxed());
        }
        state.sequence += 1;
        let sequence = state.sequence;
        let lookup = self.clone().lookup(revision, sequence);
        if !self.shares_lookups {
            return Some(lookup);
        }
        let lookup: Shared<Lookup> = lookup.shared();
        state.pending = lookup.downgrade().map(|lookup| Pending {
            revision,
            sequence,
            lookup,
        });
        Some(lookup.boxed())
    }

    fn lookup(self: Arc<Self>, revision: u64, sequence: u64) -> Lookup {
        Box::pin(async move {
            let result = (self.find)().await;
            {
                let mut state = self.state();
                if state
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.sequence == sequence)
                {
                    state.pending = None;
                }
                let is_current = self.revision() == revision;
                match result {
                    Err(error) if is_current => return Err(error),
                    Ok(findings)
                        if is_current
                            && state
                                .verdict
                                .as_ref()
                                .is_none_or(|verdict| verdict.sequence < sequence) =>
                    {
                        let error = (!findings.is_empty())
                            .then(|| SchemaMismatchError::new(findings, self.source).into());
                        state.verdict = Some(Verdict {
                            revision,
                            sequence,
                            error: error.clone(),
                        });
                        return error.map_or(Ok(()), Err);
                    }
                    // Outdated by a migration or a newer lookup.
                    _ => {}
                }
            }
            match self.check() {
                Some(check) => check.await,
                None => Ok(()),
            }
        })
    }

    fn revision(&self) -> u64 {
        self.revision
            .as_ref()
            .map_or(0, |revision| revision.load(Ordering::Acquire))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for SchemaCheck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SchemaCheck")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// Makes the checks of a database ask again. Call it after changing its
/// schema.
pub fn invalidate_schema_checks<T: ?Sized + Send + Sync + 'static>(database: &Arc<T>) {
    if let Some(revision) = REVISIONS.get(database) {
        revision.fetch_add(1, Ordering::AcqRel);
    }
}

#[derive(Clone)]
struct Registration {
    check: Arc<SchemaCheck>,
    runtime_enabled: bool,
}

static CHECKS: WeakMap<Registration> = WeakMap::new();

/// Attaches a check to the adapter it verifies.
///
/// With `runtime_enabled` off, the check only runs on request, through
/// [`schema_check_for`].
pub fn register_schema_check(
    adapter: &Arc<dyn DbAdapter>,
    check: Arc<SchemaCheck>,
    runtime_enabled: bool,
) {
    CHECKS.insert(
        adapter,
        Registration {
            check,
            runtime_enabled,
        },
    );
}

/// The check of an adapter, even if it is disabled at runtime.
pub fn schema_check_for(adapter: &Arc<dyn DbAdapter>) -> Option<Arc<SchemaCheck>> {
    CHECKS.get(adapter).map(|registration| registration.check)
}

/// The check of an adapter, unless it is disabled at runtime.
pub fn runtime_schema_check_for(adapter: &Arc<dyn DbAdapter>) -> Option<Arc<SchemaCheck>> {
    CHECKS
        .get(adapter)
        .filter(|registration| registration.runtime_enabled)
        .map(|registration| registration.check)
}

#[cfg(test)]
#[path = "schema_check_tests.rs"]
mod tests;
